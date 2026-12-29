#include "CrossThreadDispatch.hpp"

#include <algorithm>
#include <format>
#include <utility>

#include <boost/asio/post.hpp>
#include <boost/log/trivial.hpp>

#include "Select.hpp"
#include "SelectPair.hpp"
#include "StableFlowHash.hpp"

namespace gh {

CrossThreadPacketQueue::CrossThreadPacketQueue(boost::asio::any_io_executor targetExecutor, std::size_t capacity)
    : _Executor(std::move(targetExecutor)), _Capacity(std::max<std::size_t>(1U, capacity)) {}

auto CrossThreadPacketQueue::AwaitReady() const -> bool {
  std::lock_guard<std::mutex> lock(_Mutex);
  return !_Queue.empty() || _Closed.load(std::memory_order_acquire);
}

auto CrossThreadPacketQueue::operator co_await()
    -> Omni::Fiber::AwaiterCustom<CrossThreadPacketQueue, Omni::Fiber::SharedAwaiter> {
  std::lock_guard<std::mutex> lock(_Mutex);
  return Omni::Fiber::AwaiterCustom<CrossThreadPacketQueue, Omni::Fiber::SharedAwaiter>(_AwaitContext, *this);
}

auto CrossThreadPacketQueue::TryPush(Packet&& packet) -> bool {
  Omni::Fiber::SharedAwaiter::ContextStorage ctx;
  bool shouldNotify = false;
  {
    std::lock_guard<std::mutex> lock(_Mutex);
    if (_Closed.load(std::memory_order_acquire) || _Queue.size() >= _Capacity) {
      _Dropped.fetch_add(1U, std::memory_order_relaxed);
      return false;
    }
    _Queue.push_back(std::move(packet));
    if (!_NotifyPending) {
      _NotifyPending = true;
      ctx = _AwaitContext;
      shouldNotify = true;
    }
  }
  if (shouldNotify) {
    try {
      boost::asio::post(_Executor, [ctx]() mutable -> void { Omni::Fiber::SharedAwaiter::Fire(ctx); });
    } catch (...) {
      std::lock_guard<std::mutex> lock(_Mutex);
      _NotifyPending = false;
      throw;
    }
  }
  return true;
}

auto CrossThreadPacketQueue::Drain(std::vector<Packet>& out, std::size_t maxItems) -> std::size_t {
  out.clear();
  if (maxItems == 0U) {
    return 0U;
  }
  std::lock_guard<std::mutex> lock(_Mutex);
  const std::size_t count = std::min(_Queue.size(), maxItems);
  out.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    out.push_back(std::move(_Queue.front()));
    _Queue.pop_front();
  }
  if (_Queue.empty()) {
    _NotifyPending = false;
  }
  return count;
}

void CrossThreadPacketQueue::Close() {
  Omni::Fiber::SharedAwaiter::ContextStorage ctx;
  {
    std::lock_guard<std::mutex> lock(_Mutex);
    _Closed.store(true, std::memory_order_release);
    ctx = _AwaitContext;
  }
  boost::asio::post(_Executor, [ctx]() mutable -> void { Omni::Fiber::SharedAwaiter::Fire(ctx); });
}

CrossThreadIngressWorker::CrossThreadIngressWorker(std::string name, std::shared_ptr<CrossThreadPacketQueue> queue,
                                                   std::shared_ptr<PipelineSink<Packet>> target)
    : _Name(std::move(name)), _Queue(std::move(queue)), _Target(std::move(target)) {}

auto CrossThreadIngressWorker::RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> {
  if (!_Queue || !_Target) {
    co_return;
  }
  std::vector<Packet> batch;
  batch.reserve(64U);

  while (!stop.IsTriggered()) {
    if (_Queue->Drain(batch, 64U) == 0U) {
      if (_Queue->IsClosed()) {
        break;
      }
      auto [cancelled, queued] =
          co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(stop.GetFiberCancelEvent(), [] -> void {}),
                                       Omni::Fiber::SelectPair(*_Queue, [] -> void {}));
      (void)queued;
      if (cancelled) {
        break;
      }
      if (_Queue->Drain(batch, 64U) == 0U && _Queue->IsClosed()) {
        break;
      }
    }

    for (auto& pkt : batch) {
      if (stop.IsTriggered()) {
        co_return;
      }
      auto err = co_await _Target->Push(pkt, stop);
      if (err) {
        if (err == Error(AppErrorCategory::kOperationAborted)) {
          continue;
        }
        if (err == Error(AppErrorCategory::kEndOfStream)) {
          co_return;
        }
        if (IsCriticalPipelineError(err)) {
          BOOST_LOG_TRIVIAL(error) << std::format("{} downstream error: {}", _Name, err.message());
          co_return;
        }
        BOOST_LOG_TRIVIAL(warning) << std::format("{} downstream error (non-critical): {}", _Name, err.message());
      }
    }
  }
}

SelectDispatchNode::SelectDispatchNode(std::string name, std::vector<std::shared_ptr<CrossThreadPacketQueue>> targets,
                                       DispatchHashPolicy policy, std::size_t requiredHeadroom,
                                       HashSelectorFn customSelector)
    : _Name(std::move(name)), _Targets(std::move(targets)), _Policy(policy), _RequiredHeadroom(requiredHeadroom),
      _CustomSelector(std::move(customSelector)),
      _Routed(_Targets.empty() ? nullptr : std::make_unique<std::atomic<uint64_t>[]>(_Targets.size())) {}

auto SelectDispatchNode::GetRequiredInputConstraint(std::type_index inputType) const
    -> std::optional<ConstraintBox> {
  if (inputType != std::type_index(typeid(Packet)) || _RequiredHeadroom == 0U) {
    return std::nullopt;
  }
  return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = _RequiredHeadroom});
}

auto SelectDispatchNode::SelectBucket(const Packet& packet) const -> uint32_t {
  const auto n = static_cast<uint32_t>(_Targets.size());
  if (n <= 1U) {
    return 0U;
  }
  const auto data = packet.Data();
  switch (_Policy) {
  case DispatchHashPolicy::kInnerFlowSymmetric:
    if (auto h = HashInnerFlow5Tuple(data, true); h.has_value()) {
      return JumpConsistentHash(*h, n);
    }
    return JumpConsistentHash(StableHash64(data), n);
  case DispatchHashPolicy::kInnerDestIp:
    if (auto h = HashInnerDestIp(data); h.has_value()) {
      return JumpConsistentHash(*h, n);
    }
    return JumpConsistentHash(StableHash64(data), n);
  case DispatchHashPolicy::kUdpDynMuxChannelId:
    if (auto cid = ExtractUdpDynMuxChannelId(data); cid.has_value()) {
      return static_cast<uint32_t>(*cid % n);
    }
    return 0U;
  case DispatchHashPolicy::kUdpMuxId:
    if (auto mid = ExtractUdpMuxId(data); mid.has_value()) {
      return static_cast<uint32_t>(*mid % n);
    }
    return 0U;
  case DispatchHashPolicy::kCustom:
    if (_CustomSelector) {
      return _CustomSelector(packet, n) % n;
    }
    return 0U;
  }
  return 0U;
}

auto SelectDispatchNode::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  if (_Targets.empty()) {
    _Dropped.fetch_add(1U, std::memory_order_relaxed);
    co_return ErrorCode{};
  }
  const uint32_t idx = SelectBucket(packet);
  auto& target = _Targets[idx];
  if (!target || !target->TryPush(std::move(packet))) {
    _Dropped.fetch_add(1U, std::memory_order_relaxed);
    co_return ErrorCode{};
  }
  _Routed[idx].fetch_add(1U, std::memory_order_relaxed);
  co_return ErrorCode{};
}

auto SelectDispatchNode::RoutedCount(uint32_t index) const noexcept -> uint64_t {
  if (!_Routed || index >= _Targets.size()) {
    return 0U;
  }
  return _Routed[index].load(std::memory_order_relaxed);
}

auto SelectDispatchNode::DroppedCount() const noexcept -> uint64_t {
  return _Dropped.load(std::memory_order_relaxed);
}

} // namespace gh
