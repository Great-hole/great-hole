#include "PacketOperatorNode.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Mutex.hpp"
#include "Packet.hpp"
#include "PipelineConstraint.hpp"
#include "PipelineNode.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"

namespace gh {

namespace {

auto AcquireCancellableLock(Omni::Fiber::Mutex& mutex, Cancel& cancel)
    -> Omni::Fiber::Coroutine<std::unique_ptr<Omni::Fiber::LockGuard>> {
  std::unique_ptr<Omni::Fiber::LockGuard> guard;
  while (!guard) {
    if (cancel.IsTriggered()) {
      co_return nullptr;
    }
    auto [cancelFired, lockRes] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(mutex, [](std::unique_ptr<Omni::Fiber::LockGuard> lockGuard) { return lockGuard; }));
    if (cancelFired) {
      co_return nullptr;
    }
    if (lockRes.has_value()) {
      guard = std::move(lockRes.value());
    }
  }
  co_return guard;
}

void BumpAtomicMax(std::atomic<std::size_t>& target, std::size_t required) {
  auto current = target.load(std::memory_order_relaxed);
  while (required > current && !target.compare_exchange_weak(current, required, std::memory_order_relaxed)) {
  }
}

} // namespace

PacketOperatorNode::PacketOperatorNode(std::string name, std::shared_ptr<PacketOperator> op,
                                       boost::asio::any_io_executor executor,
                                       std::shared_ptr<PipelineSink<Packet>> output)
    : _Name(std::move(name)), _WorkerName(_Name + ":worker"), _Operator(std::move(op)), _Executor(std::move(executor)),
      _Output(std::move(output)), _Timer(_Executor) {}

auto PacketOperatorNode::GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> {
  if (auto edge = MakePipelineEdge(_Output); edge.has_value()) {
    return {std::move(*edge)};
  }
  return {};
}

auto PacketOperatorNode::TranslateForwardConstraint(const std::optional<ConstraintBox>& /*input*/,
                                                    const PipelineEdgeInfo& outEdge) const
    -> std::expected<ConstraintBox, ErrorCode> {
  // Operators construct or pad output packets independently of upstream input headroom.
  return outEdge.MakeDefaultConstraint();
}

auto PacketOperatorNode::TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                     const ConstraintBox& /*outConstraint*/,
                                                     std::type_index /*inputType*/) const
    -> std::expected<std::optional<ConstraintBox>, ErrorCode> {
  return std::nullopt;
}

auto PacketOperatorNode::OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                    const ConstraintBox& constraint) -> ErrorCode {
  if (const auto* pkt = constraint.TryGet<Packet>(); pkt != nullptr) {
    BumpAtomicMax(_OutHeadroom, pkt->RequiredHeadroom);
    if (_Operator) {
      _Operator->SetOutputHeadroom(_OutHeadroom.load(std::memory_order_relaxed));
    }
  }
  return ErrorCode{};
}

void PacketOperatorNode::Wake() {
  _ForceOnTimer = true;
  NotifyWorker();
}

void PacketOperatorNode::NotifyWorker() {
  if (_WakeEvent.has_value()) {
    _WakeEvent->Fire();
  }
  if (_ArmedDeadline.has_value()) {
    _Timer.cancel();
  }
}

void PacketOperatorNode::UpdateDeadlineFromPush(std::optional<PacketOperator::TimePoint> nextDeadline) {
  _NextDeadline = nextDeadline;
  if (!_NextDeadline.has_value()) {
    if (_ArmedDeadline.has_value()) {
      _Timer.cancel();
    }
    return;
  }
  if (!_ArmedDeadline.has_value() || *_NextDeadline < *_ArmedDeadline) {
    NotifyWorker();
  }
}

auto PacketOperatorNode::ForwardPackets(const std::string& callerName, PacketOperator::PacketList& packets,
                                        Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (packets.empty()) {
    co_return ErrorCode{};
  }
  auto guard = co_await AcquireCancellableLock(_WriteMutex, cancel);
  if (!guard) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto output = _Output;
  if (!output) {
    co_return ErrorCode{};
  }
  const PacketConstraint outConstraint{.RequiredHeadroom = _OutHeadroom.load(std::memory_order_relaxed)};
  for (auto& outPkt : packets) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    MessageTraits<Packet>::EnsureMessage(outConstraint, outPkt);
    auto err = co_await output->Push(outPkt, cancel);
    if (err) {
      if (err == Error(AppErrorCategory::kOperationAborted)) {
        co_return err;
      }
      if (IsCriticalPipelineError(err)) {
        BOOST_LOG_TRIVIAL(error) << std::format("{} downstream error: {}", callerName, err.message());
        co_return err;
      }
    }
  }
  co_return ErrorCode{};
}

auto PacketOperatorNode::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  if (!_Operator) {
    co_return ErrorCode{};
  }

  auto [packets, nextDeadline] = _Operator->OnPacket(std::move(packet), std::chrono::steady_clock::now());
  UpdateDeadlineFromPush(nextDeadline);
  co_return co_await ForwardPackets(_Name, packets, cancel);
}

auto PacketOperatorNode::RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> {
  if (!_Operator) {
    co_return;
  }

  // Run OnTimer once at startup to arm any initial deadline (e.g. idle keepalives/probes).
  {
    auto [packets, nextDeadline] = _Operator->OnTimer(std::chrono::steady_clock::now());
    _NextDeadline = nextDeadline;
    if (auto err = co_await ForwardPackets(_WorkerName, packets, stop); err) {
      co_return;
    }
  }

  while (!stop.IsTriggered()) {
    if (_ForceOnTimer) {
      _ForceOnTimer = false;
      auto [packets, nextDeadline] = _Operator->OnTimer(std::chrono::steady_clock::now());
      _NextDeadline = nextDeadline;
      if (auto err = co_await ForwardPackets(_WorkerName, packets, stop); err) {
        break;
      }
      continue;
    }

    if (!_NextDeadline.has_value()) {
      _WakeEvent.emplace();
      co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(stop.GetFiberCancelEvent(), [] -> void {}),
                                   Omni::Fiber::SelectPair(*_WakeEvent, [] -> void {}));
      _WakeEvent.reset();
      continue;
    }

    const auto now = std::chrono::steady_clock::now();
    if (now >= *_NextDeadline) {
      _NextDeadline = std::nullopt;
      auto [packets, nextDeadline] = _Operator->OnTimer(now);
      _NextDeadline = nextDeadline;
      if (auto err = co_await ForwardPackets(_WorkerName, packets, stop); err) {
        break;
      }
      continue;
    }

    const auto target = *_NextDeadline;
    _ArmedDeadline = target;
    _Timer.expires_at(target);
    auto [waitErr] = co_await _Timer.async_wait(stop.AsioSlot()());
    _ArmedDeadline = std::nullopt;

    if (stop.IsTriggered()) {
      break;
    }
    if (!waitErr && !_ForceOnTimer && _NextDeadline.has_value() && *_NextDeadline <= target) {
      const auto fireTime = std::max(std::chrono::steady_clock::now(), *_NextDeadline);
      _NextDeadline = std::nullopt;
      auto [packets, nextDeadline] = _Operator->OnTimer(fireTime);
      _NextDeadline = nextDeadline;
      if (auto err = co_await ForwardPackets(_WorkerName, packets, stop); err) {
        break;
      }
    }
  }

  _ArmedDeadline = std::nullopt;
  co_return;
}

} // namespace gh
