#include "PipelineRoutingNodes.hpp"

#include <algorithm>
#include <format>
#include <utility>

#include <boost/log/trivial.hpp>

#include "Select.hpp"
#include "SelectPair.hpp"

namespace gh {

namespace {

auto ClonePacket(const Packet& src) -> Packet {
  Packet copy(src._Length, src._Offset);
  auto srcSpan = src.Data();
  auto dstSpan = copy.Data();
  std::ranges::copy(srcSpan, dstSpan.begin());
  if (src.HasMark()) {
    copy.SetMark(src._Mark);
  }
  return copy;
}

} // namespace

FanInNode::FanInNode(std::string name, std::shared_ptr<PipelineNode> output)
    : _Name(std::move(name)), _Output(std::move(output)) {}

auto FanInNode::Drain() -> Omni::Fiber::Coroutine<void> {
  auto guard = co_await _Mutex.Wait();
  co_return;
}

auto FanInNode::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  std::unique_ptr<Omni::Fiber::LockGuard> guard;
  while (!guard) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto [cancelFired, lockRes] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(_Mutex, [](std::unique_ptr<Omni::Fiber::LockGuard> lockGuard) { return lockGuard; }));
    if (cancelFired) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (lockRes.has_value()) {
      guard = std::move(lockRes.value());
    }
  }

  auto output = _Output;
  if (!output) {
    co_return ErrorCode{};
  }
  co_return co_await output->Push(packet, cancel);
}

auto FanInNode::PushBatch(std::span<Packet> packets, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (packets.empty()) {
    co_return ErrorCode{};
  }
  std::unique_ptr<Omni::Fiber::LockGuard> guard;
  while (!guard) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto [cancelFired, lockRes] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(_Mutex, [](std::unique_ptr<Omni::Fiber::LockGuard> lockGuard) { return lockGuard; }));
    if (cancelFired) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (lockRes.has_value()) {
      guard = std::move(lockRes.value());
    }
  }

  auto output = _Output;
  if (!output) {
    co_return ErrorCode{};
  }
  co_return co_await output->PushBatch(packets, cancel);
}

FanOutNode::FanOutNode(std::string name, bool isolateSecondaryErrors)
    : _Name(std::move(name)), _IsolateSecondaryErrors(isolateSecondaryErrors) {}

auto FanOutNode::AddTarget(std::shared_ptr<PipelineNode> target, bool isPrimary) -> PortId {
  PortId id = _NextPortId++;
  _Targets.emplace(id, TargetEntry{.Node = std::move(target), .IsPrimary = isPrimary});
  return id;
}

void FanOutNode::RemoveTarget(PortId portId) { _Targets.erase(portId); }

auto FanOutNode::GetTargets() const -> std::vector<std::shared_ptr<PipelineNode>> {
  std::vector<std::shared_ptr<PipelineNode>> result;
  result.reserve(_Targets.size());
  for (const auto& [id, entry] : _Targets) {
    result.push_back(entry.Node);
  }
  return result;
}

auto FanOutNode::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_Targets.empty()) {
    co_return ErrorCode{};
  }

  // Snapshot targets so callbacks or yields cannot invalidate iterators.
  std::shared_ptr<PipelineNode> primary;
  std::vector<std::shared_ptr<PipelineNode>> secondaries;
  secondaries.reserve(_Targets.size());

  for (const auto& [id, entry] : _Targets) {
    if (!entry.Node) {
      continue;
    }
    if (!primary && entry.IsPrimary) {
      primary = entry.Node;
    } else {
      secondaries.push_back(entry.Node);
    }
  }
  if (!primary && !secondaries.empty()) {
    primary = std::move(secondaries.back());
    secondaries.pop_back();
  }

  for (const auto& secondary : secondaries) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    Packet clone = ClonePacket(packet);
    auto err = co_await secondary->Push(clone, cancel);
    if (err) {
      if (!_IsolateSecondaryErrors) {
        co_return err;
      }
      BOOST_LOG_TRIVIAL(debug) << std::format("{} secondary target {} error (isolated): {}", _Name,
                                              secondary->GetName(), err.message());
    }
  }

  if (primary) {
    co_return co_await primary->Push(packet, cancel);
  }
  co_return ErrorCode{};
}

} // namespace gh
