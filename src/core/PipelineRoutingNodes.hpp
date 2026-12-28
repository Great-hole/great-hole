#pragma once

#include <cstdint>
#include <format>
#include <map>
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

// Direct-mode N -> 1 fan-in node.
// Serializes concurrent upstream Push() calls into a single downstream PipelineSink<Msg>
// using a selectable Omni::Fiber::Mutex with Cancel support.
template <typename Msg> class FanInNode final : public PipelineNodeBase, public PipelineSink<Msg> {
public:
  explicit FanInNode(std::string name, std::shared_ptr<PipelineSink<Msg>> output = nullptr)
      : _Name(std::move(name)), _Output(std::move(output)) {}
  ~FanInNode() override = default;

  FanInNode(const FanInNode&) = delete;
  auto operator=(const FanInNode&) -> FanInNode& = delete;
  FanInNode(FanInNode&&) = delete;
  auto operator=(FanInNode&&) -> FanInNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Output); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  auto Push(Msg& msg, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    std::unique_ptr<Omni::Fiber::LockGuard> guard;
    while (!guard) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto [cancelFired, lockRes] = co_await Omni::Fiber::Select(
          Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
          Omni::Fiber::SelectPair(_Mutex, [](std::unique_ptr<Omni::Fiber::LockGuard> g) { return g; }));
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
    co_return co_await output->Push(msg, cancel);
  }

  void SetOutput(std::shared_ptr<PipelineSink<Msg>> output) { _Output = std::move(output); }
  [[nodiscard]] auto GetOutput() const -> std::shared_ptr<PipelineSink<Msg>> { return _Output; }

  // Waits until any currently in-flight downstream Push() completes.
  auto Drain() -> Omni::Fiber::Coroutine<void> {
    auto guard = co_await _Mutex.Wait();
    co_return;
  }

private:
  std::string _Name;
  std::shared_ptr<PipelineSink<Msg>> _Output;
  Omni::Fiber::Mutex _Mutex;
};

namespace detail {

template <typename Msg> auto CloneMessage(const Msg& msg) -> Msg {
  if constexpr (requires(const Msg& m) { MessageTraits<Msg>::Clone(m); }) {
    return MessageTraits<Msg>::Clone(msg);
  } else {
    return msg;
  }
}

} // namespace detail

// Broadcast / Tee 1 -> N fan-out node.
// Clones messages to secondary targets and passes the original message to the primary target.
template <typename Msg> class FanOutNode final : public PipelineNodeBase, public PipelineSink<Msg> {
public:
  explicit FanOutNode(std::string name, bool isolateSecondaryErrors = true)
      : _Name(std::move(name)), _IsolateSecondaryErrors(isolateSecondaryErrors) {}
  ~FanOutNode() override = default;

  FanOutNode(const FanOutNode&) = delete;
  auto operator=(const FanOutNode&) -> FanOutNode& = delete;
  FanOutNode(FanOutNode&&) = delete;
  auto operator=(FanOutNode&&) -> FanOutNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Push(Msg& msg, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (_Targets.empty()) {
      co_return ErrorCode{};
    }

    // Snapshot targets so callbacks or yields cannot invalidate iterators.
    std::shared_ptr<PipelineSink<Msg>> primary;
    std::vector<std::shared_ptr<PipelineSink<Msg>>> secondaries;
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
      Msg clone = detail::CloneMessage(msg);
      auto err = co_await secondary->Push(clone, cancel);
      if (err) {
        if (!_IsolateSecondaryErrors) {
          co_return err;
        }
        auto base = std::dynamic_pointer_cast<PipelineNodeBase>(secondary);
        auto targetName = base ? base->GetName() : std::string("unknown");
        BOOST_LOG_TRIVIAL(debug) << std::format("{} secondary target {} error (isolated): {}", _Name, targetName,
                                                err.message());
      }
    }

    if (primary) {
      co_return co_await primary->Push(msg, cancel);
    }
    co_return ErrorCode{};
  }

  auto AddTarget(std::shared_ptr<PipelineSink<Msg>> target, bool isPrimary = false) -> PortId {
    PortId id = _NextPortId++;
    _Targets.emplace(id, TargetEntry{.Node = std::move(target), .IsPrimary = isPrimary});
    return id;
  }

  void RemoveTarget(PortId portId) { _Targets.erase(portId); }

  [[nodiscard]] auto GetTargets() const -> std::vector<std::shared_ptr<PipelineSink<Msg>>> {
    std::vector<std::shared_ptr<PipelineSink<Msg>>> result;
    result.reserve(_Targets.size());
    for (const auto& [id, entry] : _Targets) {
      result.push_back(entry.Node);
    }
    return result;
  }

  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    std::vector<PipelineEdgeInfo> result;
    result.reserve(_Targets.size());
    for (const auto& [id, entry] : _Targets) {
      if (auto edge = MakePipelineEdge(entry.Node); edge.has_value()) {
        result.push_back(std::move(*edge));
      }
    }
    return result;
  }

private:
  struct TargetEntry {
    std::shared_ptr<PipelineSink<Msg>> Node;
    bool IsPrimary = false;
  };

  std::string _Name;
  bool _IsolateSecondaryErrors = true;
  PortId _NextPortId = 1;
  std::map<PortId, TargetEntry> _Targets;
};

} // namespace gh
