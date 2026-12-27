#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Mutex.hpp"
#include "Packet.hpp"
#include "PipelineNode.hpp"

namespace gh {

// Direct-mode N -> 1 fan-in node.
// Serializes concurrent upstream Push() calls into a single downstream PipelineNode
// using a selectable Omni::Fiber::Mutex with Cancel support.
class FanInNode final : public PipelineNode {
public:
  explicit FanInNode(std::string name, std::shared_ptr<PipelineNode> output = nullptr);
  ~FanInNode() override = default;

  FanInNode(const FanInNode&) = delete;
  auto operator=(const FanInNode&) -> FanInNode& = delete;
  FanInNode(FanInNode&&) = delete;
  auto operator=(FanInNode&&) -> FanInNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetDownstreamNodes() const -> std::vector<std::shared_ptr<PipelineNode>> override {
    if (_Output) {
      return {_Output};
    }
    return {};
  }
  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto PushBatch(std::span<Packet> packets, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  void SetOutput(std::shared_ptr<PipelineNode> output) { _Output = std::move(output); }
  [[nodiscard]] auto GetOutput() const -> std::shared_ptr<PipelineNode> { return _Output; }

  // Waits until any currently in-flight downstream Push() completes.
  auto Drain() -> Omni::Fiber::Coroutine<void>;

private:
  std::string _Name;
  std::shared_ptr<PipelineNode> _Output;
  Omni::Fiber::Mutex _Mutex;
};

// Broadcast / Tee 1 -> N fan-out node.
// Clones packets to secondary targets and passes the original packet to the primary target.
class FanOutNode final : public PipelineNode {
public:
  explicit FanOutNode(std::string name, bool isolateSecondaryErrors = true);
  ~FanOutNode() override = default;

  FanOutNode(const FanOutNode&) = delete;
  auto operator=(const FanOutNode&) -> FanOutNode& = delete;
  FanOutNode(FanOutNode&&) = delete;
  auto operator=(FanOutNode&&) -> FanOutNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  auto AddTarget(std::shared_ptr<PipelineNode> target, bool isPrimary = false) -> PortId;
  void RemoveTarget(PortId portId);
  [[nodiscard]] auto GetTargets() const -> std::vector<std::shared_ptr<PipelineNode>>;
  [[nodiscard]] auto GetDownstreamNodes() const -> std::vector<std::shared_ptr<PipelineNode>> override {
    return GetTargets();
  }

private:
  struct TargetEntry {
    std::shared_ptr<PipelineNode> Node;
    bool IsPrimary = false;
  };

  std::string _Name;
  bool _IsolateSecondaryErrors = true;
  PortId _NextPortId = 1;
  std::map<PortId, TargetEntry> _Targets;
};

} // namespace gh
