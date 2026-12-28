#pragma once

#include <functional>
#include <memory>
#include <span>
#include <string>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"
#include "Packet.hpp"
#include "PipelineNode.hpp"

namespace gh {

// Pure single-caller adapter around gh::Endpoint.
// Contains no internal mutex or queue; use FanInNode before GetOutputSink()
// when multiple upstream fibers write to the same endpoint.
class EndpointNode final : public GraphWorkerNode, public std::enable_shared_from_this<EndpointNode> {
public:
  explicit EndpointNode(std::shared_ptr<Endpoint> endpoint, std::string name = {});
  ~EndpointNode() override = default;

  EndpointNode(const EndpointNode&) = delete;
  auto operator=(const EndpointNode&) -> EndpointNode& = delete;
  EndpointNode(EndpointNode&&) = delete;
  auto operator=(EndpointNode&&) -> EndpointNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string { return _Name; }
  [[nodiscard]] auto GetWorkerName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetEndpoint() const -> std::shared_ptr<Endpoint> { return _Endpoint; }
  [[nodiscard]] auto GetTrafficStats() const -> Interface::TrafficStats { return _TrafficStats; }

  auto GetOutputSink() -> std::shared_ptr<PipelineNode>;
  void SetReadTarget(std::shared_ptr<PipelineNode> target) { _ReadTarget = std::move(target); }
  [[nodiscard]] auto GetReadTarget() const -> std::shared_ptr<PipelineNode> { return _ReadTarget; }
  void SetOnEof(std::function<void()> callback) { _OnEof = std::move(callback); }

  void SwapEndpoint(std::shared_ptr<Endpoint> newEndpoint) { _Endpoint = std::move(newEndpoint); }

  auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> override;

private:
  class OutputSink final : public PipelineNode {
  public:
    explicit OutputSink(std::shared_ptr<EndpointNode> owner) : _Owner(std::move(owner)) {}

    [[nodiscard]] auto GetName() const -> std::string override { return _Owner->_Name + ":out"; }
    auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
    auto PushBatch(std::span<Packet> packets, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  private:
    std::shared_ptr<EndpointNode> _Owner;
  };

  std::shared_ptr<Endpoint> _Endpoint;
  std::string _Name;
  std::shared_ptr<PipelineNode> _ReadTarget;
  std::function<void()> _OnEof;
  std::weak_ptr<OutputSink> _OutputSink;
  Interface::TrafficStats _TrafficStats;
};

} // namespace gh
