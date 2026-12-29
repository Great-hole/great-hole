#pragma once

#include <atomic>
#include <cstddef>
#include <functional>
#include <limits>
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
// Contains no internal mutex or queue; use FanInNode<Msg> before GetOutputSink()/GetBatchOutputSink()
// when multiple upstream fibers write to the same endpoint.
class EndpointNode final : public GraphWorkerNode, public std::enable_shared_from_this<EndpointNode> {
public:
  static constexpr std::size_t kDefaultReadBatchSize = 32;

  explicit EndpointNode(std::shared_ptr<Endpoint> endpoint, std::string name = {},
                        std::size_t availableReadHeadroom = std::numeric_limits<std::size_t>::max(),
                        std::size_t readBatchSize = kDefaultReadBatchSize);
  ~EndpointNode() override = default;

  EndpointNode(const EndpointNode&) = delete;
  auto operator=(const EndpointNode&) -> EndpointNode& = delete;
  EndpointNode(EndpointNode&&) = delete;
  auto operator=(EndpointNode&&) -> EndpointNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string { return _Name; }
  [[nodiscard]] auto GetWorkerName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetEndpoint() const -> std::shared_ptr<Endpoint> { return _Endpoint; }
  [[nodiscard]] auto GetTrafficStats() const -> Interface::TrafficStats { return _TrafficStats; }

  [[nodiscard]] auto GetReadHeadroom() const -> std::size_t { return _ReadHeadroom.load(std::memory_order_relaxed); }
  void SetReadHeadroom(std::size_t headroom) {
    _ReadHeadroom.store(headroom, std::memory_order_relaxed);
    if (_Endpoint) {
      _Endpoint->SetReadHeadroom(headroom);
    }
  }
  void BumpReadHeadroom(std::size_t required) {
    auto current = _ReadHeadroom.load(std::memory_order_relaxed);
    while (required > current &&
           !_ReadHeadroom.compare_exchange_weak(current, required, std::memory_order_relaxed)) {
    }
    if (_Endpoint) {
      _Endpoint->SetReadHeadroom(_ReadHeadroom.load(std::memory_order_relaxed));
    }
  }
  [[nodiscard]] auto GetAvailableReadHeadroom() const -> std::size_t { return _AvailableReadHeadroom; }
  void SetAvailableReadHeadroom(std::size_t cap) { _AvailableReadHeadroom = cap; }
  [[nodiscard]] auto GetReadBatchSize() const -> std::size_t { return _ReadBatchSize; }
  [[nodiscard]] auto GetEffectiveReadBatchSize() const -> std::size_t {
    return _EffectiveReadBatchSize.load(std::memory_order_relaxed);
  }
  void SetEffectiveReadBatchSize(std::size_t batchSize) {
    _EffectiveReadBatchSize.store(batchSize > 0 ? batchSize : 1, std::memory_order_relaxed);
  }

  auto GetOutputSink() -> std::shared_ptr<PipelineSink<Packet>>;
  auto GetBatchOutputSink() -> std::shared_ptr<PipelineSink<std::span<Packet>>>;
  void SetReadTarget(std::shared_ptr<PipelineSink<Packet>> target) {
    _ReadTarget = std::move(target);
    if (_ReadTarget) {
      _BatchReadTarget.reset();
    }
  }
  void SetBatchReadTarget(std::shared_ptr<PipelineSink<std::span<Packet>>> target) {
    _BatchReadTarget = std::move(target);
    if (_BatchReadTarget) {
      _ReadTarget.reset();
    }
  }
  [[nodiscard]] auto GetReadTarget() const -> std::shared_ptr<PipelineSink<Packet>> { return _ReadTarget; }
  [[nodiscard]] auto GetBatchReadTarget() const -> std::shared_ptr<PipelineSink<std::span<Packet>>> {
    return _BatchReadTarget;
  }
  void SetOnEof(std::function<void()> callback) { _OnEof = std::move(callback); }

  void SwapEndpoint(std::shared_ptr<Endpoint> newEndpoint) {
    _Endpoint = std::move(newEndpoint);
    if (_Endpoint) {
      _Endpoint->SetReadHeadroom(_ReadHeadroom.load(std::memory_order_relaxed));
    }
  }

  auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> override;

private:
  class OutputSink final : public PipelineNodeBase,
                           public PipelineSink<Packet>,
                           public PipelineSink<std::span<Packet>> {
  public:
    explicit OutputSink(std::shared_ptr<EndpointNode> owner) : _Owner(std::move(owner)) {}

    [[nodiscard]] auto GetName() const -> std::string override { return _Owner->_Name + ":out"; }
    [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
        -> std::optional<ConstraintBox> override;
    auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
    auto Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  private:
    std::shared_ptr<EndpointNode> _Owner;
  };

  auto GetOrCreateOutputSink() -> std::shared_ptr<OutputSink>;

  std::shared_ptr<Endpoint> _Endpoint;
  std::string _Name;
  std::shared_ptr<PipelineSink<Packet>> _ReadTarget;
  std::shared_ptr<PipelineSink<std::span<Packet>>> _BatchReadTarget;
  std::function<void()> _OnEof;
  std::weak_ptr<OutputSink> _OutputSink;
  std::atomic<std::size_t> _ReadHeadroom{0};
  std::size_t _AvailableReadHeadroom = std::numeric_limits<std::size_t>::max();
  std::size_t _ReadBatchSize = kDefaultReadBatchSize;
  std::atomic<std::size_t> _EffectiveReadBatchSize{kDefaultReadBatchSize};
  Interface::TrafficStats _TrafficStats;
};

} // namespace gh
