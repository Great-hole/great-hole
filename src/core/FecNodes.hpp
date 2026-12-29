#pragma once

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <typeindex>
#include <vector>

#include <boost/asio/any_io_executor.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "FecCodec.hpp"
#include "Mutex.hpp"
#include "Packet.hpp"
#include "PipelineNode.hpp"

namespace gh {

// Stateful FEC encoder node for PipelineGraph.
// Accepts inner L3 packets via Push(), emits systematic source/small frames immediately,
// and drains timeout batch flushes, paced repairs, and PING/FEEDBACK control frames via RunWorker().
// Serializes codec access and downstream Push() calls with a Select-cancellable Omni::Fiber::Mutex.
class FecEncodeNode final : public PipelineNodeBase, public PipelineSink<Packet>,
                            public PipelineSink<std::span<Packet>>, public GraphWorkerNode {
public:
  FecEncodeNode(std::string name, std::shared_ptr<FecSession> session, boost::asio::any_io_executor executor,
                std::shared_ptr<PipelineSink<Packet>> output = nullptr);
  ~FecEncodeNode() override = default;

  FecEncodeNode(const FecEncodeNode&) = delete;
  auto operator=(const FecEncodeNode&) -> FecEncodeNode& = delete;
  FecEncodeNode(FecEncodeNode&&) = delete;
  auto operator=(FecEncodeNode&&) -> FecEncodeNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetWorkerName() const -> std::string override { return _WorkerName; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override;
  [[nodiscard]] auto TranslateBackwardConstraint(const PipelineEdgeInfo& outEdge, const ConstraintBox& outConstraint,
                                                 std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> override;
  auto OnResolvedOutputConstraint(const PipelineEdgeInfo& outEdge, const ConstraintBox& constraint)
      -> ErrorCode override;

  void SetOutput(std::shared_ptr<PipelineSink<Packet>> output) {
    _Output = std::move(output);
    if (_Output) {
      _BatchOutput.reset();
    }
  }
  void SetBatchOutput(std::shared_ptr<PipelineSink<std::span<Packet>>> output) {
    _BatchOutput = std::move(output);
    if (_BatchOutput) {
      _Output.reset();
    }
  }
  [[nodiscard]] auto GetOutput() const -> std::shared_ptr<PipelineSink<Packet>> { return _Output; }
  [[nodiscard]] auto GetBatchOutput() const -> std::shared_ptr<PipelineSink<std::span<Packet>>> {
    return _BatchOutput;
  }
  [[nodiscard]] auto GetSession() const -> const std::shared_ptr<FecSession>& { return _Session; }
  [[nodiscard]] auto GetMetricsSnapshot() const -> FecMetricsSnapshot { return _Session->Snapshot(); }
  [[nodiscard]] auto GetOutHeadroom() const -> std::size_t { return _OutHeadroom.load(std::memory_order_relaxed); }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> override;

private:
  std::string _Name;
  std::string _WorkerName;
  std::shared_ptr<FecSession> _Session;
  boost::asio::any_io_executor _Executor;
  std::shared_ptr<PipelineSink<Packet>> _Output;
  std::shared_ptr<PipelineSink<std::span<Packet>>> _BatchOutput;
  std::atomic<std::size_t> _OutHeadroom{0};
  std::unique_ptr<FecCodec> _Codec;
  std::vector<Packet> _BatchEmitted;
  Omni::Fiber::Mutex _Mutex;
};

// Stateful FEC decoder node for PipelineGraph.
// Accepts outer FEC wire frames via Push(), consumes PING/FEEDBACK control frames silently,
// delivers direct/recovered inner L3 packets downstream, and runs reorder-holdback / stale-batch
// maintenance via RunWorker().
class FecDecodeNode final : public PipelineNodeBase, public PipelineSink<Packet>,
                            public PipelineSink<std::span<Packet>>, public GraphWorkerNode {
public:
  FecDecodeNode(std::string name, std::shared_ptr<FecSession> session, boost::asio::any_io_executor executor,
                std::shared_ptr<PipelineSink<Packet>> output = nullptr);
  ~FecDecodeNode() override = default;

  FecDecodeNode(const FecDecodeNode&) = delete;
  auto operator=(const FecDecodeNode&) -> FecDecodeNode& = delete;
  FecDecodeNode(FecDecodeNode&&) = delete;
  auto operator=(FecDecodeNode&&) -> FecDecodeNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetWorkerName() const -> std::string override { return _WorkerName; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override;
  [[nodiscard]] auto TranslateBackwardConstraint(const PipelineEdgeInfo& outEdge, const ConstraintBox& outConstraint,
                                                 std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> override;
  auto OnResolvedOutputConstraint(const PipelineEdgeInfo& outEdge, const ConstraintBox& constraint)
      -> ErrorCode override;

  void SetOutput(std::shared_ptr<PipelineSink<Packet>> output) {
    _Output = std::move(output);
    if (_Output) {
      _BatchOutput.reset();
    }
  }
  void SetBatchOutput(std::shared_ptr<PipelineSink<std::span<Packet>>> output) {
    _BatchOutput = std::move(output);
    if (_BatchOutput) {
      _Output.reset();
    }
  }
  [[nodiscard]] auto GetOutput() const -> std::shared_ptr<PipelineSink<Packet>> { return _Output; }
  [[nodiscard]] auto GetBatchOutput() const -> std::shared_ptr<PipelineSink<std::span<Packet>>> {
    return _BatchOutput;
  }
  [[nodiscard]] auto GetSession() const -> const std::shared_ptr<FecSession>& { return _Session; }
  [[nodiscard]] auto GetMetricsSnapshot() const -> FecMetricsSnapshot { return _Session->Snapshot(); }
  [[nodiscard]] auto GetOutHeadroom() const -> std::size_t { return _OutHeadroom.load(std::memory_order_relaxed); }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> override;

private:
  std::string _Name;
  std::string _WorkerName;
  std::shared_ptr<FecSession> _Session;
  boost::asio::any_io_executor _Executor;
  std::shared_ptr<PipelineSink<Packet>> _Output;
  std::shared_ptr<PipelineSink<std::span<Packet>>> _BatchOutput;
  std::atomic<std::size_t> _OutHeadroom{0};
  std::unique_ptr<FecCodec> _Codec;
  std::vector<Packet> _BatchEmitted;
  Omni::Fiber::Mutex _Mutex;
};

} // namespace gh
