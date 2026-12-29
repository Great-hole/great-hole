#pragma once

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <typeindex>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/steady_timer.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Event.hpp"
#include "Mutex.hpp"
#include "Packet.hpp"
#include "PacketOperator.hpp"
#include "PipelineNode.hpp"

namespace gh {

// Generic PipelineGraph node hosting a synchronous PacketOperator.
//
// Execution model (cooperative OmniFiber):
// - Push() invokes PacketOperator::OnPacket() synchronously in the upstream read fiber
//   (no extra fiber hop, no mutex around the algorithm).
// - RunWorker() owns a single deadline-driven steady_timer + wake Event (zero idle polling)
//   and invokes PacketOperator::OnTimer() when deadlines expire or Wake() is called.
// - Downstream _Output->Push() calls from Push() and RunWorker() are serialized with a
//   Select-cancellable Omni::Fiber::Mutex so the node can feed EndpointNode::OutputSink directly.
class PacketOperatorNode final : public PipelineNodeBase, public PipelineSink<Packet>, public GraphWorkerNode {
public:
  PacketOperatorNode(std::string name, std::shared_ptr<PacketOperator> op, boost::asio::any_io_executor executor,
                     std::shared_ptr<PipelineSink<Packet>> output = nullptr);
  ~PacketOperatorNode() override = default;

  PacketOperatorNode(const PacketOperatorNode&) = delete;
  auto operator=(const PacketOperatorNode&) -> PacketOperatorNode& = delete;
  PacketOperatorNode(PacketOperatorNode&&) = delete;
  auto operator=(PacketOperatorNode&&) -> PacketOperatorNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetWorkerName() const -> std::string override { return _WorkerName; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override;

  [[nodiscard]] auto TranslateForwardConstraint(const std::optional<ConstraintBox>& input,
                                                const PipelineEdgeInfo& outEdge) const
      -> std::expected<ConstraintBox, ErrorCode> override;
  [[nodiscard]] auto TranslateBackwardConstraint(const PipelineEdgeInfo& outEdge, const ConstraintBox& outConstraint,
                                                 std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> override;
  auto OnResolvedOutputConstraint(const PipelineEdgeInfo& outEdge, const ConstraintBox& constraint)
      -> ErrorCode override;

  void SetOutput(std::shared_ptr<PipelineSink<Packet>> output) { _Output = std::move(output); }
  [[nodiscard]] auto GetOutput() const -> std::shared_ptr<PipelineSink<Packet>> { return _Output; }
  [[nodiscard]] auto GetOperator() const -> const std::shared_ptr<PacketOperator>& { return _Operator; }
  [[nodiscard]] auto GetOutHeadroom() const -> std::size_t { return _OutHeadroom.load(std::memory_order_relaxed); }

  // Wakes RunWorker() immediately to invoke PacketOperator::OnTimer() (e.g. for cross-direction
  // session events such as FEC PING echo / feedback or congestion-control ACK opening CWND).
  void Wake();

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> override;

private:
  void UpdateDeadlineFromPush(std::optional<PacketOperator::TimePoint> nextDeadline);
  void NotifyWorker();
  auto ForwardPackets(const std::string& callerName, PacketOperator::PacketList& packets, Cancel& cancel)
      -> Omni::Fiber::Coroutine<ErrorCode>;

  std::string _Name;
  std::string _WorkerName;
  std::shared_ptr<PacketOperator> _Operator;
  boost::asio::any_io_executor _Executor;
  std::shared_ptr<PipelineSink<Packet>> _Output;
  std::atomic<std::size_t> _OutHeadroom{0};

  boost::asio::steady_timer _Timer;
  std::optional<Omni::Fiber::Event<void>> _WakeEvent;
  std::optional<PacketOperator::TimePoint> _NextDeadline;
  std::optional<PacketOperator::TimePoint> _ArmedDeadline;
  bool _ForceOnTimer = false;

  Omni::Fiber::Mutex _WriteMutex;
};

} // namespace gh
