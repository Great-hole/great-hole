#pragma once

#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "Cancel.hpp"
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "DnsPacketEndpoint.hpp"
#include "ErrorCode.hpp"
#include "Packet.hpp"
#include "PacketConstraint.hpp"
#include "PipelineNode.hpp"
#include "RoutingMode.hpp"

namespace gh {

class VpnClientSession;

// Selective fan-out (1 -> 1 of N) outbound router for VpnClient.
// Evaluates ConnectionTracker + RoutingMode and forwards zero-copy inline to the
// target VPN session branch or a pre-registered DnsPacketEndpoint branch.
// Performs zero control-plane calls on the datapath.
class VpnOutboundNode final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  VpnOutboundNode(std::string name, ConnectionTracker& tracker, RoutingMode& routingMode,
                  const std::set<std::shared_ptr<VpnClientSession>, std::owner_less<>>& sessions);
  ~VpnOutboundNode() override = default;

  VpnOutboundNode(const VpnOutboundNode&) = delete;
  auto operator=(const VpnOutboundNode&) -> VpnOutboundNode& = delete;
  VpnOutboundNode(VpnOutboundNode&&) = delete;
  auto operator=(VpnOutboundNode&&) -> VpnOutboundNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override;
  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  // Control-plane local endpoint registry (lock-free read on single-threaded executor).
  void RegisterLocalBranch(const std::weak_ptr<DnsPacketEndpoint>& endpoint,
                           std::shared_ptr<PipelineSink<Packet>> sink);
  void UnregisterLocalBranch(const std::weak_ptr<DnsPacketEndpoint>& endpoint);
  void ClearLocalBranches();

private:
  auto RouteByMark(Packet& packet, Cancel& cancel, const std::shared_ptr<ConnectionMark>& resolvedMark)
      -> Omni::Fiber::Coroutine<ErrorCode>;

  std::string _Name;
  ConnectionTracker& _ConnectionTracker;
  RoutingMode& _RoutingMode;
  const std::set<std::shared_ptr<VpnClientSession>, std::owner_less<>>& _Sessions;
  std::map<std::weak_ptr<DnsPacketEndpoint>, std::shared_ptr<PipelineSink<Packet>>,
           std::owner_less<std::weak_ptr<DnsPacketEndpoint>>>
      _LocalBranches;
};

// Per-branch inbound conntrack & reverse-NAT node feeding a FanInNode<Packet> input port.
class VpnInboundNode final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  VpnInboundNode(std::string name, ConnectionTracker& tracker, RoutingMode& routingMode,
                 std::weak_ptr<VpnClientSession> session, std::shared_ptr<PipelineSink<Packet>> next);
  ~VpnInboundNode() override = default;

  VpnInboundNode(const VpnInboundNode&) = delete;
  auto operator=(const VpnInboundNode&) -> VpnInboundNode& = delete;
  VpnInboundNode(VpnInboundNode&&) = delete;
  auto operator=(VpnInboundNode&&) -> VpnInboundNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Next); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }
  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  std::string _Name;
  ConnectionTracker& _ConnectionTracker;
  RoutingMode& _RoutingMode;
  std::weak_ptr<VpnClientSession> _Session;
  std::shared_ptr<PipelineSink<Packet>> _Next;
};

} // namespace gh
