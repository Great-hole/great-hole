#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <boost/asio.hpp>
#include <boost/asio/ip/address_v6.hpp>

#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointNode.hpp"
#include "EndpointTunSplitIp.hpp"
#include "EndpointUdpDynMux.hpp"
#include "FecConfig.hpp"
#include "Filter.hpp"
#include "InterfaceCommonTypes.hpp"
#include "MuxTransport.hpp"
#include "PipelineGraph.hpp"
#include "PipelineNode.hpp"
#include "RpcServiceBase.hpp"
#include "TunnelStatsLogger.hpp"

namespace gh {

class VpnServer : public RpcServiceBase, public UdpDynMux::ChannelNotification {
public:
  VpnServer(std::shared_ptr<EndpointTunSplitIp> tunSplit, std::shared_ptr<UdpDynMux> udpDynMux,
            std::shared_ptr<Filter> filter = {}, std::optional<FecConfig> fecConfig = std::nullopt);
  VpnServer(std::shared_ptr<EndpointTunSplitIp> tunSplit, std::shared_ptr<MuxTransport> transport,
            std::shared_ptr<Filter> filter = {}, std::optional<FecConfig> fecConfig = std::nullopt,
            std::shared_ptr<TunnelStatsLogger> statsLogger = nullptr);
  ~VpnServer() override;

  VpnServer(const VpnServer&) = delete;
  auto operator=(const VpnServer&) -> VpnServer& = delete;
  VpnServer(VpnServer&&) = delete;
  auto operator=(VpnServer&&) -> VpnServer& = delete;

  auto GetName() const -> std::string override;

  auto RegisterPeer(const UdpDynMux::PskType& psk, const std::vector<boost::asio::ip::address_v6>& ips)
      -> Omni::Fiber::Coroutine<void>;
  auto RegisterPeer(std::span<const uint8_t> psk, const std::vector<boost::asio::ip::address_v6>& ips)
      -> Omni::Fiber::Coroutine<void>;
  auto UnregisterPeer(const UdpDynMux::PskType& psk) -> Omni::Fiber::Coroutine<void>;
  auto UnregisterPeer(std::span<const uint8_t> psk) -> Omni::Fiber::Coroutine<void>;

  void SetStatsLogger(std::shared_ptr<TunnelStatsLogger> statsLogger);
  [[nodiscard]] auto GetStatsLogger() const noexcept -> const std::shared_ptr<TunnelStatsLogger>& {
    return _StatsLogger;
  }
  [[nodiscard]] auto GetPipelineGraph() const -> std::optional<Interface::GraphSnapshot>;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

  auto OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> override;
  auto OnChannelClosed(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> override;

private:
  struct PeerSession : public UdpDynMux::ChannelNotificationTarget, public std::enable_shared_from_this<PeerSession> {
    explicit PeerSession(std::vector<uint8_t> psk, std::vector<boost::asio::ip::address_v6> ips)
        : Psk(std::move(psk)), Ips(std::move(ips)) {}
    std::vector<uint8_t> Psk;
    std::vector<boost::asio::ip::address_v6> Ips;
    std::shared_ptr<gh::Endpoint> TransportChannel;
    std::shared_ptr<EndpointTunSplitIp::Channel> TunChannel;
    std::shared_ptr<EndpointNode> TunNode;
    std::shared_ptr<EndpointNode> TransportNode;
    std::shared_ptr<FecSession> FecSessionPtr;
    std::shared_ptr<GraphWorkerNode> FecEncodeWorker;
    std::shared_ptr<GraphWorkerNode> FecDecodeWorker;
  };

  auto CleanupPeerSession(PeerSession& endpoint, bool removeTransport) -> Omni::Fiber::Coroutine<void>;

  std::shared_ptr<EndpointTunSplitIp> _TunSplit;
  std::shared_ptr<MuxTransport> _Transport;
  std::shared_ptr<Filter> _Filter;
  std::optional<FecConfig> _FecConfig;
  std::shared_ptr<TunnelStatsLogger> _StatsLogger;
  std::shared_ptr<TunnelStatsLogger> _AttachedStatsWorker;
  std::shared_ptr<PipelineGraph> _Graph;

  std::map<std::vector<uint8_t>, std::shared_ptr<PeerSession>> _Endpoints;
};

} // namespace gh
