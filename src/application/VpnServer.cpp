#include "VpnServer.hpp"

#include <format>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/asio/ip/address_v6.hpp>
#include <boost/log/trivial.hpp>

#include "FecCodec.hpp"
#include "FecNodes.hpp"
#include "PipelineNode.hpp"
#include "TransportAuth.hpp"

namespace gh {

VpnServer::VpnServer(std::shared_ptr<EndpointTunSplitIp> tunSplit, std::shared_ptr<UdpDynMux> udpDynMux,
                     std::shared_ptr<Filter> filter, std::optional<FecConfig> fecConfig)
    : VpnServer(std::move(tunSplit),
                udpDynMux ? std::shared_ptr<MuxTransport>(std::make_shared<UdpDynMuxMuxTransport>(std::move(udpDynMux)))
                          : nullptr,
                std::move(filter), fecConfig) {}

VpnServer::VpnServer(std::shared_ptr<EndpointTunSplitIp> tunSplit, std::shared_ptr<MuxTransport> transport,
                     std::shared_ptr<Filter> filter, std::optional<FecConfig> fecConfig,
                     std::shared_ptr<TunnelStatsLogger> statsLogger)
    : _TunSplit(std::move(tunSplit)), _Transport(std::move(transport)), _Filter(std::move(filter)),
      _FecConfig(fecConfig), _StatsLogger(std::move(statsLogger)) {
  if (_Transport) {
    _Transport->SetChannelNotification(*this);
    if (_StatsLogger) {
      _StatsLogger->WatchMuxTransport(_Transport);
    }
  }
}

void VpnServer::SetStatsLogger(std::shared_ptr<TunnelStatsLogger> statsLogger) {
  if (_State != State::kNone) {
    if (_AttachedStatsWorker && statsLogger != _AttachedStatsWorker) {
      throw std::logic_error(
          "VpnServer::SetStatsLogger: cannot replace or detach stats logger owned by running VpnServer");
    }
    if (statsLogger && statsLogger->GetState() == ServiceBase::State::kNone && !statsLogger->IsSamplingActive()) {
      throw std::logic_error("VpnServer::SetStatsLogger: cannot attach unstarted stats logger after Start()");
    }
  }
  _StatsLogger = std::move(statsLogger);
  if (_StatsLogger) {
    if (_Transport) {
      _StatsLogger->WatchMuxTransport(_Transport);
    }
    for (const auto& [psk, endpoint] : _Endpoints) {
      (void)psk;
      if (!endpoint) {
        continue;
      }
      if (endpoint->TunNode) {
        _StatsLogger->WatchEndpointNode(endpoint->TunNode);
      }
      if (endpoint->TransportChannel) {
        _StatsLogger->WatchEndpoint(endpoint->TransportChannel);
      }
      if (endpoint->FecSessionPtr) {
        _StatsLogger->WatchFecSession(endpoint->FecSessionPtr);
      }
    }
  }
}

VpnServer::~VpnServer() {
  if (_Transport) {
    _Transport->SetChannelNotification(UdpDynMux::_NoopChannelNotification);
  }
}

auto VpnServer::CleanupPeerSession(PeerSession& endpoint, bool removeTransport) -> Omni::Fiber::Coroutine<void> {
  std::shared_ptr<Endpoint> transportChannel;
  if (removeTransport) {
    transportChannel = std::move(endpoint.TransportChannel);
  }
  if (transportChannel && _Transport) {
    co_await _Transport->RemoveMuxChannel(std::move(transportChannel));
  }

  auto tunNode = std::move(endpoint.TunNode);
  auto transportNode = std::move(endpoint.TransportNode);
  auto fecEncode = std::move(endpoint.FecEncodeWorker);
  auto fecDecode = std::move(endpoint.FecDecodeWorker);
  endpoint.FecSessionPtr.reset();
  auto tunChannel = std::move(endpoint.TunChannel);

  if (tunNode || transportNode || fecEncode || fecDecode) {
    if (_Graph) {
      if (tunNode) {
        co_await _Graph->DetachEndpoint(tunNode);
      }
      if (transportNode) {
        co_await _Graph->DetachEndpoint(transportNode);
      }
      if (fecEncode) {
        co_await _Graph->DetachWorker(fecEncode);
      }
      if (fecDecode) {
        co_await _Graph->DetachWorker(fecDecode);
      }
    }
  }
  if (tunChannel && _TunSplit) {
    co_await _TunSplit->RemoveChannel(std::move(tunChannel));
  }
}

auto VpnServer::RegisterPeer(const UdpDynMux::PskType& psk, const std::vector<boost::asio::ip::address_v6>& ips)
    -> Omni::Fiber::Coroutine<void> {
  co_await RegisterPeer(std::span<const uint8_t>(psk), ips);
}

auto VpnServer::RegisterPeer(std::span<const uint8_t> psk, const std::vector<boost::asio::ip::address_v6>& ips)
    -> Omni::Fiber::Coroutine<void> {
  if (psk.size() < kMinTransportPskSize || psk.size() > kMaxTransportPskSize) {
    throw std::invalid_argument("VpnServer::RegisterPeer: PSK must be 16..64 bytes");
  }
  std::vector<uint8_t> pskKey(psk.begin(), psk.end());
  if (auto existing = _Endpoints.find(pskKey); existing != _Endpoints.end()) {
    auto oldEndpoint = std::move(existing->second);
    _Endpoints.erase(existing);
    if (_State == State::kRunning || _State == State::kStarting) {
      co_await CleanupPeerSession(*oldEndpoint, true);
    }
  }

  auto endpoint = std::make_shared<PeerSession>(pskKey, ips);
  _Endpoints[pskKey] = endpoint;
  if ((_State == State::kRunning || _State == State::kStarting) && _Transport) {
    auto channel = co_await _Transport->CreateMuxChannel(endpoint->Psk, *endpoint);
    auto iter = _Endpoints.find(pskKey);
    if (iter == _Endpoints.end() || iter->second != endpoint) {
      if (channel) {
        co_await _Transport->RemoveMuxChannel(std::move(channel));
      }
      co_return;
    }
    endpoint->TransportChannel = std::move(channel);
  }
  co_return;
}

auto VpnServer::UnregisterPeer(const UdpDynMux::PskType& psk) -> Omni::Fiber::Coroutine<void> {
  co_await UnregisterPeer(std::span<const uint8_t>(psk));
}

auto VpnServer::UnregisterPeer(std::span<const uint8_t> psk) -> Omni::Fiber::Coroutine<void> {
  std::vector<uint8_t> pskKey(psk.begin(), psk.end());
  if (auto iterator = _Endpoints.find(pskKey); iterator != _Endpoints.end()) {
    auto endpoint = std::move(iterator->second);
    _Endpoints.erase(iterator);
    if (_State == State::kRunning || _State == State::kStarting) {
      co_await CleanupPeerSession(*endpoint, true);
    }
  }
  co_return;
}

auto VpnServer::GetPipelineGraph() const -> std::optional<Interface::GraphSnapshot> {
  if (!_Graph) {
    return std::nullopt;
  }
  return _Graph->GetSnapshot();
}

auto VpnServer::OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> {
  if (_State != State::kRunning && _State != State::kStarting) {
    co_return;
  }
  auto ep = dynamic_cast<VpnServer::PeerSession&>(target).shared_from_this();
  const auto chName = ep->TransportChannel ? ep->TransportChannel->GetName() : std::string("unknown");
  BOOST_LOG_TRIVIAL(info) << "VpnServer: client channel established: " << chName;
  co_await RunInService([this, ep]() mutable -> Omni::Fiber::Coroutine<void> {
    if ((_State != State::kRunning && _State != State::kStarting) || !_Graph || !ep->TransportChannel) {
      co_return;
    }
    auto regIt = _Endpoints.find(ep->Psk);
    if (regIt == _Endpoints.end() || regIt->second != ep) {
      co_return;
    }

    if (ep->TunNode || ep->TransportNode || ep->FecEncodeWorker || ep->FecDecodeWorker || ep->TunChannel) {
      BOOST_LOG_TRIVIAL(warning) << "VpnServer: Client session already exists, cleaning up old session";
      co_await CleanupPeerSession(*ep, false);
    }

    BOOST_LOG_TRIVIAL(info) << "VpnServer: Creating split IP tunnel channel for client";
    auto tunChannel = co_await _TunSplit->CreateChannel(ep->Ips);
    if (!tunChannel) {
      BOOST_LOG_TRIVIAL(error) << "VpnServer: Failed to create TunSplitIp channel for client";
      co_return;
    }

    regIt = _Endpoints.find(ep->Psk);
    if ((_State != State::kRunning && _State != State::kStarting) || !_Graph || !ep->TransportChannel ||
        regIt == _Endpoints.end() || regIt->second != ep) {
      co_await _TunSplit->RemoveChannel(std::move(tunChannel));
      co_return;
    }

    std::shared_ptr<Filter> peerFilter;
    if (_Filter) {
      peerFilter = _Filter->Clone();
      if (!peerFilter) {
        peerFilter = _Filter;
      }
    }

    const auto transportName = ep->TransportChannel->GetName();
    BOOST_LOG_TRIVIAL(info) << "VpnServer: Attaching bidirectional session nodes to PipelineGraph";
    auto tunNode = std::make_shared<EndpointNode>(tunChannel, std::format("VpnServer:tun[{}]", tunChannel->GetName()));
    auto transportNode =
        std::make_shared<EndpointNode>(ep->TransportChannel, std::format("VpnServer:transport[{}]", transportName));

    std::shared_ptr<PipelineSink<Packet>> wireOut = transportNode->GetOutputSink();
    if (peerFilter) {
      wireOut = std::make_shared<FilterNode>(std::format("VpnServer:filter-out[{}]", transportName), peerFilter,
                                             std::move(wireOut), false);
    }

    std::shared_ptr<PipelineSink<Packet>> tunToTransport = wireOut;
    std::shared_ptr<FecSession> fecSession;
    std::shared_ptr<FecEncodeNode> fecEncode;
    std::shared_ptr<FecDecodeNode> fecDecode;
    if (_FecConfig.has_value() && _Transport) {
      fecSession = std::make_shared<FecSession>(*_FecConfig);
      const auto exec = _Transport->GetResolveFor().GetExecutor();
      fecEncode = std::make_shared<FecEncodeNode>(std::format("VpnServer:fec-enc[{}]", transportName), fecSession, exec,
                                                  std::move(wireOut));
      tunToTransport = fecEncode;
      fecDecode = std::make_shared<FecDecodeNode>(std::format("VpnServer:fec-dec[{}]", transportName), fecSession, exec,
                                                  tunNode->GetOutputSink());
    }

    std::shared_ptr<PipelineSink<Packet>> transportToTun =
        fecDecode ? std::static_pointer_cast<PipelineSink<Packet>>(fecDecode) : tunNode->GetOutputSink();
    if (peerFilter) {
      transportToTun = std::make_shared<FilterNode>(std::format("VpnServer:filter-in[{}]", transportName), peerFilter,
                                                    std::move(transportToTun), true);
    }

    if (fecEncode) {
      auto errEnc = co_await _Graph->AttachWorker(fecEncode);
      if (errEnc) {
        BOOST_LOG_TRIVIAL(error) << "VpnServer: Failed to attach FEC encode worker: " << errEnc.message();
        co_await _TunSplit->RemoveChannel(tunChannel);
        co_return;
      }
    }
    if (fecDecode) {
      auto errDec = co_await _Graph->AttachWorker(fecDecode);
      if (errDec) {
        BOOST_LOG_TRIVIAL(error) << "VpnServer: Failed to attach FEC decode worker: " << errDec.message();
        if (fecEncode) {
          co_await _Graph->DetachWorker(fecEncode);
        }
        co_await _TunSplit->RemoveChannel(tunChannel);
        co_return;
      }
    }

    auto errTun = co_await _Graph->AttachEndpoint(tunNode, std::move(tunToTransport));
    if (errTun) {
      BOOST_LOG_TRIVIAL(error) << "VpnServer: Failed to attach tun endpoint node: " << errTun.message();
      if (fecDecode) {
        co_await _Graph->DetachWorker(fecDecode);
      }
      if (fecEncode) {
        co_await _Graph->DetachWorker(fecEncode);
      }
      co_await _TunSplit->RemoveChannel(tunChannel);
      co_return;
    }

    auto errTransport = co_await _Graph->AttachEndpoint(transportNode, std::move(transportToTun));
    if (errTransport) {
      BOOST_LOG_TRIVIAL(error) << "VpnServer: Failed to attach transport endpoint node: " << errTransport.message();
      co_await _Graph->DetachEndpoint(tunNode);
      if (fecDecode) {
        co_await _Graph->DetachWorker(fecDecode);
      }
      if (fecEncode) {
        co_await _Graph->DetachWorker(fecEncode);
      }
      co_await _TunSplit->RemoveChannel(tunChannel);
      co_return;
    }

    if (_StatsLogger) {
      _StatsLogger->WatchEndpointNode(tunNode);
      _StatsLogger->WatchEndpoint(ep->TransportChannel);
      if (fecSession) {
        _StatsLogger->WatchFecSession(fecSession);
      }
    }

    ep->TunChannel = std::move(tunChannel);
    ep->TunNode = std::move(tunNode);
    ep->TransportNode = std::move(transportNode);
    ep->FecSessionPtr = std::move(fecSession);
    ep->FecEncodeWorker = std::move(fecEncode);
    ep->FecDecodeWorker = std::move(fecDecode);
  });
}

auto VpnServer::OnChannelClosed(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> {
  if (_State != State::kRunning && _State != State::kStarting && _State != State::kStopping) {
    co_return;
  }
  auto ep = dynamic_cast<VpnServer::PeerSession&>(target).shared_from_this();
  const auto chName = ep->TransportChannel ? ep->TransportChannel->GetName() : std::string("unknown");
  BOOST_LOG_TRIVIAL(info) << "VpnServer: client channel closed: " << chName;
  co_await RunInService([this, ep]() mutable -> Omni::Fiber::Coroutine<void> {
    if (ep->TunNode || ep->TransportNode || ep->FecEncodeWorker || ep->FecDecodeWorker || ep->TunChannel) {
      BOOST_LOG_TRIVIAL(info) << "VpnServer: Cleaning up disconnected client session";
    }
    co_await CleanupPeerSession(*ep, false);
  });
}

auto VpnServer::GetName() const -> std::string {
  const std::string transportName = _Transport ? _Transport->GetName() : "none";
  const std::string tunName = _TunSplit ? _TunSplit->GetName() : "none";
  return std::format("VpnServer:[{}-{}]", transportName, tunName);
}

auto VpnServer::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  _Graph = std::make_shared<PipelineGraph>(GetName());
  auto err = co_await _Graph->Start();
  if (err) {
    _Graph.reset();
    co_return err;
  }

  if (_StatsLogger) {
    if (_Transport) {
      _StatsLogger->WatchMuxTransport(_Transport);
    }
    if (_StatsLogger->GetState() == ServiceBase::State::kNone && !_StatsLogger->IsSamplingActive()) {
      auto statsErr = co_await _Graph->AttachWorker(_StatsLogger);
      if (statsErr) {
        BOOST_LOG_TRIVIAL(warning) << "VpnServer: Failed to attach TunnelStatsLogger worker: " << statsErr.message();
      } else {
        _AttachedStatsWorker = _StatsLogger;
      }
    }
  }

  if (_Transport) {
    std::vector<std::shared_ptr<PeerSession>> peers;
    peers.reserve(_Endpoints.size());
    for (auto const& [psk, endpoint] : _Endpoints) {
      (void)psk;
      peers.push_back(endpoint);
    }
    for (auto& endpoint : peers) {
      auto iter = _Endpoints.find(endpoint->Psk);
      if (iter == _Endpoints.end() || iter->second != endpoint || endpoint->TransportChannel) {
        continue;
      }
      auto channel = co_await _Transport->CreateMuxChannel(endpoint->Psk, *endpoint);
      iter = _Endpoints.find(endpoint->Psk);
      if (iter == _Endpoints.end() || iter->second != endpoint) {
        if (channel) {
          co_await _Transport->RemoveMuxChannel(std::move(channel));
        }
        continue;
      }
      endpoint->TransportChannel = std::move(channel);
    }
  }
  co_return ErrorCode{};
}

auto VpnServer::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  BOOST_LOG_TRIVIAL(info) << "VpnServer: Stopping all client sessions";
  if (_Graph) {
    co_await _Graph->Stop();
    _Graph.reset();
  }
  _AttachedStatsWorker.reset();

  std::vector<std::shared_ptr<PeerSession>> peers;
  peers.reserve(_Endpoints.size());
  for (auto const& [psk, endpoint] : _Endpoints) {
    (void)psk;
    peers.push_back(endpoint);
  }
  for (auto& endpoint : peers) {
    endpoint->TunNode.reset();
    endpoint->TransportNode.reset();
    endpoint->FecSessionPtr.reset();
    endpoint->FecEncodeWorker.reset();
    endpoint->FecDecodeWorker.reset();
    if (auto tunChannel = std::move(endpoint->TunChannel)) {
      co_await _TunSplit->RemoveChannel(std::move(tunChannel));
    }
    if (auto transportChannel = std::move(endpoint->TransportChannel); _Transport && transportChannel) {
      co_await _Transport->RemoveMuxChannel(std::move(transportChannel));
    }
  }

  BOOST_LOG_TRIVIAL(info) << "VpnServer: run loop exited";
  co_return ErrorCode{};
}

} // namespace gh
