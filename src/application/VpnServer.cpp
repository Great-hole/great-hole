#include "VpnServer.hpp"

#include <format>
#include <memory>
#include <stdexcept>
#include <utility>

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
  _StatsLogger = std::move(statsLogger);
  if (_StatsLogger && _Transport) {
    _StatsLogger->WatchMuxTransport(_Transport);
  }
}

VpnServer::~VpnServer() {
  if (_Transport) {
    _Transport->SetChannelNotification(UdpDynMux::_NoopChannelNotification);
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
  auto endpoint = std::make_shared<PeerSession>(pskKey, ips);
  _Endpoints[pskKey] = endpoint;
  if (_State == State::kRunning && _Transport) {
    endpoint->TransportChannel = co_await _Transport->CreateMuxChannel(endpoint->Psk, *endpoint);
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
    if (_State == State::kRunning && _Transport && endpoint->TransportChannel) {
      co_await _Transport->RemoveMuxChannel(endpoint->TransportChannel);
      endpoint->TransportChannel.reset();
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
  if (_State != State::kRunning) {
    co_return;
  }
  auto& endpoint = dynamic_cast<VpnServer::PeerSession&>(target);
  const auto chName = endpoint.TransportChannel ? endpoint.TransportChannel->GetName() : std::string("unknown");
  BOOST_LOG_TRIVIAL(info) << "VpnServer: client channel established: " << chName;
  co_await RunInService([this, &endpoint]() mutable -> Omni::Fiber::Coroutine<void> {
    if (!_Graph || !endpoint.TransportChannel) {
      co_return;
    }

    if (endpoint.TunNode || endpoint.TransportNode || endpoint.FecEncodeWorker || endpoint.FecDecodeWorker ||
        endpoint.TunChannel) {
      BOOST_LOG_TRIVIAL(warning) << "VpnServer: Client session already exists, cleaning up old session";
      if (endpoint.TunNode) {
        co_await _Graph->DetachEndpoint(endpoint.TunNode);
        endpoint.TunNode.reset();
      }
      if (endpoint.TransportNode) {
        co_await _Graph->DetachEndpoint(endpoint.TransportNode);
        endpoint.TransportNode.reset();
      }
      if (endpoint.FecEncodeWorker) {
        co_await _Graph->DetachWorker(endpoint.FecEncodeWorker);
        endpoint.FecEncodeWorker.reset();
      }
      if (endpoint.FecDecodeWorker) {
        co_await _Graph->DetachWorker(endpoint.FecDecodeWorker);
        endpoint.FecDecodeWorker.reset();
      }
      endpoint.FecSessionPtr.reset();
      if (endpoint.TunChannel) {
        co_await _TunSplit->RemoveChannel(endpoint.TunChannel);
        endpoint.TunChannel.reset();
      }
    }

    BOOST_LOG_TRIVIAL(info) << "VpnServer: Creating split IP tunnel channel for client";
    auto tunChannel = co_await _TunSplit->CreateChannel(endpoint.Ips);
    if (!tunChannel) {
      BOOST_LOG_TRIVIAL(error) << "VpnServer: Failed to create TunSplitIp channel for client";
      co_return;
    }

    const auto transportName = endpoint.TransportChannel->GetName();
    BOOST_LOG_TRIVIAL(info) << "VpnServer: Attaching bidirectional session nodes to PipelineGraph";
    auto tunNode = std::make_shared<EndpointNode>(tunChannel, std::format("VpnServer:tun[{}]", tunChannel->GetName()));
    auto transportNode = std::make_shared<EndpointNode>(endpoint.TransportChannel,
                                                        std::format("VpnServer:transport[{}]", transportName));

    std::shared_ptr<PipelineSink<Packet>> wireOut = transportNode->GetOutputSink();
    if (_Filter) {
      wireOut = std::make_shared<FilterNode>(std::format("VpnServer:filter-out[{}]", transportName), _Filter, std::move(wireOut), false);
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
    if (_Filter) {
      transportToTun = std::make_shared<FilterNode>(std::format("VpnServer:filter-in[{}]", transportName), _Filter,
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
      _StatsLogger->WatchEndpoint(endpoint.TransportChannel);
      if (fecSession) {
        _StatsLogger->WatchFecSession(fecSession);
      }
    }

    endpoint.TunChannel = std::move(tunChannel);
    endpoint.TunNode = std::move(tunNode);
    endpoint.TransportNode = std::move(transportNode);
    endpoint.FecSessionPtr = std::move(fecSession);
    endpoint.FecEncodeWorker = std::move(fecEncode);
    endpoint.FecDecodeWorker = std::move(fecDecode);
  });
}

auto VpnServer::OnChannelClosed(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> {
  if (_State != State::kRunning && _State != State::kStopping) {
    co_return;
  }
  auto& endpoint = dynamic_cast<VpnServer::PeerSession&>(target);
  const auto chName = endpoint.TransportChannel ? endpoint.TransportChannel->GetName() : std::string("unknown");
  BOOST_LOG_TRIVIAL(info) << "VpnServer: client channel closed: " << chName;
  co_await RunInService([this, &endpoint]() mutable -> Omni::Fiber::Coroutine<void> {
    if (endpoint.TunNode || endpoint.TransportNode || endpoint.FecEncodeWorker || endpoint.FecDecodeWorker) {
      BOOST_LOG_TRIVIAL(info) << "VpnServer: Cleaning up disconnected client session";
      if (_Graph) {
        if (endpoint.TunNode) {
          co_await _Graph->DetachEndpoint(endpoint.TunNode);
        }
        if (endpoint.TransportNode) {
          co_await _Graph->DetachEndpoint(endpoint.TransportNode);
        }
        if (endpoint.FecEncodeWorker) {
          co_await _Graph->DetachWorker(endpoint.FecEncodeWorker);
        }
        if (endpoint.FecDecodeWorker) {
          co_await _Graph->DetachWorker(endpoint.FecDecodeWorker);
        }
      }
      endpoint.TunNode.reset();
      endpoint.TransportNode.reset();
      endpoint.FecSessionPtr.reset();
      endpoint.FecEncodeWorker.reset();
      endpoint.FecDecodeWorker.reset();
    }
    if (endpoint.TunChannel) {
      co_await _TunSplit->RemoveChannel(endpoint.TunChannel);
      endpoint.TunChannel.reset();
    }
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

  if (_StatsLogger && _StatsLogger->GetState() == ServiceBase::State::kNone) {
    if (_Transport) {
      _StatsLogger->WatchMuxTransport(_Transport);
    }
    auto statsErr = co_await _Graph->AttachWorker(_StatsLogger);
    if (statsErr) {
      BOOST_LOG_TRIVIAL(warning) << "VpnServer: Failed to attach TunnelStatsLogger worker: " << statsErr.message();
    }
  }

  if (_Transport) {
    for (auto const& [psk, endpoint] : _Endpoints) {
      (void)psk;
      endpoint->TransportChannel = co_await _Transport->CreateMuxChannel(endpoint->Psk, *endpoint);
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

  for (auto& [psk, endpoint] : _Endpoints) {
    (void)psk;
    endpoint->TunNode.reset();
    endpoint->TransportNode.reset();
    endpoint->FecSessionPtr.reset();
    endpoint->FecEncodeWorker.reset();
    endpoint->FecDecodeWorker.reset();
    if (endpoint->TunChannel) {
      co_await _TunSplit->RemoveChannel(endpoint->TunChannel);
      endpoint->TunChannel.reset();
    }
    if (_Transport && endpoint->TransportChannel) {
      co_await _Transport->RemoveMuxChannel(endpoint->TransportChannel);
      endpoint->TransportChannel.reset();
    }
  }

  BOOST_LOG_TRIVIAL(info) << "VpnServer: run loop exited";
  co_return ErrorCode{};
}

} // namespace gh
