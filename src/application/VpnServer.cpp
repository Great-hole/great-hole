#include "VpnServer.hpp"

#include <format>
#include <memory>
#include <utility>

#include <boost/asio/ip/address_v6.hpp>
#include <boost/log/trivial.hpp>

#include "FilterNode.hpp"
#include "PipelineNode.hpp"

namespace gh {

VpnServer::VpnServer(std::shared_ptr<EndpointTunSplitIp> tunSplit, std::shared_ptr<UdpDynMux> udpDynMux,
                     std::shared_ptr<Filter> filter)
    : _TunSplit(std::move(tunSplit)), _UdpDynMux(std::move(udpDynMux)), _Filter(std::move(filter)) {
  _UdpDynMux->SetChannelNotification(*this);
}

VpnServer::~VpnServer() {}

auto VpnServer::RegisterPeer(const UdpDynMux::PskType& psk, const std::vector<boost::asio::ip::address_v6>& ips)
    -> Omni::Fiber::Coroutine<void> {
  auto endpoint = std::make_shared<Endpoint>(psk, ips);
  _Endpoints[psk] = endpoint;
  if (_State == State::kRunning && _UdpDynMux) {
    endpoint->UdpChannel = co_await _UdpDynMux->CreateChannel(psk, *endpoint);
  }
  co_return;
}

auto VpnServer::UnregisterPeer(const UdpDynMux::PskType& psk) -> Omni::Fiber::Coroutine<void> {
  if (auto iterator = _Endpoints.find(psk); iterator != _Endpoints.end()) {
    auto endpoint = std::move(iterator->second);
    _Endpoints.erase(iterator);
    if (_State == State::kRunning && _UdpDynMux && endpoint->UdpChannel) {
      co_await _UdpDynMux->RemoveChannel(endpoint->UdpChannel);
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
  auto& endpoint = dynamic_cast<VpnServer::Endpoint&>(target);
  BOOST_LOG_TRIVIAL(info) << "VpnServer: client channel established: " << endpoint.UdpChannel->GetName();
  co_await RunInService([this, &endpoint]() mutable -> Omni::Fiber::Coroutine<void> {
    if (!_Graph) {
      co_return;
    }

    if (endpoint.TunNode || endpoint.UdpNode || endpoint.TunChannel) {
      BOOST_LOG_TRIVIAL(warning) << "VpnServer: Client session already exists, cleaning up old session";
      if (endpoint.TunNode) {
        co_await _Graph->DetachWorker(endpoint.TunNode);
        endpoint.TunNode.reset();
      }
      if (endpoint.UdpNode) {
        co_await _Graph->DetachWorker(endpoint.UdpNode);
        endpoint.UdpNode.reset();
      }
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

    BOOST_LOG_TRIVIAL(info) << "VpnServer: Attaching bidirectional session nodes to PipelineGraph";
    auto tunNode = std::make_shared<EndpointNode>(tunChannel, std::format("VpnServer:tun[{}]", tunChannel->GetName()));
    auto udpNode = std::make_shared<EndpointNode>(endpoint.UdpChannel,
                                                  std::format("VpnServer:udp[{}]", endpoint.UdpChannel->GetName()));

    std::shared_ptr<PipelineSink<Packet>> tunToUdp = udpNode->GetOutputSink();
    std::shared_ptr<PipelineSink<Packet>> udpToTun = tunNode->GetOutputSink();
    if (_Filter) {
      tunToUdp = std::make_shared<FilterNode>(std::format("VpnServer:filter-out[{}]", endpoint.UdpChannel->GetName()),
                                              _Filter, std::move(tunToUdp));
      udpToTun = std::make_shared<FilterNode>(std::format("VpnServer:filter-in[{}]", endpoint.UdpChannel->GetName()),
                                              _Filter, std::move(udpToTun));
    }

    tunNode->SetReadTarget(std::move(tunToUdp));
    auto errTun = co_await _Graph->AttachWorker(tunNode);
    if (errTun) {
      tunNode->SetReadTarget(nullptr);
      BOOST_LOG_TRIVIAL(error) << "VpnServer: Failed to attach tun endpoint node: " << errTun.message();
      co_await _TunSplit->RemoveChannel(tunChannel);
      co_return;
    }

    udpNode->SetReadTarget(std::move(udpToTun));
    auto errUdp = co_await _Graph->AttachWorker(udpNode);
    if (errUdp) {
      udpNode->SetReadTarget(nullptr);
      BOOST_LOG_TRIVIAL(error) << "VpnServer: Failed to attach udp endpoint node: " << errUdp.message();
      co_await _Graph->DetachWorker(tunNode);
      co_await _TunSplit->RemoveChannel(tunChannel);
      co_return;
    }

    endpoint.TunChannel = std::move(tunChannel);
    endpoint.TunNode = std::move(tunNode);
    endpoint.UdpNode = std::move(udpNode);
  });
}

auto VpnServer::OnChannelClosed(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> {
  auto& endpoint = dynamic_cast<VpnServer::Endpoint&>(target);
  BOOST_LOG_TRIVIAL(info) << "VpnServer: client channel closed: " << endpoint.UdpChannel->GetName();
  co_await RunInService([this, &endpoint]() mutable -> Omni::Fiber::Coroutine<void> {
    if (endpoint.TunNode || endpoint.UdpNode) {
      BOOST_LOG_TRIVIAL(info) << "VpnServer: Cleaning up disconnected client session";
      if (_Graph) {
        if (endpoint.TunNode) {
          co_await _Graph->DetachWorker(endpoint.TunNode);
        }
        if (endpoint.UdpNode) {
          co_await _Graph->DetachWorker(endpoint.UdpNode);
        }
      }
      endpoint.TunNode.reset();
      endpoint.UdpNode.reset();
    }
    if (endpoint.TunChannel) {
      co_await _TunSplit->RemoveChannel(endpoint.TunChannel);
      endpoint.TunChannel.reset();
    }
  });
}

auto VpnServer::GetName() const -> std::string {
  return std::format("VpnServer:[{}-{}]", _UdpDynMux->GetName(), _TunSplit->GetName());
}

auto VpnServer::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  _Graph = std::make_shared<PipelineGraph>(GetName());
  auto err = co_await _Graph->Start();
  if (err) {
    _Graph.reset();
    co_return err;
  }

  if (_UdpDynMux) {
    for (auto const& [psk, endpoint] : _Endpoints) {
      endpoint->UdpChannel = co_await _UdpDynMux->CreateChannel(psk, *endpoint);
    }
  }
  co_return ErrorCode{};
}

auto VpnServer::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  // Cleanup all sessions on stop
  BOOST_LOG_TRIVIAL(info) << "VpnServer: Stopping all client sessions";
  if (_Graph) {
    co_await _Graph->Stop();
    _Graph.reset();
  }

  for (auto& [psk, endpoint] : _Endpoints) {
    endpoint->TunNode.reset();
    endpoint->UdpNode.reset();
    if (endpoint->TunChannel) {
      co_await _TunSplit->RemoveChannel(endpoint->TunChannel);
      endpoint->TunChannel.reset();
    }
  }

  BOOST_LOG_TRIVIAL(info) << "VpnServer: run loop exited";
  co_return ErrorCode{};
}

} // namespace gh
