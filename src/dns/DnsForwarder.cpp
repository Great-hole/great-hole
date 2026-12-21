#include "DnsForwarder.hpp"

#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "DnsEndpointListener.hpp"
#include "ErrorCode.hpp"
#include "InterfaceCommonTypes.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "Utils/Overload.hpp"

namespace gh::dns {

namespace {

auto ToDnsEndpoint(const boost::asio::ip::udp::endpoint& endpoint) -> Interface::DnsEndpoint {
  if (endpoint.address().is_v4()) {
    return Interface::DnsEndpoint{
        .Address = Interface::Ip4Address{.Bytes = endpoint.address().to_v4().to_bytes()},
        .Port = endpoint.port(),
    };
  }
  return Interface::DnsEndpoint{
      .Address = Interface::Ip6Address{.Bytes = endpoint.address().to_v6().to_bytes()},
      .Port = endpoint.port(),
  };
}

auto FromDnsEndpoint(const Interface::DnsEndpoint& dnsEndpoint) -> boost::asio::ip::udp::endpoint {
  if (std::holds_alternative<Interface::Ip4Address>(dnsEndpoint.Address)) {
    const auto& ip4 = std::get<Interface::Ip4Address>(dnsEndpoint.Address);
    return {boost::asio::ip::make_address_v4(ip4.Bytes), dnsEndpoint.Port};
  }
  const auto& ip6 = std::get<Interface::Ip6Address>(dnsEndpoint.Address);
  return {boost::asio::ip::make_address_v6(ip6.Bytes), dnsEndpoint.Port};
}

template <typename T> auto SameWeakOwner(const std::weak_ptr<T>& lhs, const std::weak_ptr<T>& rhs) -> bool {
  return !lhs.owner_before(rhs) && !rhs.owner_before(lhs);
}

auto SameRoutingAction(const Interface::RoutingAction& lhs, const Interface::RoutingAction& rhs) -> bool {
  if (lhs.index() != rhs.index()) {
    return false;
  }
  return std::visit(
      Overload{
          [](const Interface::ByPassRoute& /*a*/, const Interface::ByPassRoute& /*b*/) -> bool { return true; },
          [](const Interface::DiscardRoute& /*a*/, const Interface::DiscardRoute& /*b*/) -> bool { return true; },
          [](const Interface::EndpointRoute& a, const Interface::EndpointRoute& b) -> bool {
            return SameWeakOwner(a.Endpoint, b.Endpoint);
          },
          [](const Interface::SplitRoute& a, const Interface::SplitRoute& b) -> bool {
            return SameWeakOwner(a.Rules, b.Rules);
          },
          [](const Interface::DnsForwardRoute& a, const Interface::DnsForwardRoute& b) -> bool {
            return SameWeakOwner(a.Listener, b.Listener);
          },
          [](const auto& /*a*/, const auto& /*b*/) -> bool { return false; },
      },
      lhs, rhs);
}

auto BuildRouterConfiguration(const Interface::DnsForwarderConfiguration& config,
                              const std::unordered_map<std::string, std::shared_ptr<DnsUpstream>>& upstreamsByName)
    -> DnsRouter::Configuration {
  DnsRouter::Configuration routerConfig;
  if (config.DefaultRoute.has_value()) {
    auto defaultIter = upstreamsByName.find(*config.DefaultRoute);
    if (defaultIter != upstreamsByName.end()) {
      routerConfig.DefaultRoute = defaultIter->second;
    } else {
      BOOST_LOG_TRIVIAL(warning) << "Default route refers to unknown upstream: " << *config.DefaultRoute;
    }
  }

  for (const auto& [domain, upstreamName] : config.Routes) {
    auto routeIter = upstreamsByName.find(upstreamName);
    if (routeIter != upstreamsByName.end()) {
      routerConfig.Routes[domain] = routeIter->second;
    } else {
      BOOST_LOG_TRIVIAL(warning) << "Route for " << domain << " refers to unknown upstream: " << upstreamName;
    }
  }

  return routerConfig;
}

} // namespace

DnsForwarder::DnsForwarder(boost::asio::any_io_executor executor, Interface::DnsForwarderConfiguration config,
                           Interface::DnsForwarderCallbacks& callbacks, std::weak_ptr<SplitRule> vpnSplitRule)
    : _Executor(std::move(executor)), _VpnSplitRule(std::move(vpnSplitRule)) {
  std::unordered_map<std::string, std::shared_ptr<DnsUpstream>> upstreamsByName;
  _Upstreams.reserve(config.Upstreams.size());
  for (const auto& [name, upstreamConfig] : config.Upstreams) {
    std::vector<boost::asio::ip::udp::endpoint> servers;
    servers.reserve(upstreamConfig.ServerEndpoints.size());
    for (const auto& serverEndpoint : upstreamConfig.ServerEndpoints) {
      servers.push_back(FromDnsEndpoint(serverEndpoint));
    }
    auto upstream = std::make_shared<DnsUpstream>(_Executor, name, std::move(servers), upstreamConfig.Action);
    _Upstreams.push_back(upstream);
    upstreamsByName[name] = upstream;
  }

  _Router = std::make_shared<DnsRouter>(BuildRouterConfiguration(config, upstreamsByName), callbacks);

  _Listeners.reserve(config.Listeners.size());
  for (auto& listenerConfig : config.Listeners) {
    std::visit(
        Overload{
            [this](const Interface::DnsListenerConfiguration& udpConfig) -> void {
              auto localEndpoint = FromDnsEndpoint(udpConfig.LocalEndpoint);
              _Listeners.push_back(std::make_shared<DnsListener>(_Executor, localEndpoint, *_Router));
            },
            [this](const Interface::DnsEndpointListenerConfiguration& /*endpointConfig*/) -> void {
              auto listener = std::make_shared<DnsEndpointListener>(*_Router);
              _EndpointListener = listener;
              _Listeners.push_back(std::move(listener));
            },
        },
        listenerConfig);
  }
}

DnsForwarder::~DnsForwarder() {
  _Rpc.DiscardAndClose();
  if (auto splitRule = _VpnSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }
}

auto DnsForwarder::Resolve(const ConnectionTracker::ConnectionKey& key) const
    -> std::optional<Interface::RoutingAction> {
  auto matchPort = [this](uint16_t localPort) -> std::optional<Interface::RoutingAction> {
    if (localPort == 0) {
      return std::nullopt;
    }
    for (const auto& upstream : _Upstreams) {
      if (upstream->GetLocalPort() == localPort) {
        return upstream->GetAction();
      }
    }
    return std::nullopt;
  };
  return std::visit(
      Overload{
          [&](const ConnectionTracker::Ip4UdpKey& udpKey) -> std::optional<Interface::RoutingAction> {
            return matchPort(udpKey.LocalPort);
          },
          [&](const ConnectionTracker::Ip6UdpKey& udpKey) -> std::optional<Interface::RoutingAction> {
            return matchPort(udpKey.LocalPort);
          },
          [](const auto&) -> std::optional<Interface::RoutingAction> { return std::nullopt; },
      },
      key);
}

auto DnsForwarder::GetConfiguration() const -> Interface::DnsForwarderConfiguration {
  Interface::DnsForwarderConfiguration config;

  config.Listeners.reserve(_Listeners.size());
  for (const auto& listener : _Listeners) {
    config.Listeners.push_back(listener->GetListenerConfiguration());
  }

  config.Upstreams.reserve(_Upstreams.size());
  for (const auto& upstream : _Upstreams) {
    std::vector<Interface::DnsEndpoint> serverEndpoints;
    serverEndpoints.reserve(upstream->GetUpstreamServers().size());
    for (const auto& serverEndpoint : upstream->GetUpstreamServers()) {
      serverEndpoints.push_back(ToDnsEndpoint(serverEndpoint));
    }
    config.Upstreams.emplace(upstream->GetUpstreamName(), Interface::DnsUpstreamConfiguration{
                                                              .ServerEndpoints = std::move(serverEndpoints),
                                                              .LocalPort = upstream->GetLocalPort(),
                                                              .Action = upstream->GetAction(),
                                                          });
  }

  const auto& defaultRoute = _Router->GetDefaultRoute();
  if (defaultRoute.has_value()) {
    if (auto upstream = defaultRoute->lock()) {
      config.DefaultRoute = upstream->GetUpstreamName();
    }
  }

  for (const auto& [domain, upstreamWeak] : _Router->GetRoutes()) {
    if (auto upstream = upstreamWeak.lock()) {
      config.Routes[domain] = upstream->GetUpstreamName();
    }
  }

  return config;
}

auto DnsForwarder::UpdateConfiguration(const Interface::DnsForwarderConfiguration& config)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  // Run inside DnsForwarder's own ServiceBase fiber so newly spawned DnsUpstream fibers
  // remain children of DnsForwarder (required by OmniFiber structured concurrency).
  ErrorCode updateErr;
  auto rpcResult = co_await _Rpc.Call([this, &config, &updateErr]() -> Omni::Fiber::Coroutine<void> {
    std::unordered_map<std::string, std::shared_ptr<DnsUpstream>> existingByName;
    existingByName.reserve(_Upstreams.size());
    for (const auto& upstream : _Upstreams) {
      existingByName.emplace(upstream->GetUpstreamName(), upstream);
    }

    std::vector<std::shared_ptr<DnsUpstream>> newUpstreams;
    newUpstreams.reserve(config.Upstreams.size());
    std::vector<std::shared_ptr<DnsUpstream>> startedNewUpstreams;
    std::unordered_map<std::string, std::shared_ptr<DnsUpstream>> upstreamsByName;
    upstreamsByName.reserve(config.Upstreams.size());

    for (const auto& [name, upstreamConfig] : config.Upstreams) {
      std::vector<boost::asio::ip::udp::endpoint> servers;
      servers.reserve(upstreamConfig.ServerEndpoints.size());
      for (const auto& serverEndpoint : upstreamConfig.ServerEndpoints) {
        servers.push_back(FromDnsEndpoint(serverEndpoint));
      }

      std::shared_ptr<DnsUpstream> chosenUpstream;
      if (auto existingIt = existingByName.find(name);
          existingIt != existingByName.end() && existingIt->second->GetUpstreamServers() == servers &&
          SameRoutingAction(existingIt->second->GetAction(), upstreamConfig.Action)) {
        chosenUpstream = existingIt->second;
      } else {
        chosenUpstream = std::make_shared<DnsUpstream>(_Executor, name, std::move(servers), upstreamConfig.Action);
        auto err = co_await chosenUpstream->Start();
        if (err) {
          for (auto& started : startedNewUpstreams) {
            co_await started->Stop();
          }
          updateErr = err;
          co_return;
        }
        startedNewUpstreams.push_back(chosenUpstream);
      }

      newUpstreams.push_back(chosenUpstream);
      upstreamsByName.emplace(name, chosenUpstream);
    }

    auto routerConfig = BuildRouterConfiguration(config, upstreamsByName);

    std::vector<std::shared_ptr<DnsUpstream>> oldUpstreamsToStop;
    for (const auto& existing : _Upstreams) {
      auto newIt = upstreamsByName.find(existing->GetUpstreamName());
      if (newIt == upstreamsByName.end() || newIt->second != existing) {
        oldUpstreamsToStop.push_back(existing);
      }
    }

    // Commit atomically on the single Asio fiber thread (no co_await between updates).
    _Upstreams = std::move(newUpstreams);
    _Router->UpdateRoutes(std::move(routerConfig));

    for (auto& oldUpstream : oldUpstreamsToStop) {
      co_await oldUpstream->Stop();
    }
  });

  if (!rpcResult.has_value()) {
    co_return std::make_error_code(std::errc::not_connected);
  }
  co_return updateErr;
}

auto DnsForwarder::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  std::vector<std::shared_ptr<DnsUpstream>> startedUpstreams;
  for (auto& upstream : _Upstreams) {
    auto err = co_await upstream->Start();
    if (err) {
      for (auto& started : startedUpstreams) {
        co_await started->Stop();
      }
      co_return err;
    }
    startedUpstreams.push_back(upstream);
  }

  auto errRouter = co_await _Router->Start();
  if (errRouter) {
    for (auto& started : startedUpstreams) {
      co_await started->Stop();
    }
    co_return errRouter;
  }

  std::vector<std::shared_ptr<DnsListenerBase>> startedListeners;
  for (auto& listener : _Listeners) {
    auto err = co_await listener->StartListener();
    if (err) {
      for (auto& started : startedListeners) {
        co_await started->StopListener();
      }
      co_await _Router->Stop();
      for (auto& started : startedUpstreams) {
        co_await started->Stop();
      }
      co_return err;
    }
    startedListeners.push_back(listener);
  }

  if (auto splitRule = _VpnSplitRule.lock()) {
    splitRule->AddCallback(*this);
  }

  co_return ErrorCode{};
}

auto DnsForwarder::DoWork() -> Omni::Fiber::Coroutine<void> {
  bool stopped = false;
  while (!stopped) {
    auto [stopResult, rpcResult] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(_Rpc.GetServiceAwaitor(), [](auto req) -> Omni::Fiber::Coroutine<bool> {
          if (!req.has_value()) {
            co_return false;
          }
          co_await req.value()();
          co_return true;
        }));

    if (stopResult.has_value() || (rpcResult.has_value() && !rpcResult.value())) {
      stopped = true;
    }
  }
}

auto DnsForwarder::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  _Rpc.DiscardAndClose();

  if (auto splitRule = _VpnSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }

  for (auto& listener : _Listeners) {
    co_await listener->StopListener();
  }
  _Listeners.clear();
  _EndpointListener.reset();

  for (auto& upstream : _Upstreams) {
    co_await upstream->Stop();
  }

  co_await _Router->Stop();

  co_return ErrorCode{};
}

} // namespace gh::dns
