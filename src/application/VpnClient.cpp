#include "VpnClient.hpp"

#include <cassert>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

#include <boost/asio.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/log/trivial.hpp>

#include "Cancel.hpp"
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "FecCodec.hpp"
#include "FecNodes.hpp"
#include "InterfaceCommonTypes.hpp"
#include "MuxTransport.hpp"
#include "ResolverHelper.hpp"
#include "ServiceBase.hpp"
#include "Utils/Overload.hpp"
#include "Utils/ToC.hpp"

namespace gh {

namespace {

using TunnelState = Interface::TunnelState;

auto ToFlowConnection(const ConnectionTracker::ConnectionKey& key) -> Interface::FlowConnection {
  return std::visit(Overload{
                        [](const ConnectionTracker::Ip4TcpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "TCPv4",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.LocalPort,
                                  .RemotePort = k.RemotePort};
                        },
                        [](const ConnectionTracker::Ip6TcpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "TCPv6",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.LocalPort,
                                  .RemotePort = k.RemotePort};
                        },
                        [](const ConnectionTracker::Ip4UdpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "UDPv4",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.LocalPort,
                                  .RemotePort = k.RemotePort};
                        },
                        [](const ConnectionTracker::Ip6UdpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "UDPv6",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.LocalPort,
                                  .RemotePort = k.RemotePort};
                        },
                        [](const ConnectionTracker::IcmpKey& k) -> Interface::FlowConnection {
                          return {.Protocol = "ICMPv4",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.Id,
                                  .RemotePort = 0};
                        },
                        [](const ConnectionTracker::Icmp6Key& k) -> Interface::FlowConnection {
                          return {.Protocol = "ICMPv6",
                                  .LocalAddress = k.LocalAddress.to_string(),
                                  .RemoteAddress = k.RemoteAddress.to_string(),
                                  .LocalPort = k.Id,
                                  .RemotePort = 0};
                        },
                    },
                    key);
}

} // namespace

auto VpnClient::Mark::GetDescription() const -> std::string {
  return std::visit(Overload{[](const ToBeSelected&) -> std::string { return "ToBeSelected"; },
                             [](const Bypass&) -> std::string { return "Bypass"; },
                             [](const Discard&) -> std::string { return "Discard"; },
                             [](const RouteVia& via) -> std::string {
                               if (auto endpoint = via.Endpoint.lock()) {
                                 return endpoint->GetDescription();
                               }
                               return "Expired Session";
                             },
                             [](const DnsForward& dnsForward) -> std::string {
                               if (auto listener = dnsForward.Listener.lock()) {
                                 return listener->GetName();
                               }
                               return "Expired DnsForward";
                             }},
                    _Value);
}

auto VpnClient::Mark::Validate() const -> bool {
  return std::visit(Overload{[](const ToBeSelected&) -> bool { return false; },
                             [](const Bypass&) -> bool { return true; }, [](const Discard&) -> bool { return true; },
                             [](const RouteVia& via) -> bool {
                               if (auto endpoint = via.Endpoint.lock()) {
                                 return endpoint->State.IsState<VpnClientSession::State::kRunning>();
                               }
                               return false;
                             },
                             [](const DnsForward& dnsForward) -> bool { return !dnsForward.Listener.expired(); }},
                    _Value);
}

VpnClient::RunningContext::RunningContext(VpnClient& parent, std::unique_ptr<RoutingMode> mode,
                                          std::shared_ptr<Endpoint> tun, std::shared_ptr<MuxTransport> transport,
                                          std::shared_ptr<gh::Filter> filter, std::optional<FecConfig> fec,
                                          std::shared_ptr<TunnelStatsLogger> statsLogger,
                                          std::weak_ptr<gh::SplitRule> vpnSplitRule)
    : Mode(std::move(mode)), Tun(std::move(tun)), Transport(std::move(transport)), Filter(std::move(filter)),
      Fec(fec), StatsLogger(std::move(statsLogger)), VpnSplitRule(std::move(vpnSplitRule)),
      Graph(std::make_shared<PipelineGraph>(std::format("VpnClientGraph[{}]", Transport->GetName()))),
      OsEndpoint(std::make_shared<EndpointNode>(Tun, std::format("OsEndpoint[{}]", Tun->GetName()))),
      OsFanIn(std::make_shared<FanInNode<Packet>>("OsFanIn", OsEndpoint->GetOutputSink())),
      OutboundRouter(
          std::make_shared<VpnOutboundNode>("VpnOutboundRouter", *parent._ConnectionTracker, *Mode, parent._Sessions)) {
  Transport->SetChannelNotification(parent);
}

VpnClient::VpnClient(boost::asio::any_io_executor executor, Interface::DataPlaneCallbacks& callbacks)
    : _Executor(std::move(executor)), _Callbacks(callbacks),
      _ConnectionTracker(std::make_shared<ConnectionTracker>(_Executor)) {}

VpnClient::~VpnClient() {
  assert(!_RunningContext.has_value());
  for (const auto& session : _Sessions) {
    assert(session->State.IsState<VpnClientSession::State::kNone>());
  }
}

auto VpnClient::GetName() const -> std::string {
  return std::format("VpnClient:[{}]", (_RunningContext && _RunningContext->Transport)
                                           ? _RunningContext->Transport->GetName()
                                           : "stopped");
}

auto VpnClient::Start() -> Omni::Fiber::Coroutine<ErrorCode> {
  co_return std::make_error_code(std::errc::invalid_argument);
}

auto VpnClient::Start(std::unique_ptr<RoutingMode> routingMode, std::vector<char> encryptionKey,
                      std::weak_ptr<SplitRule> vpnSplitRule) -> Omni::Fiber::Coroutine<ErrorCode> {
  co_return co_await StartWithOptions(std::move(routingMode), TunnelOptions{.EncryptionKey = std::move(encryptionKey)},
                                      std::move(vpnSplitRule));
}

auto VpnClient::StartWithOptions(std::unique_ptr<RoutingMode> routingMode, TunnelOptions options,
                                 std::weak_ptr<SplitRule> vpnSplitRule) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_State == State::kRunning) {
    co_return ErrorCode{};
  }
  if (!routingMode) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  _Callbacks.OnVpnStateChanged(TunnelState::Starting, "VPN starting");

  routingMode->AttachConnectionTracker(*_ConnectionTracker);

  auto tun = routingMode->CreateEndpoint(_Executor);
  if (!tun) {
    auto err = Error(AppErrorCategory::kOperationAborted);
    BOOST_LOG_TRIVIAL(error) << "Failed to create TUN endpoint";
    _Callbacks.OnVpnStateChanged(TunnelState::Failed, err.message());
    co_return err;
  }

  auto transport = options.Transport ? std::move(options.Transport) : routingMode->CreateMuxTransport(_Executor);
  if (!transport) {
    auto err = Error(AppErrorCategory::kOperationAborted);
    BOOST_LOG_TRIVIAL(error) << "Failed to create MuxTransport";
    _Callbacks.OnVpnStateChanged(TunnelState::Failed, err.message());
    co_return err;
  }

  auto filter = options.CustomFilter.has_value() ? std::move(*options.CustomFilter)
                                                 : routingMode->CreateFilter(std::move(options.EncryptionKey));
  auto fecCfg = options.Fec.has_value() ? options.Fec : routingMode->CreateFecConfig();

  assert(!_RunningContext.has_value());
  _RunningContext.emplace(*this, std::move(routingMode), std::move(tun), std::move(transport), std::move(filter),
                          fecCfg, std::move(options.StatsLogger), std::move(vpnSplitRule));

  auto err = co_await ServiceBase::Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << "Failed to start VpnClient: " << err.message();
    _Callbacks.OnVpnStateChanged(TunnelState::Failed, err.message());
    co_return err;
  }

  _Callbacks.OnVpnStateChanged(TunnelState::Running, "VPN tunnel established");
  co_return ErrorCode{};
}

auto VpnClient::Stop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_State != State::kRunning) {
    co_return ErrorCode{};
  }
  _Callbacks.OnVpnStateChanged(TunnelState::Stopping, "VPN stopping");

  auto err = co_await ServiceBase::Stop();
  if (err) {
    co_return err;
  }

  _Callbacks.OnVpnStateChanged(TunnelState::Stopped, "VPN tunnel stopped");
  co_return ErrorCode{};
}

auto VpnClient::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  assert(_RunningContext.has_value());

  auto err = co_await _RunningContext->Mode->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start RoutingMode: " << err.message();
    _RunningContext->Transport->SetChannelNotification(UdpDynMux::_NoopChannelNotification);
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _ConnectionTracker->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start ConnectionTracker: " << err.message();
    co_await _RunningContext->Mode->Stop();
    _RunningContext->Transport->SetChannelNotification(UdpDynMux::_NoopChannelNotification);
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _RunningContext->Transport->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start MuxTransport: " << err.message();
    co_await _ConnectionTracker->Stop();
    co_await _RunningContext->Mode->Stop();
    _RunningContext->Transport->SetChannelNotification(UdpDynMux::_NoopChannelNotification);
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _RunningContext->Graph->Start();
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start PipelineGraph: " << err.message();
    co_await _RunningContext->Transport->Stop();
    co_await _ConnectionTracker->Stop();
    co_await _RunningContext->Mode->Stop();
    _RunningContext->Transport->SetChannelNotification(UdpDynMux::_NoopChannelNotification);
    _RunningContext.reset();
    co_return err;
  }

  // Start Tun on PipelineGraph's control fiber so MigrateTun() can start/stop Tun from any caller fiber.
  auto initialTun = _RunningContext->Tun;
  err = co_await _RunningContext->Graph->RunOnControlFiber(
      [initialTun]() -> Omni::Fiber::Coroutine<ErrorCode> { co_return co_await initialTun->Start(); });
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start Tun: " << err.message();
    co_await _RunningContext->Graph->Stop();
    co_await _RunningContext->Transport->Stop();
    co_await _ConnectionTracker->Stop();
    co_await _RunningContext->Mode->Stop();
    _RunningContext->Transport->SetChannelNotification(UdpDynMux::_NoopChannelNotification);
    _RunningContext.reset();
    co_return err;
  }

  err = co_await _RunningContext->Graph->AttachEndpoint(_RunningContext->OsEndpoint, _RunningContext->OutboundRouter);
  if (err) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to attach OS endpoint: " << err.message();
    co_await _RunningContext->Graph->RunOnControlFiber(
        [initialTun]() -> Omni::Fiber::Coroutine<ErrorCode> { co_return co_await initialTun->Stop(); });
    co_await _RunningContext->Graph->Stop();
    co_await _RunningContext->Transport->Stop();
    co_await _ConnectionTracker->Stop();
    co_await _RunningContext->Mode->Stop();
    _RunningContext->Transport->SetChannelNotification(UdpDynMux::_NoopChannelNotification);
    _RunningContext.reset();
    co_return err;
  }

  if (_RunningContext->StatsLogger) {
    _RunningContext->StatsLogger->WatchEndpointNode(_RunningContext->OsEndpoint);
    _RunningContext->StatsLogger->WatchMuxTransport(_RunningContext->Transport);
    if (_RunningContext->StatsLogger->GetState() == ServiceBase::State::kNone &&
        !_RunningContext->StatsLogger->IsSamplingActive()) {
      auto statsErr = co_await _RunningContext->Graph->AttachWorker(_RunningContext->StatsLogger);
      if (statsErr) {
        BOOST_LOG_TRIVIAL(warning) << GetName() << ": Failed to attach TunnelStatsLogger: " << statsErr.message();
      }
    }
  }

  for (auto& localEp : _RunningContext->Mode->GetLocalEndpoints()) {
    auto localErr = co_await AttachLocalEndpoint(std::move(localEp));
    if (localErr) {
      BOOST_LOG_TRIVIAL(warning) << GetName() << ": Failed to attach local endpoint: " << localErr.message();
    }
  }

  if (auto splitRule = _RunningContext->VpnSplitRule.lock()) {
    splitRule->AddCallback(*this);
  }
  co_return ErrorCode{};
}

auto VpnClient::DoWork() -> Omni::Fiber::Coroutine<void> {
  BOOST_LOG_TRIVIAL(info) << GetName() << " run loop started";
  co_await _Service.value()._Stop.GetFiberCancelEvent();
  BOOST_LOG_TRIVIAL(info) << GetName() << " run loop finished";
}

auto VpnClient::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  auto name = GetName();
  BOOST_LOG_TRIVIAL(info) << name << " stopping";

  assert(_RunningContext.has_value());
  if (auto splitRule = _RunningContext->VpnSplitRule.lock()) {
    splitRule->RemoveCallback(*this);
  }

  if (_RunningContext->Graph && _RunningContext->OsEndpoint) {
    co_await _RunningContext->Graph->DetachEndpoint(_RunningContext->OsEndpoint);
  }

  for (const auto& session : _Sessions) {
    co_await StopEndpoint(session);
  }

  _RunningContext->OutboundRouter->ClearLocalBranches();
  for (auto& [weakListener, entry] : _RunningContext->LocalBranches) {
    if (_RunningContext->Graph && entry.BranchNode) {
      co_await _RunningContext->Graph->DetachEndpoint(entry.BranchNode);
    }
  }
  _RunningContext->LocalBranches.clear();

  if (_RunningContext->Graph && _RunningContext->Tun) {
    auto tunToStop = _RunningContext->Tun;
    co_await _RunningContext->Graph->RunOnControlFiber(
        [tunToStop]() -> Omni::Fiber::Coroutine<ErrorCode> { co_return co_await tunToStop->Stop(); });
  }
  if (_RunningContext->Graph) {
    co_await _RunningContext->Graph->Stop();
    _RunningContext->Graph.reset();
  }
  if (_RunningContext->Transport) {
    _RunningContext->Transport->SetChannelNotification(UdpDynMux::_NoopChannelNotification);
    co_await _RunningContext->Transport->Stop();
  }
  co_await _ConnectionTracker->Stop();
  co_await _RunningContext->Mode->Stop();
  _RunningContext.reset();

  BOOST_LOG_TRIVIAL(info) << name << " stopped";
  co_return ErrorCode{};
}

auto VpnClient::AttachLocalEndpoint(std::shared_ptr<DnsPacketEndpoint> endpoint) -> Omni::Fiber::Coroutine<ErrorCode> {
  if ((_State != State::kRunning && _State != State::kStarting) || !_RunningContext.has_value() || !endpoint) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  if (_RunningContext->LocalBranches.contains(endpoint)) {
    co_return ErrorCode{};
  }

  auto branchNode = std::make_shared<EndpointNode>(endpoint, std::format("LocalEndpoint[{}]", endpoint->GetName()));
  auto outputSink = branchNode->GetOutputSink();
  auto inboundNode = std::make_shared<VpnInboundNode>(std::format("VpnInbound[{}]", endpoint->GetName()),
                                                      *_ConnectionTracker, *_RunningContext->Mode,
                                                      std::weak_ptr<VpnClientSession>{}, _RunningContext->OsFanIn);

  auto errAttach = co_await _RunningContext->Graph->AttachEndpoint(branchNode, inboundNode);
  if (errAttach) {
    co_return errAttach;
  }

  _RunningContext->OutboundRouter->RegisterLocalBranch(endpoint, std::move(outputSink));
  _RunningContext->LocalBranches.emplace(endpoint,
                                         RunningContext::LocalBranchEntry{.Endpoint = std::move(endpoint),
                                                                          .BranchNode = std::move(branchNode),
                                                                          .InboundNode = std::move(inboundNode)});
  co_return ErrorCode{};
}

auto VpnClient::DetachLocalEndpoint(const std::shared_ptr<DnsPacketEndpoint>& endpoint)
    -> Omni::Fiber::Coroutine<void> {
  if (!_RunningContext.has_value() || !endpoint) {
    co_return;
  }
  auto iter = _RunningContext->LocalBranches.find(endpoint);
  if (iter == _RunningContext->LocalBranches.end()) {
    co_return;
  }

  _RunningContext->OutboundRouter->UnregisterLocalBranch(endpoint);
  auto entry = std::move(iter->second);
  _RunningContext->LocalBranches.erase(iter);

  if (_RunningContext->Graph && entry.BranchNode) {
    co_await _RunningContext->Graph->DetachEndpoint(entry.BranchNode);
  }
}

auto VpnClient::AddEndpoint(const UdpDynMux::PskType& psk, const std::string& address)
    -> std::weak_ptr<VpnClientSession> {
  return AddEndpoint(std::span<const uint8_t>(psk), address);
}

auto VpnClient::AddEndpoint(std::span<const uint8_t> psk, const std::string& address)
    -> std::weak_ptr<VpnClientSession> {
  auto session = std::make_shared<VpnClientSession>(psk, address);
  _Sessions.insert(session);
  return session;
}

void VpnClient::RemoveEndpoint(const std::weak_ptr<VpnClientSession>& weak) {
  if (auto session = weak.lock(); session) {
    assert(session->State.IsState<VpnClientSession::State::kNone>());
    _Sessions.erase(session);
  }
}

auto VpnClient::StartEndpoint(const std::weak_ptr<VpnClientSession>& weak) -> Omni::Fiber::Coroutine<void> {
  if (_State != State::kRunning) {
    co_return;
  }
  auto session = weak.lock();
  assert(session);

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kNone>, auto& /*data*/) ->
      typename decltype(session->State)::CoroutineActionResult<VpnClientSession::State::kNone> {
        _Callbacks.OnEndpointStateChanged(session, TunnelState::Starting, "");
        auto channel = co_await _RunningContext->Transport->CreateMuxChannel(
            session->psk, *session,
            FindResolverEndpoint(session->address, _RunningContext->Transport->GetResolveFor()));
        if (channel) {
          co_return VpnClientSession::ActionStart{.Channel = std::move(channel)};
        } else {
          _Callbacks.OnEndpointStateChanged(session, TunnelState::Failed, "Failed to create channel");
          co_return std::monostate{};
        }
      },
  });

  co_return;
}

auto VpnClient::StopEndpoint(const std::weak_ptr<VpnClientSession>& weak) -> Omni::Fiber::Coroutine<void> {
  auto session = weak.lock();
  assert(session);

  bool needStop = false;

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kStarting>, auto& data) -> VpnClientSession::ActionStartInterrupted {
        needStop = true;
        return VpnClientSession::ActionStartInterrupted{
            .Channel = std::move(data.Channel),
        };
      },
      [&](C<VpnClientSession::State::kRunning>, auto& data) -> VpnClientSession::ActionStop {
        needStop = true;
        return VpnClientSession::ActionStop{
            .Channel = std::move(data.Channel),
            .BranchNode = std::move(data.BranchNode),
            .OutboundSink = std::move(data.OutboundSink),
            .InboundTarget = std::move(data.InboundTarget),
            .FecSessionPtr = std::move(data.FecSessionPtr),
            .FecEncodeWorker = std::move(data.FecEncodeWorker),
            .FecDecodeWorker = std::move(data.FecDecodeWorker),
        };
      },
  });

  if (needStop) {
    _Callbacks.OnEndpointStateChanged(session, TunnelState::Stopping, "");
    // Because RemoveMuxChannel calls OnChannelClosed callback, which modifies state, we can not call it inside state
    // action, otherwise it will deadlock. Instead we do it here.
    if (session->State.IsState<VpnClientSession::State::kStopping>()) {
      auto& data = session->State.GetData<VpnClientSession::State::kStopping>();
      co_await _RunningContext->Transport->RemoveMuxChannel(data.Channel);
    } else if (session->State.IsState<VpnClientSession::State::kStartInterrupted>()) {
      auto& data = session->State.GetData<VpnClientSession::State::kStartInterrupted>();
      co_await _RunningContext->Transport->RemoveMuxChannel(data.Channel);
    } else {
      assert(false);
    }
  }

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kStartInterrupted>, auto& /*data*/) -> VpnClientSession::ActionClosed {
        return VpnClientSession::ActionClosed{};
      },
  });

  assert(session->State.IsState<VpnClientSession::State::kNone>());
  co_return;
}

auto VpnClient::OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> {
  auto session = dynamic_cast<VpnClientSession&>(target).shared_from_this();
  BOOST_LOG_TRIVIAL(info) << GetName() << ": on channel established: " << session->GetDescription();
  if (_State != State::kRunning) {
    co_return;
  }

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kStarting>, auto& data) ->
      typename decltype(session->State)::CoroutineActionResult<VpnClientSession::State::kStarting> {
        const auto sessionTag =
            std::format("{}@{:p}", session->address, static_cast<const void*>(session.get()));
        auto branchNode =
            std::make_shared<EndpointNode>(data.Channel, std::format("SessionEndpoint[{}]", sessionTag));

        std::shared_ptr<Filter> sessionFilter;
        if (_RunningContext->Filter) {
          sessionFilter = _RunningContext->Filter->Clone();
          if (!sessionFilter) {
            sessionFilter = _RunningContext->Filter;
          }
        }

        auto branchOut = branchNode->GetOutputSink();
        std::shared_ptr<PipelineSink<Packet>> wireOut = branchOut;
        if (sessionFilter) {
          wireOut = std::make_shared<FilterNode>(std::format("FilterFwd[{}]", sessionTag),
                                                 sessionFilter, branchOut, false);
        }

        std::shared_ptr<PipelineSink<Packet>> outboundSink = wireOut;
        std::shared_ptr<PipelineSink<Packet>> innerInbound =
            std::make_shared<VpnInboundNode>(std::format("VpnInbound[{}]", sessionTag), *_ConnectionTracker,
                                             *_RunningContext->Mode, session, _RunningContext->OsFanIn);

        std::shared_ptr<FecSession> fecSession;
        std::shared_ptr<FecEncodeNode> fecEncode;
        std::shared_ptr<FecDecodeNode> fecDecode;
        if (_RunningContext->Fec.has_value()) {
          fecSession = std::make_shared<FecSession>(*_RunningContext->Fec);
          fecEncode = std::make_shared<FecEncodeNode>(std::format("FecEnc[{}]", sessionTag), fecSession,
                                                      _Executor, std::move(wireOut));
          outboundSink = fecEncode;
          fecDecode = std::make_shared<FecDecodeNode>(std::format("FecDec[{}]", sessionTag), fecSession,
                                                      _Executor, std::move(innerInbound));
          innerInbound = fecDecode;
        }

        std::shared_ptr<PipelineSink<Packet>> inboundTarget = std::move(innerInbound);
        if (sessionFilter) {
          inboundTarget = std::make_shared<FilterNode>(std::format("FilterRev[{}]", sessionTag),
                                                       sessionFilter, std::move(inboundTarget), true);
        }

        if (fecEncode) {
          auto errEnc = co_await _RunningContext->Graph->AttachWorker(fecEncode);
          if (errEnc) {
            BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to attach FEC encode worker: " << errEnc.message();
            _Callbacks.OnEndpointStateChanged(session, TunnelState::Failed,
                                              "Failed to attach FEC encode worker: " + errEnc.message());
            co_return std::monostate{};
          }
        }
        if (fecDecode) {
          auto errDec = co_await _RunningContext->Graph->AttachWorker(fecDecode);
          if (errDec) {
            if (fecEncode) {
              co_await _RunningContext->Graph->DetachWorker(fecEncode);
            }
            BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to attach FEC decode worker: " << errDec.message();
            _Callbacks.OnEndpointStateChanged(session, TunnelState::Failed,
                                              "Failed to attach FEC decode worker: " + errDec.message());
            co_return std::monostate{};
          }
        }

        auto err = co_await _RunningContext->Graph->AttachEndpoint(branchNode, inboundTarget);
        if (err) {
          if (fecDecode) {
            co_await _RunningContext->Graph->DetachWorker(fecDecode);
          }
          if (fecEncode) {
            co_await _RunningContext->Graph->DetachWorker(fecEncode);
          }
          BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to attach channel branch for " << data.Channel->GetName()
                                   << ": " << err.message();
          _Callbacks.OnEndpointStateChanged(session, TunnelState::Failed,
                                            "Failed to attach channel branch: " + err.message());
          co_return std::monostate{};
        }

        if (_RunningContext->StatsLogger) {
          _RunningContext->StatsLogger->WatchEndpoint(data.Channel);
          if (fecSession) {
            _RunningContext->StatsLogger->WatchFecSession(fecSession);
          }
        }

        _Callbacks.OnEndpointStateChanged(session, TunnelState::Running, "");
        co_return VpnClientSession::ActionStarted{.Channel = data.Channel,
                                                  .BranchNode = std::move(branchNode),
                                                  .OutboundSink = std::move(outboundSink),
                                                  .InboundTarget = std::move(inboundTarget),
                                                  .FecSessionPtr = std::move(fecSession),
                                                  .FecEncodeWorker = std::move(fecEncode),
                                                  .FecDecodeWorker = std::move(fecDecode)};
      },
  });

  if (session->State.IsState<VpnClientSession::State::kRunning>() && _RunningContext && _RunningContext->Graph) {
    if (auto errConstraint = _RunningContext->Graph->ResolveConstraints(); errConstraint) {
      BOOST_LOG_TRIVIAL(error) << GetName()
                               << ": Failed to resolve pipeline constraints after session start: "
                               << errConstraint.message();
    }
  }
}

auto VpnClient::OnChannelClosed(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> {
  auto session = dynamic_cast<VpnClientSession&>(target).shared_from_this();
  BOOST_LOG_TRIVIAL(info) << GetName() << ": on channel closed: " << session->GetDescription();
  if (_State != State::kRunning && _State != State::kStopping) {
    co_return;
  }

  co_await session->State.Action(Overload{
      [&](C<VpnClientSession::State::kRunning>, auto& data) -> Omni::Fiber::Coroutine<VpnClientSession::ActionStopped> {
        co_await _RunningContext->Graph->DetachEndpoint(data.BranchNode);
        if (data.FecEncodeWorker) {
          co_await _RunningContext->Graph->DetachWorker(data.FecEncodeWorker);
        }
        if (data.FecDecodeWorker) {
          co_await _RunningContext->Graph->DetachWorker(data.FecDecodeWorker);
        }
        session->AccumulatedStats += data.BranchNode->GetTrafficStats();
        _Callbacks.OnEndpointStateChanged(session, TunnelState::Starting, "");
        co_return VpnClientSession::ActionStopped{.Channel = data.Channel};
      },
      [&](C<VpnClientSession::State::kStopping>,
          auto& data) -> Omni::Fiber::Coroutine<VpnClientSession::ActionStopped> {
        co_await _RunningContext->Graph->DetachEndpoint(data.BranchNode);
        if (data.FecEncodeWorker) {
          co_await _RunningContext->Graph->DetachWorker(data.FecEncodeWorker);
        }
        if (data.FecDecodeWorker) {
          co_await _RunningContext->Graph->DetachWorker(data.FecDecodeWorker);
        }
        session->AccumulatedStats += data.BranchNode->GetTrafficStats();
        _Callbacks.OnEndpointStateChanged(session, TunnelState::Stopped, "");
        co_return VpnClientSession::ActionStopped{.Channel = data.Channel};
      },
  });
}

auto VpnClient::MigrateTun() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!_RunningContext.has_value()) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to migrate TUN endpoint: _RunningContext not active";
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto newTun = _RunningContext->Mode->CreateEndpoint(_Executor);
  if (!newTun) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to create new TUN endpoint during migration";
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  BOOST_LOG_TRIVIAL(info) << GetName() << ": migrating TUN endpoint";
  auto errStart = co_await _RunningContext->Graph->RunOnControlFiber(
      [newTun]() -> Omni::Fiber::Coroutine<ErrorCode> { co_return co_await newTun->Start(); });
  if (errStart) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to start new Tun during migration: " << errStart.message();
    co_return errStart;
  }

  auto oldTun = _RunningContext->Tun;
  auto errReplace = co_await _RunningContext->Graph->ReplaceEndpoint(_RunningContext->OsEndpoint, newTun);
  if (errReplace) {
    BOOST_LOG_TRIVIAL(error) << GetName() << ": Failed to replace TUN endpoint in graph: " << errReplace.message();
    co_await _RunningContext->Graph->RunOnControlFiber(
        [newTun]() -> Omni::Fiber::Coroutine<ErrorCode> { co_return co_await newTun->Stop(); });
    co_return errReplace;
  }

  _RunningContext->Tun = std::move(newTun);
  if (_RunningContext->OsFanIn) {
    // Wait for any in-flight write to oldTun to finish before stopping oldTun.
    co_await _RunningContext->OsFanIn->Drain();
  }
  if (oldTun) {
    co_await _RunningContext->Graph->RunOnControlFiber(
        [oldTun]() -> Omni::Fiber::Coroutine<ErrorCode> { co_return co_await oldTun->Stop(); });
  }
  co_return ErrorCode{};
}

auto VpnClient::Resolve(const ConnectionTracker::ConnectionKey& key) const -> std::optional<Interface::RoutingAction> {
  if (!_RunningContext.has_value() || !_RunningContext->Transport) {
    return std::nullopt;
  }
  if (_RunningContext->Transport->ShouldBypassConnection(key)) {
    return Interface::ByPassRoute{};
  }
  return std::nullopt;
}

auto VpnClient::GetConnections() const -> std::vector<Interface::TrackedConnectionInfo> {
  if (!_ConnectionTracker) {
    return {};
  }
  auto entries = _ConnectionTracker->GetConnections();
  std::vector<Interface::TrackedConnectionInfo> result;
  result.reserve(entries.size());
  for (const auto& entry : entries) {
    result.push_back({.Connection = ToFlowConnection(entry.Key), .Mark = entry.Mark});
  }
  return result;
}

auto VpnClient::GetTrafficStats(const std::weak_ptr<VpnClientSession>& weak)
    -> std::optional<Interface::VpnTrafficStats> {
  if (auto session = weak.lock(); session) {
    switch (session->State.GetState()) {
    case VpnClientSession::State::kNone:
      return Interface::VpnTrafficStats{session->AccumulatedStats, TunnelState::Stopped, 0};
    case VpnClientSession::State::kStarting:
      return Interface::VpnTrafficStats{session->AccumulatedStats, TunnelState::Starting, 0};
    case VpnClientSession::State::kStartInterrupted:
      return Interface::VpnTrafficStats{session->AccumulatedStats, TunnelState::Stopping, 0};
    case VpnClientSession::State::kRunning: {
      auto& data = session->State.GetData<VpnClientSession::State::kRunning>();
      return Interface::VpnTrafficStats{session->AccumulatedStats + data.BranchNode->GetTrafficStats(),
                                        TunnelState::Running, MuxTransport::QueryEndpointRoundTripTimeMs(data.Channel)};
    }
    case VpnClientSession::State::kStopping: {
      auto& data = session->State.GetData<VpnClientSession::State::kStopping>();
      return Interface::VpnTrafficStats{session->AccumulatedStats + data.BranchNode->GetTrafficStats(),
                                        TunnelState::Stopping,
                                        MuxTransport::QueryEndpointRoundTripTimeMs(data.Channel)};
    }
    }
  }
  return std::nullopt;
}

} // namespace gh
