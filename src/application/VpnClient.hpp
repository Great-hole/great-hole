#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <boost/asio.hpp>
#include <boost/asio/any_io_executor.hpp>

#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "DnsPacketEndpoint.hpp"
#include "Endpoint.hpp"
#include "EndpointNode.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "FecConfig.hpp"
#include "Filter.hpp"
#include "InterfaceCommonTypes.hpp"
#include "MuxTransport.hpp"
#include "Packet.hpp"
#include "PipelineGraph.hpp"
#include "PipelineNode.hpp"
#include "PipelineRoutingNodes.hpp"
#include "RoutingMode.hpp"
#include "ServiceBase.hpp"
#include "SplitRule.hpp"
#include "StateMachine.hpp"
#include "TunnelStatsLogger.hpp"
#include "VpnRoutingNode.hpp"

namespace gh {

class VpnClientSession;

class VpnClient : public ServiceBase, public UdpDynMux::ChannelNotification, public SplitRule::Callback {
public:
  struct TunnelOptions {
    std::vector<char> EncryptionKey;
    std::shared_ptr<MuxTransport> Transport;
    std::optional<std::shared_ptr<gh::Filter>> CustomFilter;
    std::optional<FecConfig> Fec;
    std::shared_ptr<TunnelStatsLogger> StatsLogger;
  };

  class Mark : public ConnectionMark, public PacketMark {
  public:
    struct ToBeSelected {};
    struct Bypass {};
    struct Discard {};
    struct RouteVia {
      std::weak_ptr<VpnClientSession> Endpoint;
    };
    struct DnsForward {
      std::weak_ptr<DnsPacketEndpoint> Listener;
    };
    using ValueType = std::variant<ToBeSelected, Bypass, Discard, RouteVia, DnsForward>;

    explicit Mark() : _Value(ToBeSelected{}) {}
    explicit Mark(Bypass /*unused*/) : _Value(Bypass{}) {}
    explicit Mark(Discard /*unused*/) : _Value(Discard{}) {}
    explicit Mark(RouteVia routeVia) : _Value(std::move(routeVia)) {}
    explicit Mark(DnsForward dnsForward) : _Value(std::move(dnsForward)) {}
    ~Mark() override = default;

    Mark(const Mark&) = delete;
    auto operator=(const Mark&) -> Mark& = delete;
    Mark(Mark&&) = delete;
    auto operator=(Mark&&) -> Mark& = delete;

    [[nodiscard]] auto GetDescription() const -> std::string override;
    [[nodiscard]] auto Validate() const -> bool override;
    [[nodiscard]] auto GetValue() -> ValueType& { return _Value; }
    void Swap(Mark& other) { _Value.swap(other._Value); }

  private:
    ValueType _Value;
  };

  VpnClient(boost::asio::any_io_executor executor, Interface::DataPlaneCallbacks& callbacks);
  ~VpnClient() override;

  VpnClient(const VpnClient&) = delete;
  auto operator=(const VpnClient&) -> VpnClient& = delete;
  VpnClient(VpnClient&&) = delete;
  auto operator=(VpnClient&&) -> VpnClient& = delete;

  [[nodiscard]] auto GetName() const -> std::string override;
  [[nodiscard]] auto GetLocalPort() const -> std::optional<uint16_t> {
    if (_RunningContext.has_value() && _RunningContext->Transport) {
      return _RunningContext->Transport->GetLocalPort();
    }
    return std::nullopt;
  }

  [[nodiscard]] auto GetRoutingMode() -> std::optional<std::reference_wrapper<RoutingMode>> {
    if (_RunningContext.has_value() && _RunningContext->Mode) {
      return *_RunningContext->Mode;
    }
    return std::nullopt;
  }

  auto Start() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Start(std::unique_ptr<RoutingMode> routingMode, std::vector<char> encryptionKey = {},
             std::weak_ptr<SplitRule> vpnSplitRule = {}) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto StartWithOptions(std::unique_ptr<RoutingMode> routingMode, TunnelOptions options,
                        std::weak_ptr<SplitRule> vpnSplitRule = {}) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto Stop() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto MigrateTun() -> Omni::Fiber::Coroutine<ErrorCode>;

  // Explicit control-plane registration for local service endpoints (e.g., DnsEndpointListener).
  auto AttachLocalEndpoint(std::shared_ptr<DnsPacketEndpoint> endpoint) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto DetachLocalEndpoint(const std::shared_ptr<DnsPacketEndpoint>& endpoint) -> Omni::Fiber::Coroutine<void>;

  auto AddEndpoint(const UdpDynMux::PskType& psk, const std::string& address) -> std::weak_ptr<VpnClientSession>;
  auto AddEndpoint(std::span<const uint8_t> psk, const std::string& address) -> std::weak_ptr<VpnClientSession>;
  void RemoveEndpoint(const std::weak_ptr<VpnClientSession>& weak);

  auto StartEndpoint(const std::weak_ptr<VpnClientSession>& weak) -> Omni::Fiber::Coroutine<void>;
  auto StopEndpoint(const std::weak_ptr<VpnClientSession>& weak) -> Omni::Fiber::Coroutine<void>;

  [[nodiscard]] auto Resolve(const ConnectionTracker::ConnectionKey& key) const
      -> std::optional<Interface::RoutingAction> override;
  [[nodiscard]] auto GetConnections() const -> std::vector<Interface::TrackedConnectionInfo>;
  [[nodiscard]] auto GetPipelineGraph() const -> std::optional<Interface::GraphSnapshot> {
    if (_RunningContext.has_value() && _RunningContext->Graph) {
      return _RunningContext->Graph->GetSnapshot();
    }
    return std::nullopt;
  }

  static auto GetTrafficStats(const std::weak_ptr<VpnClientSession>& weak) -> std::optional<Interface::VpnTrafficStats>;

  auto OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> override;
  auto OnChannelClosed(UdpDynMux::ChannelNotificationTarget& target) -> Omni::Fiber::Coroutine<void> override;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  struct RunningContext {
    struct LocalBranchEntry {
      std::shared_ptr<DnsPacketEndpoint> Endpoint;
      std::shared_ptr<EndpointNode> BranchNode;
      std::shared_ptr<PipelineSink<Packet>> InboundNode;
    };

    RunningContext(VpnClient& parent, std::unique_ptr<RoutingMode> mode, std::shared_ptr<Endpoint> tun,
                   std::shared_ptr<MuxTransport> transport, std::shared_ptr<gh::Filter> filter,
                   std::optional<FecConfig> fec, std::shared_ptr<TunnelStatsLogger> statsLogger,
                   std::weak_ptr<gh::SplitRule> vpnSplitRule);

    std::unique_ptr<RoutingMode> Mode;
    std::shared_ptr<Endpoint> Tun;
    std::shared_ptr<MuxTransport> Transport;
    std::shared_ptr<gh::Filter> Filter;
    std::optional<FecConfig> Fec;
    std::shared_ptr<TunnelStatsLogger> StatsLogger;
    std::weak_ptr<gh::SplitRule> VpnSplitRule;

    std::shared_ptr<PipelineGraph> Graph;
    std::shared_ptr<EndpointNode> OsEndpoint;
    std::shared_ptr<FanInNode<Packet>> OsFanIn;
    std::shared_ptr<VpnOutboundNode> OutboundRouter;
    std::map<std::weak_ptr<DnsPacketEndpoint>, LocalBranchEntry, std::owner_less<std::weak_ptr<DnsPacketEndpoint>>>
        LocalBranches;
  };

  boost::asio::any_io_executor _Executor;
  Interface::DataPlaneCallbacks& _Callbacks;
  std::shared_ptr<ConnectionTracker> _ConnectionTracker;

  std::set<std::shared_ptr<VpnClientSession>, std::owner_less<>> _Sessions;
  std::optional<RunningContext> _RunningContext;
};

class VpnClientSession : public UdpDynMux::ChannelNotificationTarget,
                         public std::enable_shared_from_this<VpnClientSession> {
public:
  explicit VpnClientSession(const UdpDynMux::PskType& pskArr, std::string addr)
      : psk(pskArr.begin(), pskArr.end()), address(std::move(addr)) {}
  explicit VpnClientSession(std::span<const uint8_t> pskSpan, std::string addr)
      : psk(pskSpan.begin(), pskSpan.end()), address(std::move(addr)) {}
  ~VpnClientSession() override = default;

  VpnClientSession(const VpnClientSession&) = delete;
  auto operator=(const VpnClientSession&) -> VpnClientSession& = delete;
  VpnClientSession(VpnClientSession&&) = delete;
  auto operator=(VpnClientSession&&) -> VpnClientSession& = delete;

  [[nodiscard]] auto GetDescription() const -> std::string { return address; }

  const std::vector<uint8_t> psk;
  const std::string address;
  Interface::TrafficStats AccumulatedStats;

  enum class State : uint8_t {
    kNone,             // StartEndpoint is not called
    kStarting,         // StartEndpoint is called, not established
    kStartInterrupted, // StartEndpoint is called, StopEndpoint is called before established
    kRunning,          // OnChannelEstablished is received
    kStopping,         // StopEndpoint is called, OnChannelClosed is not received
  };

  struct ActionStart {
    std::shared_ptr<Endpoint> Channel;
  };
  struct ActionStartInterrupted {
    std::shared_ptr<Endpoint> Channel;
  };
  struct ActionClosed {};
  struct ActionStarted {
    std::shared_ptr<Endpoint> Channel;
    std::shared_ptr<EndpointNode> BranchNode;
    std::shared_ptr<PipelineSink<Packet>> OutboundSink;
    std::shared_ptr<PipelineSink<Packet>> InboundTarget;
    std::shared_ptr<FecSession> FecSessionPtr;
    std::shared_ptr<GraphWorkerNode> FecEncodeWorker;
    std::shared_ptr<GraphWorkerNode> FecDecodeWorker;
  };
  struct ActionStop {
    std::shared_ptr<Endpoint> Channel;
    std::shared_ptr<EndpointNode> BranchNode;
    std::shared_ptr<PipelineSink<Packet>> OutboundSink;
    std::shared_ptr<PipelineSink<Packet>> InboundTarget;
    std::shared_ptr<FecSession> FecSessionPtr;
    std::shared_ptr<GraphWorkerNode> FecEncodeWorker;
    std::shared_ptr<GraphWorkerNode> FecDecodeWorker;
  };
  struct ActionStopped {
    std::shared_ptr<Endpoint> Channel;
  };

  struct StateNone {
    explicit StateNone() = default;
    explicit StateNone(const ActionStopped& /*action*/) {}
    explicit StateNone(ActionClosed /*action*/) {}
  };
  struct StateStarting {
    explicit StateStarting(ActionStart action) : Channel(std::move(action.Channel)) {}
    explicit StateStarting(ActionStopped action) : Channel(std::move(action.Channel)) {}

    std::shared_ptr<Endpoint> Channel;
  };
  struct StateStartInterrupted {
    explicit StateStartInterrupted(ActionStartInterrupted action) : Channel(std::move(action.Channel)) {}
    std::shared_ptr<Endpoint> Channel;
  };
  struct StateRunningData {
    explicit StateRunningData(ActionStarted action)
        : Channel(std::move(action.Channel)), BranchNode(std::move(action.BranchNode)),
          OutboundSink(std::move(action.OutboundSink)), InboundTarget(std::move(action.InboundTarget)),
          FecSessionPtr(std::move(action.FecSessionPtr)), FecEncodeWorker(std::move(action.FecEncodeWorker)),
          FecDecodeWorker(std::move(action.FecDecodeWorker)) {}
    std::shared_ptr<Endpoint> Channel;
    std::shared_ptr<EndpointNode> BranchNode;
    std::shared_ptr<PipelineSink<Packet>> OutboundSink;
    std::shared_ptr<PipelineSink<Packet>> InboundTarget;
    std::shared_ptr<FecSession> FecSessionPtr;
    std::shared_ptr<GraphWorkerNode> FecEncodeWorker;
    std::shared_ptr<GraphWorkerNode> FecDecodeWorker;
  };
  struct StateStoppingData {
    explicit StateStoppingData(ActionStop action)
        : Channel(std::move(action.Channel)), BranchNode(std::move(action.BranchNode)),
          OutboundSink(std::move(action.OutboundSink)), InboundTarget(std::move(action.InboundTarget)),
          FecSessionPtr(std::move(action.FecSessionPtr)), FecEncodeWorker(std::move(action.FecEncodeWorker)),
          FecDecodeWorker(std::move(action.FecDecodeWorker)) {}

    std::shared_ptr<Endpoint> Channel;
    std::shared_ptr<EndpointNode> BranchNode;
    std::shared_ptr<PipelineSink<Packet>> OutboundSink;
    std::shared_ptr<PipelineSink<Packet>> InboundTarget;
    std::shared_ptr<FecSession> FecSessionPtr;
    std::shared_ptr<GraphWorkerNode> FecEncodeWorker;
    std::shared_ptr<GraphWorkerNode> FecDecodeWorker;
  };

  StateMachine<State::kNone,
               StateDefines<StateDefine<State::kNone, StateNone>,                         //
                            StateDefine<State::kStarting, StateStarting>,                 //
                            StateDefine<State::kStartInterrupted, StateStartInterrupted>, //
                            StateDefine<State::kRunning, StateRunningData>,               //
                            StateDefine<State::kStopping, StateStoppingData>              //
                            >,
               Transitions<Transition<State::kNone, ActionStart, State::kStarting>,                        //
                           Transition<State::kStarting, ActionStarted, State::kRunning>,                   //
                           Transition<State::kStarting, ActionStartInterrupted, State::kStartInterrupted>, //
                           Transition<State::kStartInterrupted, ActionClosed, State::kNone>,               //
                           Transition<State::kRunning, ActionStop, State::kStopping>,                      //
                           Transition<State::kRunning, ActionStopped, State::kStarting>,                   //
                           Transition<State::kStopping, ActionStopped, State::kNone>                       //
                           >                                                                               //
               >
      State;
};

} // namespace gh
