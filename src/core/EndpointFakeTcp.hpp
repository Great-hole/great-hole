#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/asio.hpp>

#include "Cancel.hpp"
#include "ChaCha20Poly1305.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "Event.hpp"
#include "Fiber.hpp"
#include "IPv4TcpPacket.hpp"
#include "MultiConnScheduler.hpp"
#include "Packet.hpp"
#include "Resolver.hpp"
#include "RpcServiceBase.hpp"
#include "TransportAuth.hpp"

namespace gh {

struct FakeTcpConfig {
  std::string LocalIp = "198.51.100.1";
  uint16_t LocalPort = 0; // >0 for server passive listener; 0 for client ephemeral ports
  uint32_t TarpitMinMs = 3000;
  uint32_t TarpitMaxMs = 10000;
  std::size_t MaxTarpitConns = 16;
  uint32_t ReplayWindowSec = 300;
  std::size_t MaxServerConns = 64;
  uint32_t HandshakeTimeoutMs = 6000;
  bool VerifyChecksum = true;
  TransportCipher Cipher = TransportCipher::kNone;
  bool ObfuscateLength = true;
};

struct FakeTcpChannelConfig {
  std::size_t Conns = 4; // 1..8 parallel stateful TCP flows
  FlowAffinity Affinity = FlowAffinity::kFiveTuple;
  double MaxTxMbps = 220.0;                    // Token-bucket pacing ceiling
  double MinTxMbps = 45.0;                     // Minimum pacing floor under queue inflation
  uint32_t RttInflateMs = 35;                  // Queue-buildup threshold above min_rtt triggering gentle backoff
  uint32_t InflightCapBytes = 4 * 1024 * 1024; // Per-flow unacked cap (<= 16 MB advertised window)
  uint32_t KeepaliveMs = 5000;
  uint32_t TimeoutMs = 18000;
};

struct FakeTcpStatsSnapshot {
  uint64_t TxPackets = 0;
  uint64_t RxPackets = 0;
  uint64_t TxBytes = 0;
  uint64_t RxBytes = 0;
  uint64_t OooDirectDeliveries = 0;
  uint64_t HolePatchRetransmits = 0;
  uint64_t RtoRetransmits = 0;
  uint64_t SackAcksSent = 0;
  uint64_t AqmDrops = 0;
  uint64_t AuthFailures = 0;
  uint64_t TarpitActivations = 0;
  uint64_t Reconnects = 0;
  std::size_t ReadyConns = 0;
  uint64_t MinRttMs = 0;
  uint64_t SrttMs = 0;
  double CurPacingMbps = 0.0;
};

// Cross-platform user-space stateful TCP packet engine composed over any L3 carrier Endpoint
// (e.g. Linux Tun endpoint, Windows WinDivert carrier endpoint, UDP tunnel, or in-memory test wire).
// Eliminates TCP-over-TCP head-of-line blocking via segment-aligned framing with 0-RTT out-of-order
// direct delivery and RFC 2018 SACK selective hole-patching while maintaining valid 3-way TCP state.
class FakeTcp final : public RpcServiceBase, public ResolveFor {
public:
  class Channel;
  struct ConnState;

  using VirtualWireFn = std::function<void(std::span<const uint8_t>)>;

  explicit FakeTcp(boost::asio::any_io_executor executor, FakeTcpConfig cfg = {});
  FakeTcp(boost::asio::any_io_executor executor, std::shared_ptr<Endpoint> carrier, FakeTcpConfig cfg = {});
  ~FakeTcp() override;

  FakeTcp(const FakeTcp&) = delete;
  auto operator=(const FakeTcp&) -> FakeTcp& = delete;
  FakeTcp(FakeTcp&&) = delete;
  auto operator=(FakeTcp&&) -> FakeTcp& = delete;

  [[nodiscard]] auto GetResolveFor() -> ResolveFor& { return *this; }
  [[nodiscard]] auto GetExecutor() -> boost::asio::any_io_executor override { return _Executor; }
  [[nodiscard]] auto GetService() -> std::string override { return "great_hole_fake_tcp"; }
  [[nodiscard]] auto GetProtocol() -> Protocol override { return Protocol::Tcp; }

  void SetChannelNotification(UdpDynMux::ChannelNotification& notification) { _Notification = notification; }

  [[nodiscard]] auto GetConfig() const noexcept -> const FakeTcpConfig& { return _Cfg; }
  [[nodiscard]] auto LocalIpHostOrder() const noexcept -> uint32_t { return _LocalIp; }
  [[nodiscard]] auto LocalBoundPort() const noexcept -> std::optional<uint16_t> {
    return _Cfg.LocalPort > 0U ? std::optional<uint16_t>(_Cfg.LocalPort) : std::nullopt;
  }
  [[nodiscard]] auto MatchesOuterTcpFlow(const boost::asio::ip::address& remoteAddr, uint16_t localPort,
                                         uint16_t remotePort) const noexcept -> bool;

  auto CreateChannel(std::vector<uint8_t> psk, FakeTcpChannelConfig chCfg = {},
                     UdpDynMux::ChannelNotificationTarget* target = nullptr)
      -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>>;
  auto CreateChannel(std::vector<uint8_t> psk, std::shared_ptr<ResolverEndpoint> resolver,
                     FakeTcpChannelConfig chCfg = {}, UdpDynMux::ChannelNotificationTarget* target = nullptr)
      -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>>;
  auto RemoveChannel(std::shared_ptr<Channel> channel) -> Omni::Fiber::Coroutine<void>;

  // Optional direct virtual-wire hooks for deterministic packet-level inspection / drop / reorder tests
  void SetVirtualWireSender(VirtualWireFn senderFn) { _VirtualWireOut = std::move(senderFn); }
  void InjectVirtualWirePacket(std::span<const uint8_t> rawIpv4Pkt);

  [[nodiscard]] auto AuthFailures() const noexcept -> uint64_t { return _AuthFailures; }
  [[nodiscard]] auto TarpitActivations() const noexcept -> uint64_t { return _TarpitActivations; }
  [[nodiscard]] auto GetAggregateStatsSnapshot() const noexcept -> FakeTcpStatsSnapshot;
  [[nodiscard]] auto GetName() const -> std::string override;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  auto CarrierReadLoop() -> Omni::Fiber::Coroutine<void>;
  auto CarrierWriteLoop() -> Omni::Fiber::Coroutine<void>;
  auto TickLoop() -> Omni::Fiber::Coroutine<void>;

  void HandleIncomingWirePacket(std::span<const uint8_t> raw);
  void HandleServerSyn(const FakeTcpWire::ParsedTcpPacket& pkt);
  void ProcessConnSegment(const std::shared_ptr<ConnState>& conn, const FakeTcpWire::ParsedTcpPacket& pkt);

  void SendWirePacket(std::span<const uint8_t> raw);
  void SendTcpSegment(ConnState& conn, uint8_t flags, uint32_t seq, std::span<const uint8_t> payload,
                      bool includeSacks);
  void QueueOrSendPureAck(ConnState& conn, bool includeSacks);
  void FlushDeferredPureAcks();
  [[nodiscard]] auto AcquireWirePacket(std::size_t len) -> Packet;
  void ReleaseWirePacket(Packet&& pkt) noexcept;

  [[nodiscard]] auto AllocateClientPort() -> uint16_t;
  [[nodiscard]] static auto MakeFlowKey(uint32_t peerIp, uint16_t peerPort, uint16_t localPort) noexcept -> uint64_t {
    return (static_cast<uint64_t>(peerIp) << 32U) | (static_cast<uint64_t>(peerPort) << 16U) |
           static_cast<uint64_t>(localPort);
  }
  void RegisterConn(uint64_t key, const std::shared_ptr<ConnState>& conn);
  void UnregisterConn(uint64_t key, const ConnState* expected = nullptr);

  boost::asio::any_io_executor _Executor;
  std::shared_ptr<Endpoint> _Carrier;
  FakeTcpConfig _Cfg;
  uint32_t _LocalIp = 0;

  VirtualWireFn _VirtualWireOut;
  std::deque<Packet> _WireTxQueue;
  std::vector<Packet> _WirePktPool;
  bool _DeferPureAck = false;
  std::vector<ConnState*> _PendingAckConns;
  std::shared_ptr<Omni::Fiber::Event<void>> _WireTxWaiter;

  std::shared_ptr<Omni::Fiber::Fiber> _CarrierReadFiber;
  std::shared_ptr<Omni::Fiber::Fiber> _CarrierWriteFiber;
  std::shared_ptr<Omni::Fiber::Fiber> _TickFiber;

  std::vector<std::shared_ptr<Channel>> _Channels;
  std::unordered_map<uint64_t, std::shared_ptr<ConnState>> _ConnMap;
  ReplayWindow _ReplayWindow;

  std::reference_wrapper<UdpDynMux::ChannelNotification> _Notification = UdpDynMux::_NoopChannelNotification;
  uint16_t _NextIpId = 1;
  std::size_t _ActiveTarpits = 0;
  uint64_t _AuthFailures = 0;
  uint64_t _TarpitActivations = 0;
  std::mt19937 _Rng{std::random_device{}()};
};

class FakeTcp::Channel final : public Endpoint, public std::enable_shared_from_this<FakeTcp::Channel> {
  friend class FakeTcp;

public:
  Channel(FakeTcp& parent, std::vector<uint8_t> psk, std::shared_ptr<ResolverEndpoint> resolver,
          FakeTcpChannelConfig cfg, UdpDynMux::ChannelNotificationTarget* target = nullptr);
  ~Channel() override;

  Channel(const Channel&) = delete;
  auto operator=(const Channel&) -> Channel& = delete;
  Channel(Channel&&) = delete;
  auto operator=(Channel&&) -> Channel& = delete;

  [[nodiscard]] auto GetName() const -> std::string override;
  void SetReadHeadroom(std::size_t headroom) override { _ReadHeadroom.store(headroom, std::memory_order_relaxed); }
  [[nodiscard]] auto GetReadHeadroom() const noexcept -> std::size_t { return _ReadHeadroom.load(std::memory_order_relaxed); }
  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto ReadBatch(std::span<Packet> packets, std::size_t& packetsRead, Cancel& cancel)
      -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto WriteBatch(std::span<Packet> packets, std::size_t& packetsWritten, Cancel& cancel)
      -> Omni::Fiber::Coroutine<ErrorCode> override;

  [[nodiscard]] auto GetStatsSnapshot() const noexcept -> FakeTcpStatsSnapshot;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  auto ResolvePeerSerialized() -> Omni::Fiber::Coroutine<std::optional<std::pair<uint32_t, uint16_t>>>;
  auto ClientSlotResolveAndConnect(std::size_t slotIdx) -> Omni::Fiber::Coroutine<void>;
  void AttachServerConn(const std::shared_ptr<ConnState>& conn);

  auto EnqueueAppPacket(std::span<const uint8_t> payload, bool drainImmediately = true) -> bool;
  void DrainChannelTx(uint64_t nowMs);
  auto TryTransmitOne(std::span<const uint8_t> pkt, std::span<ConnState*> ready, uint64_t nowMs, bool& blockedByTokens,
                      double& deficitOut) -> bool;
  [[nodiscard]] auto GatherReadyConns(std::array<ConnState*, 16>& ready) const noexcept -> std::size_t;
  [[nodiscard]] auto SelectTxConn(std::span<const uint8_t> payload, std::span<ConnState*> ready) noexcept -> ConnState*;
  void ArmPacingTimer(double deficitBytes);
  void RefillTokens(uint64_t nowNs);
  void OnConnTick(uint64_t nowMs);
  [[nodiscard]] auto HasPendingRetx() const noexcept -> bool;
  [[nodiscard]] auto AcquirePacket(std::size_t len, std::size_t headroom = 0) -> Packet;
  void ReleasePacket(Packet&& pkt) noexcept;
  void DeliverInnerRx(Packet&& pkt, bool wasOoo);
  void NotifyReadyStateChanged();

  FakeTcp& _Parent;
  std::vector<uint8_t> _Psk;
  std::shared_ptr<ResolverEndpoint> _PeerResolver;
  FakeTcpChannelConfig _Cfg;
  UdpDynMux::ChannelNotificationTarget* _Target = nullptr;
  std::shared_ptr<Omni::Fiber::Event<void>> _StateWaiter;

  std::optional<std::pair<uint32_t, uint16_t>> _CachedPeer;
  uint64_t _CachedPeerMs = 0;
  std::shared_ptr<Omni::Fiber::Event<void>> _ResolvingWaiter;

  std::vector<std::shared_ptr<ConnState>> _Conns;
  std::size_t _TxRrCursor = 0;
  std::size_t _RetxRrCursor = 0;
  NonIpBurstStriper _NonIpStriper;

  std::deque<Packet> _AppTxQueue;
  std::vector<Packet> _PktPool;
  double _CurRateMbps = 220.0;
  double _TokensBytes = 65536.0;
  uint64_t _LastTokenNs = 0;
  uint64_t _LastRateAdjustMs = 0;
  boost::asio::steady_timer _PacingTimer;
  bool _PacingArmed = false;

  std::atomic<std::size_t> _ReadHeadroom{0};
  std::deque<Packet> _RxQueue;
  std::shared_ptr<Omni::Fiber::Event<void>> _RxWaiter;

  uint64_t _TxPackets = 0;
  uint64_t _RxPackets = 0;
  uint64_t _TxBytes = 0;
  uint64_t _RxBytes = 0;
  uint64_t _OooDirectDeliveries = 0;
  uint64_t _HolePatchRetransmits = 0;
  uint64_t _RtoRetransmits = 0;
  uint64_t _SackAcksSent = 0;
  uint64_t _AqmDrops = 0;
  uint64_t _Reconnects = 0;
};

} // namespace gh
