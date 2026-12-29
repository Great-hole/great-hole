#pragma once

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
#include <vector>

#include <boost/asio.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "Event.hpp"
#include "Fiber.hpp"
#include "MultiConnScheduler.hpp"
#include "Packet.hpp"
#include "Resolver.hpp"
#include "RpcServiceBase.hpp"
#include "TransportAuth.hpp"

namespace gh {

// Multi-connection framed TCP transport pool eliminating single-connection TCP-over-TCP
// head-of-line collapse via 5-tuple flow pinning, 512-packet non-IP burst striping,
// super-record coalescing, 3-tier AQM tail-drop, stall detection, and staggered rotation.
class TcpPool final : public RpcServiceBase, public ResolveFor {
public:
  class Channel;
  struct ConnSlot;

  explicit TcpPool(boost::asio::any_io_executor executor, TcpPoolConfig cfg = {});
  TcpPool(boost::asio::any_io_executor executor, boost::asio::ip::tcp::endpoint bindEp, TcpPoolConfig cfg = {});
  ~TcpPool() override;

  TcpPool(const TcpPool&) = delete;
  auto operator=(const TcpPool&) -> TcpPool& = delete;
  TcpPool(TcpPool&&) = delete;
  auto operator=(TcpPool&&) -> TcpPool& = delete;

  [[nodiscard]] auto GetResolveFor() -> ResolveFor& { return *this; }
  [[nodiscard]] auto GetExecutor() -> boost::asio::any_io_executor override { return _Executor; }
  [[nodiscard]] auto GetService() -> std::string override { return "great_hole_tcp_pool"; }
  [[nodiscard]] auto GetProtocol() -> Protocol override { return Protocol::Tcp; }

  void SetChannelNotification(UdpDynMux::ChannelNotification& notification) { _Notification = notification; }

  [[nodiscard]] auto LocalEndpoint() const -> boost::asio::ip::tcp::endpoint;
  [[nodiscard]] auto LocalBoundPort() const noexcept -> std::optional<uint16_t>;
  [[nodiscard]] auto MatchesOuterTcpFlow(const boost::asio::ip::address& remoteAddr, uint16_t localPort,
                                         uint16_t remotePort) const noexcept -> bool;
  [[nodiscard]] auto GetConfig() const noexcept -> const TcpPoolConfig& { return _Cfg; }

  auto CreateChannel(std::vector<uint8_t> psk, TcpPoolChannelConfig chCfg = {},
                     UdpDynMux::ChannelNotificationTarget* target = nullptr)
      -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>>;
  auto CreateChannel(std::vector<uint8_t> psk, std::shared_ptr<ResolverEndpoint> resolver,
                     TcpPoolChannelConfig chCfg = {}, UdpDynMux::ChannelNotificationTarget* target = nullptr)
      -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>>;
  auto RemoveChannel(std::shared_ptr<Channel> channel) -> Omni::Fiber::Coroutine<void>;

  [[nodiscard]] auto AuthFailures() const noexcept -> uint64_t { return _AuthFailures; }
  [[nodiscard]] auto TarpitActivations() const noexcept -> uint64_t { return _TarpitActivations; }
  [[nodiscard]] auto GetAggregateStatsSnapshot() const noexcept -> TcpPoolStatsSnapshot;
  [[nodiscard]] auto GetName() const -> std::string override;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  struct TarpitEntry {
    std::shared_ptr<boost::asio::ip::tcp::socket> Sock;
    std::shared_ptr<Cancel> Stop;
  };

  auto AcceptLoop() -> Omni::Fiber::Coroutine<void>;
  auto HandleAcceptedSocket(boost::asio::ip::tcp::socket sock) -> Omni::Fiber::Coroutine<void>;
  auto RunTarpit(boost::asio::ip::tcp::socket sock) -> Omni::Fiber::Coroutine<void>;

  static void TuneTcpSocket(boost::asio::ip::tcp::socket& sock, bool enableBbr, int recvBuf, int sendBuf);

  boost::asio::any_io_executor _Executor;
  TcpPoolConfig _Cfg;
  bool _HasListener = false;
  boost::asio::ip::tcp::endpoint _BindEp;
  boost::asio::ip::tcp::acceptor _Acceptor;

  std::vector<std::shared_ptr<Channel>> _Channels;
  ReplayWindow _ReplayWindow;
  std::deque<TarpitEntry> _Tarpits;
  std::deque<std::shared_ptr<Cancel>> _HandshakeCancels;
  std::shared_ptr<Omni::Fiber::Fiber> _AcceptFiber;

  std::reference_wrapper<UdpDynMux::ChannelNotification> _Notification = UdpDynMux::_NoopChannelNotification;
  uint64_t _AuthFailures = 0;
  uint64_t _TarpitActivations = 0;
  uint64_t _AcceptFiberSeq = 0;
  std::mt19937 _Rng{std::random_device{}()};
};

class TcpPool::Channel final : public Endpoint, public std::enable_shared_from_this<TcpPool::Channel> {
  friend class TcpPool;

public:
  Channel(TcpPool& parent, std::vector<uint8_t> psk, std::shared_ptr<ResolverEndpoint> resolver,
          TcpPoolChannelConfig cfg, UdpDynMux::ChannelNotificationTarget* target = nullptr);
  ~Channel() override;

  Channel(const Channel&) = delete;
  auto operator=(const Channel&) -> Channel& = delete;
  Channel(Channel&&) = delete;
  auto operator=(Channel&&) -> Channel& = delete;

  [[nodiscard]] auto GetName() const -> std::string override;
  void SetReadHeadroom(std::size_t headroom) override { _ReadHeadroom.store(headroom, std::memory_order_relaxed); }
  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  [[nodiscard]] auto GetStatsSnapshot() const noexcept -> TcpPoolStatsSnapshot;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  void AttachServerSlot(std::shared_ptr<ConnSlot> slot);
  static void CloseSlot(const std::shared_ptr<ConnSlot>& slot);
  void EnqueuePacketInternal(std::span<const uint8_t> payload);
  void ScheduleSlotFlush(const std::shared_ptr<ConnSlot>& slot);
  void SealStagedToPending(ConnSlot& slot);
  void FlushSlotNow(const std::shared_ptr<ConnSlot>& slot);
  void EnqueueControlFrame(const std::shared_ptr<ConnSlot>& slot, TcpPoolProto::FrameType type,
                           std::span<const uint8_t> body = {});

  auto ResolvePeerEndpoint(bool forceRefresh) -> Omni::Fiber::Coroutine<std::optional<boost::asio::ip::tcp::endpoint>>;
  auto ClientSlotLoop(std::size_t slotIdx) -> Omni::Fiber::Coroutine<void>;
  auto SlotReadLoop(std::shared_ptr<ConnSlot> slot) -> Omni::Fiber::Coroutine<void>;
  auto SlotDrainWriteLoop(std::shared_ptr<ConnSlot> slot) -> Omni::Fiber::Coroutine<void>;
  auto MaintenanceLoop() -> Omni::Fiber::Coroutine<void>;

  void DeliverRxPacket(std::span<const uint8_t> payload);
  void NotifyReadyStateChanged();

  TcpPool& _Parent;
  std::vector<uint8_t> _Psk;
  std::shared_ptr<ResolverEndpoint> _PeerResolver;
  TcpPoolChannelConfig _Cfg;
  UdpDynMux::ChannelNotificationTarget* _Target = nullptr;
  std::shared_ptr<Omni::Fiber::Event<void>> _StateWaiter;

  std::optional<boost::asio::ip::tcp::endpoint> _CachedPeerEp;
  uint64_t _CachedPeerMs = 0;
  std::shared_ptr<Omni::Fiber::Event<void>> _ResolvingWaiter;

  std::vector<std::shared_ptr<ConnSlot>> _Slots;
  std::size_t _RrCursor = 0;
  NonIpBurstStriper _NonIpStriper;

  std::atomic<std::size_t> _ReadHeadroom{0};
  std::deque<Packet> _RxQueue;
  std::shared_ptr<Omni::Fiber::Event<void>> _RxWaiter;

  std::optional<std::reference_wrapper<Omni::Fiber::Fiber>> _WorkFiber;
  std::vector<std::shared_ptr<Omni::Fiber::Fiber>> _DynamicFibers;
  uint64_t _FiberSeq = 0;

  uint64_t _TxPackets = 0;
  uint64_t _RxPackets = 0;
  uint64_t _TxBytes = 0;
  uint64_t _RxBytes = 0;
  uint64_t _TxRecords = 0;
  uint64_t _RxRecords = 0;
  uint64_t _AqmDropsTcp = 0;
  uint64_t _AqmDropsUdp = 0;
  uint64_t _Reconnects = 0;
};

} // namespace gh
