#include "EndpointFakeTcp.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/trivial.hpp>

#include "Cancel.hpp"
#include "ChaCha20Poly1305.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "ErrorCode.hpp"
#include "Event.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "IPv4TcpPacket.hpp"
#include "MultiConnScheduler.hpp"
#include "Packet.hpp"
#include "PipelineUsageCounter.hpp"
#include "RpcServiceBase.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "ServiceBase.hpp"
#include "TransportAuth.hpp"
#include "Utils/PacketBuilder.hpp"

namespace gh {

namespace {

constexpr std::string_view kFakeTcpLabelC2S = "GH-FAKETCP-v1-C2S";
constexpr std::string_view kFakeTcpLabelS2C = "GH-FAKETCP-v1-S2C";
constexpr std::string_view kFakeTcpLabelKeys = "GH-FAKETCP-v1-KEYS";

enum class SegFrameType : uint8_t {
  kData = 0x01,
  kPing = 0x02,
  kPong = 0x03,
};

// Declarative segment-aligned frame prefix via PacketBuilder.hpp: [innerLen:2][frameType:1] (3 bytes)
using SegmentFrameHeaderComponent =
    PacketComponentContainer<std::tuple<PacketFieldNumeric<uint16_t>, PacketFieldNumeric<uint8_t>>, PacketComponentEnd>;
constexpr std::size_t kFrameHeaderLen = SegmentFrameHeaderComponent::BuilderDataSize; // 3

// Max inner tunnel packet per TCP segment: 1412 - 3 = 1409 bytes
constexpr std::size_t kMaxInnerPayloadLen = FakeTcpWire::kMaxTcpSegPayload - kFrameHeaderLen;

// 16 MB advertised receive window via wscale = 10 (16384 << 10 = 16,777,216 bytes)
constexpr uint8_t kOurWindowScale = 10;
constexpr uint16_t kSynUnscaledWindow = 65535;
constexpr uint16_t kEstScaledWindowField = 16384;
constexpr uint32_t kAdvertisedWindowBytes = static_cast<uint32_t>(kEstScaledWindowField) << kOurWindowScale;

constexpr std::size_t kMaxAppTxQueuePkts = 6144;
constexpr std::size_t kMaxUdpTxQueuePkts = 1536;
constexpr std::size_t kMaxRxQueuePkts = 4096;
constexpr std::size_t kMaxWireTxQueuePkts = 2048;
constexpr std::size_t kMaxFreeSegPool = 512;
constexpr std::size_t kMaxPacketPool = 256;
constexpr double kMaxPacingBurstBytes = 65536.0;
constexpr uint32_t kUdpSpilloverBytes = 768U * 1024U;
constexpr uint32_t kNonIpSpilloverBytes = 1536U * 1024U;
constexpr uint8_t kMaxSackRetxPerSeg = 6U;
constexpr std::size_t kMaxSackQueuePerAck = 8U;

[[nodiscard]] auto ParseIpv4HostOrder(const std::string& ipStr) -> uint32_t {
  boost::system::error_code parseEc;
  const auto addr = boost::asio::ip::make_address_v4(ipStr, parseEc);
  if (parseEc) {
    throw std::invalid_argument("FakeTcp: invalid IPv4 address: " + ipStr);
  }
  return addr.to_uint();
}

[[nodiscard]] auto FormatIpv4HostOrder(uint32_t hostOrderIp) -> std::string {
  return boost::asio::ip::address_v4(hostOrderIp).to_string();
}

enum class TcpPhase : uint8_t {
  kIdle = 0,
  kSynSent = 1,
  kSynRecv = 2,
  kEstablished = 3,
  kTarpit = 4,
  kClosed = 5,
};

struct TxSeg {
  uint32_t Seq = 0;
  uint16_t Len = 0;
  uint8_t Flags = FakeTcpWire::kTcpPsh | FakeTcpWire::kTcpAck;
  uint8_t RetxCount = 0;
  bool Sacked = false;
  bool RetxQueued = false;
  uint64_t FirstTxMs = 0;
  uint64_t LastTxMs = 0;
  std::array<uint8_t, FakeTcpWire::kMaxTcpSegPayload> Payload{};
};

} // namespace

struct FakeTcp::ConnState : public std::enable_shared_from_this<ConnState> {
  uint64_t FlowKey = 0;
  bool IsServer = false;
  std::size_t SlotIdx = 0;
  uint16_t LocalPort = 0;
  uint32_t PeerIp = 0;
  uint16_t PeerPort = 0;

  TcpPhase Phase = TcpPhase::kIdle;
  bool AuthDone = false;
  bool DataTxReady = false;

  uint32_t Iss = 0;
  uint32_t Irs = 0;
  uint32_t SndUna = 0;
  uint32_t SndNxt = 0;
  uint32_t RcvNxt = 0;
  uint8_t PeerWscale = 10;

  uint32_t TxDataBaseSeq32 = 0;
  uint64_t TxRelSeq64 = 0;
  uint32_t RxDataBaseSeq32 = 0;
  uint64_t RxContigRel64 = 0;

  uint32_t TsRecent = 0;
  uint64_t SrttMs = 60;
  uint64_t MinRttMs = UINT64_MAX;
  uint64_t MinRttWindowMs = 0;

  uint64_t CreatedMs = 0;
  uint64_t LastRxMs = 0;
  uint64_t LastTxMs = 0;
  uint64_t LastProgressMs = 0;
  uint64_t LastSynTxMs = 0;
  uint8_t SynRetries = 0;
  uint8_t RtoBackoff = 0;
  uint64_t NextRtoDeadlineMs = 0;
  uint64_t TarpitDeadlineMs = 0;
  uint64_t ReconnectAfterMs = 0;

  std::array<uint8_t, kTransportNonceSize> ClientNonce{};
  std::array<uint8_t, 256> HsRxBuf{};
  std::size_t HsRxLen = 0;
  TransportAeadSession TxAead;
  TransportAeadSession RxAead;

  uint32_t InflightBytes = 0;
  std::deque<std::unique_ptr<TxSeg>> Unacked;
  std::deque<TxSeg*> RetxQueue;
  std::vector<std::unique_ptr<TxSeg>> FreePool;

  std::vector<FakeTcpWire::SeqRange> OooRanges;
  std::array<FakeTcpWire::SeqRange, 3> RecentSacks{};
  std::size_t RecentSackCnt = 0;
  std::size_t SackCursor = 0;

  bool AckImmediate = false;
  bool PendingAckIncludeSacks = false;
  uint32_t RxSegsSinceAck = 0;
  uint64_t AckDeadlineMs = UINT64_MAX;

  std::weak_ptr<Channel> OwnerChannel;

  [[nodiscard]] auto AllocSeg() -> std::unique_ptr<TxSeg> {
    if (!FreePool.empty()) {
      auto seg = std::move(FreePool.back());
      FreePool.pop_back();
      *seg = TxSeg{};
      return seg;
    }
    return std::make_unique<TxSeg>();
  }

  void FreeSeg(std::unique_ptr<TxSeg> seg) {
    if (FreePool.size() < kMaxFreeSegPool) {
      FreePool.push_back(std::move(seg));
    }
  }

  void UpdateRttSample(uint64_t sampleMs, uint64_t nowMs) noexcept {
    if (sampleMs == 0U) {
      sampleMs = 1U;
    }
    if (sampleMs > 5000U) {
      return;
    }
    if (MinRttMs == UINT64_MAX || sampleMs <= MinRttMs || (nowMs - MinRttWindowMs > 60000ULL)) {
      MinRttMs = sampleMs;
      MinRttWindowMs = nowMs;
    }
    if (SrttMs == 0U) {
      SrttMs = sampleMs;
    } else {
      SrttMs = ((SrttMs * 7ULL) + sampleMs) / 8ULL;
    }
  }

  [[nodiscard]] auto CurrentRtoMs() const noexcept -> uint64_t {
    const uint64_t base = std::max<uint64_t>(110ULL, (SrttMs * 9ULL) / 5ULL);
    const uint64_t mult = 1ULL << std::min<uint8_t>(RtoBackoff, 4U);
    return std::min<uint64_t>(1500ULL, base * mult);
  }
};

// ==================== FakeTcp ====================

FakeTcp::FakeTcp(boost::asio::any_io_executor executor, FakeTcpConfig cfg)
    : FakeTcp(std::move(executor), nullptr, std::move(cfg)) {}

FakeTcp::FakeTcp(boost::asio::any_io_executor executor, std::shared_ptr<Endpoint> carrier, FakeTcpConfig cfg)
    : _Executor(std::move(executor)), _Carrier(std::move(carrier)), _Cfg(std::move(cfg)),
      _LocalIp(ParseIpv4HostOrder(_Cfg.LocalIp)) {
  std::array<uint8_t, 2> randId{};
  FillRandomBytes(randId);
  _NextIpId = FakeTcpWire::ReadU16BE(randId);
}

FakeTcp::~FakeTcp() = default;

auto FakeTcp::GetName() const -> std::string {
  const std::string carrierName = _Carrier ? _Carrier->GetName() : "virt";
  return std::format("FakeTcp:{}:{}:{}", carrierName, FormatIpv4HostOrder(_LocalIp), _Cfg.LocalPort);
}

auto FakeTcp::AllocateClientPort() -> uint16_t {
  std::uniform_int_distribution<uint16_t> dist(32768U, 60999U);
  for (int attempt = 0; attempt < 128; ++attempt) {
    const uint16_t candidate = dist(_Rng);
    if (candidate == _Cfg.LocalPort) {
      continue;
    }
    bool clash = false;
    for (const auto& [key, conn] : _ConnMap) {
      (void)key;
      if (conn && conn->LocalPort == candidate) {
        clash = true;
        break;
      }
    }
    if (!clash) {
      return candidate;
    }
  }
  return dist(_Rng);
}

void FakeTcp::RegisterConn(uint64_t key, const std::shared_ptr<ConnState>& conn) {
  conn->FlowKey = key;
  _ConnMap[key] = conn;
}

void FakeTcp::UnregisterConn(uint64_t key, const ConnState* expected) {
  auto iter = _ConnMap.find(key);
  if (iter != _ConnMap.end() && (expected == nullptr || iter->second.get() == expected)) {
    std::shared_ptr<Channel> ownerCh;
    if (iter->second) {
      std::erase(_PendingAckConns, iter->second.get());
      ownerCh = iter->second->OwnerChannel.lock();
      if (iter->second->Phase == TcpPhase::kTarpit && _ActiveTarpits > 0U) {
        --_ActiveTarpits;
      }
    }
    _ConnMap.erase(iter);
    if (ownerCh) {
      ownerCh->NotifyReadyStateChanged();
    }
  }
}

auto FakeTcp::MatchesOuterTcpFlow(const boost::asio::ip::address& remoteAddr, uint16_t localPort,
                                  uint16_t remotePort) const noexcept -> bool {
  if (_Cfg.LocalPort > 0U && _Cfg.LocalPort == localPort) {
    return true;
  }
  uint32_t remoteIpU32 = 0;
  if (remoteAddr.is_v4()) {
    remoteIpU32 = remoteAddr.to_v4().to_uint();
  } else if (remoteAddr.is_v6() && remoteAddr.to_v6().is_v4_mapped()) {
    remoteIpU32 = boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, remoteAddr.to_v6()).to_uint();
  }
  if (remoteIpU32 == 0U) {
    return false;
  }
  for (const auto& channel : _Channels) {
    if (channel && channel->_CachedPeer.has_value() && channel->_CachedPeer->first == remoteIpU32 &&
        channel->_CachedPeer->second == remotePort) {
      return true;
    }
  }
  const uint64_t key = MakeFlowKey(remoteIpU32, remotePort, localPort);
  return _ConnMap.contains(key);
}

auto FakeTcp::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }

auto FakeTcp::DoWork() -> Omni::Fiber::Coroutine<void> {
  auto& currentFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
  if (_Carrier) {
    _CarrierReadFiber = currentFiber.Spawn("FakeTcp:CarrierReadLoop",
                                           [this]() -> Omni::Fiber::Coroutine<void> { co_await CarrierReadLoop(); });
    _CarrierWriteFiber = currentFiber.Spawn("FakeTcp:CarrierWriteLoop",
                                            [this]() -> Omni::Fiber::Coroutine<void> { co_await CarrierWriteLoop(); });
  }
  _TickFiber =
      currentFiber.Spawn("FakeTcp:TickLoop", [this]() -> Omni::Fiber::Coroutine<void> { co_await TickLoop(); });
  co_await RpcServiceBase::DoWork();
}

auto FakeTcp::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_WireTxWaiter) {
    auto waiter = std::exchange(_WireTxWaiter, nullptr);
    waiter->Fire();
  }

  auto& currentFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
  if (_TickFiber) {
    co_await currentFiber.Join(_TickFiber);
    _TickFiber.reset();
  }
  if (_CarrierWriteFiber) {
    co_await currentFiber.Join(_CarrierWriteFiber);
    _CarrierWriteFiber.reset();
  }
  if (_CarrierReadFiber) {
    co_await currentFiber.Join(_CarrierReadFiber);
    _CarrierReadFiber.reset();
  }

  for (auto& channel : std::exchange(_Channels, {})) {
    if (channel->GetState() == ServiceBase::State::kRunning || channel->GetState() == ServiceBase::State::kStarting) {
      co_await channel->Stop();
    }
  }
  _PendingAckConns.clear();
  _DeferPureAck = false;
  _ConnMap.clear();
  _WireTxQueue.clear();
  _WirePktPool.clear();
  _ActiveTarpits = 0;
  co_return ErrorCode{};
}

auto FakeTcp::CreateChannel(std::vector<uint8_t> psk, FakeTcpChannelConfig chCfg,
                            UdpDynMux::ChannelNotificationTarget* target)
    -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>> {
  co_return co_await CreateChannel(std::move(psk), nullptr, chCfg, target);
}

auto FakeTcp::CreateChannel(std::vector<uint8_t> psk, std::shared_ptr<ResolverEndpoint> resolver,
                            FakeTcpChannelConfig chCfg, UdpDynMux::ChannelNotificationTarget* target)
    -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>> {
  if (psk.size() < kMinTransportPskSize) {
    throw std::invalid_argument("FakeTcp::CreateChannel: PSK must be at least 16 bytes");
  }
  auto reply = co_await RunInService([this, psk = std::move(psk), resolver = std::move(resolver), chCfg,
                                      target]() mutable -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>> {
    auto channel = std::make_shared<Channel>(*this, std::move(psk), std::move(resolver), chCfg, target);
    const ErrorCode err = co_await channel->Start();
    if (err) {
      throw std::system_error(err, "FakeTcp::Channel start failed");
    }
    _Channels.push_back(channel);
    co_return channel;
  });
  if (!reply.has_value()) {
    throw std::system_error(Error(AppErrorCategory::kOperationAborted), "FakeTcp stopped during CreateChannel");
  }
  co_return reply.value();
}

auto FakeTcp::RemoveChannel(std::shared_ptr<Channel> channel) -> Omni::Fiber::Coroutine<void> {
  if (!channel) {
    co_return;
  }
  (void)co_await RunInService([this, ch = std::move(channel)]() -> Omni::Fiber::Coroutine<void> {
    const auto removed = std::erase(_Channels, ch);
    if (removed > 0U &&
        (ch->GetState() == ServiceBase::State::kRunning || ch->GetState() == ServiceBase::State::kStarting)) {
      co_await ch->Stop();
    }
  });
}

void FakeTcp::InjectVirtualWirePacket(std::span<const uint8_t> rawIpv4Pkt) {
  if (!_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
    return;
  }
  HandleIncomingWirePacket(rawIpv4Pkt);
}

auto FakeTcp::AcquireWirePacket(std::size_t len) -> Packet {
  if (!_WirePktPool.empty()) {
    Packet pkt = std::move(_WirePktPool.back());
    _WirePktPool.pop_back();
    if (pkt._Data.size() >= len) {
      pkt._Offset = 0;
      pkt._Length = len;
      pkt.SetMark(nullptr);
      return pkt;
    }
  }
  return Packet(len);
}

void FakeTcp::ReleaseWirePacket(Packet&& pkt) noexcept {
  if (_WirePktPool.size() < kMaxPacketPool && pkt._Data.size() >= Packet::kCapacity) {
    pkt.SetMark(nullptr);
    _WirePktPool.push_back(std::move(pkt));
  }
}

void FakeTcp::QueueOrSendPureAck(ConnState& conn, bool includeSacks) {
  if (_DeferPureAck) {
    conn.AckImmediate = true;
    conn.PendingAckIncludeSacks = conn.PendingAckIncludeSacks || includeSacks;
    if (std::ranges::find(_PendingAckConns, &conn) == _PendingAckConns.end()) {
      _PendingAckConns.push_back(&conn);
    }
    return;
  }
  SendTcpSegment(conn, FakeTcpWire::kTcpAck, conn.SndNxt, {}, includeSacks);
}

void FakeTcp::FlushDeferredPureAcks() {
  if (_PendingAckConns.empty()) {
    return;
  }
  for (ConnState* conn : _PendingAckConns) {
    if (conn != nullptr && conn->Phase == TcpPhase::kEstablished && conn->AckImmediate) {
      const bool includeSacks = conn->PendingAckIncludeSacks;
      conn->PendingAckIncludeSacks = false;
      SendTcpSegment(*conn, FakeTcpWire::kTcpAck, conn->SndNxt, {}, includeSacks);
    } else if (conn != nullptr) {
      conn->PendingAckIncludeSacks = false;
    }
  }
  _PendingAckConns.clear();
}

void FakeTcp::SendWirePacket(std::span<const uint8_t> raw) {
  if (raw.empty()) {
    return;
  }
  if (_VirtualWireOut) {
    _VirtualWireOut(raw);
    return;
  }
  if (!_Carrier || !_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
    return;
  }
  if (_WireTxQueue.size() < kMaxWireTxQueuePkts) {
    Packet pkt = AcquireWirePacket(raw.size());
    std::memcpy(pkt.Data().data(), raw.data(), raw.size());
    _WireTxQueue.push_back(std::move(pkt));
    if (_WireTxWaiter) {
      auto waiter = std::exchange(_WireTxWaiter, nullptr);
      waiter->Fire();
    }
  }
}

auto FakeTcp::CarrierReadLoop() -> Omni::Fiber::Coroutine<void> {
  auto carrier = _Carrier;
  if (!carrier) {
    co_return;
  }
  struct ActiveCarrierGuard final {
    PipelineUsageCounter& Counter;
    explicit ActiveCarrierGuard(Endpoint& endpoint) : Counter(endpoint.GetPipelineUsageCounter()) {
      Counter.AddPipeline();
    }
    ~ActiveCarrierGuard() { Counter.RemovePipeline(); }
    ActiveCarrierGuard(const ActiveCarrierGuard&) = delete;
    auto operator=(const ActiveCarrierGuard&) -> ActiveCarrierGuard& = delete;
    ActiveCarrierGuard(ActiveCarrierGuard&&) = delete;
    auto operator=(ActiveCarrierGuard&&) -> ActiveCarrierGuard& = delete;
  };
  const ActiveCarrierGuard guard(*carrier);

  constexpr std::size_t kCarrierReadBatchSize = 32;
  std::vector<Packet> batch(kCarrierReadBatchSize);
  std::size_t touchedSlots = 0;

  while (!_Service.value()._Stop.IsTriggered()) {
    for (std::size_t idx = 0; idx < touchedSlots; ++idx) {
      if (batch[idx]._Data.size() < Packet::kCapacity) {
        batch[idx] = Packet{};
      } else {
        batch[idx]._Offset = 0;
        batch[idx]._Length = Packet::kCapacity;
        batch[idx].SetMark(nullptr);
      }
    }
    std::size_t packetsRead = 0;
    const ErrorCode readErr = co_await carrier->ReadBatch(batch, packetsRead, _Service.value()._Stop);
    touchedSlots = (packetsRead > 0U) ? packetsRead : 1U;

    if (packetsRead > 0U) {
      _DeferPureAck = (packetsRead > 1U);
      for (std::size_t idx = 0; idx < packetsRead; ++idx) {
        HandleIncomingWirePacket(batch[idx].Data());
      }
      _DeferPureAck = false;
      FlushDeferredPureAcks();
    }

    if (readErr) {
      if (readErr == Error(AppErrorCategory::kEndOfStream) || readErr == ErrorCode(boost::asio::error::make_error_code(boost::asio::error::eof)) ||
          _Service.value()._Stop.IsTriggered()) {
        break;
      }
      boost::asio::steady_timer retryTimer(_Executor);
      retryTimer.expires_after(std::chrono::milliseconds(5));
      (void)co_await retryTimer.async_wait(_Service.value()._Stop.AsioSlot()());
      continue;
    }
  }
}

auto FakeTcp::CarrierWriteLoop() -> Omni::Fiber::Coroutine<void> {
  auto carrier = _Carrier;
  if (!carrier) {
    co_return;
  }
  struct ActiveCarrierGuard final {
    PipelineUsageCounter& Counter;
    explicit ActiveCarrierGuard(Endpoint& endpoint) : Counter(endpoint.GetPipelineUsageCounter()) {
      Counter.AddPipeline();
    }
    ~ActiveCarrierGuard() { Counter.RemovePipeline(); }
    ActiveCarrierGuard(const ActiveCarrierGuard&) = delete;
    auto operator=(const ActiveCarrierGuard&) -> ActiveCarrierGuard& = delete;
    ActiveCarrierGuard(ActiveCarrierGuard&&) = delete;
    auto operator=(ActiveCarrierGuard&&) -> ActiveCarrierGuard& = delete;
  };
  const ActiveCarrierGuard guard(*carrier);

  while (!_Service.value()._Stop.IsTriggered()) {
    while (!_WireTxQueue.empty() && !_Service.value()._Stop.IsTriggered()) {
      Packet pkt = std::move(_WireTxQueue.front());
      _WireTxQueue.pop_front();
      const ErrorCode writeErr = co_await carrier->Write(pkt, _Service.value()._Stop);
      ReleaseWirePacket(std::move(pkt));
      if (writeErr && writeErr == Error(AppErrorCategory::kEndOfStream)) {
        co_return;
      }
    }
    if (_Service.value()._Stop.IsTriggered()) {
      break;
    }
    auto waiter = std::make_shared<Omni::Fiber::Event<void>>();
    _WireTxWaiter = waiter;
    if (!_WireTxQueue.empty()) {
      _WireTxWaiter.reset();
      continue;
    }
    (void)co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(*waiter, []() -> void {}));
    if (_WireTxWaiter == waiter) {
      _WireTxWaiter.reset();
    }
  }
}

void FakeTcp::SendTcpSegment(ConnState& conn, uint8_t flags, uint32_t seq, std::span<const uint8_t> payload,
                             bool includeSacks) {
  using namespace FakeTcpWire;
  const uint64_t nowMs = TcpPoolProto::MonoMillis();

  TcpBuildParams params{};
  params.SrcIp = _LocalIp;
  params.DstIp = conn.PeerIp;
  params.SrcPort = conn.LocalPort;
  params.DstPort = conn.PeerPort;
  params.Seq = seq;
  params.Ack = ((flags & kTcpAck) != 0U) ? conn.RcvNxt : 0U;
  params.Flags = flags;
  params.IpId = _NextIpId++;

  if ((flags & kTcpSyn) != 0U) {
    params.SynOpts = true;
    params.Window = kSynUnscaledWindow;
    params.Mss = 1460U;
    params.Wscale = kOurWindowScale;
    params.SackPerm = true;
  } else {
    params.SynOpts = false;
    params.Window = kEstScaledWindowField;
    if (includeSacks && conn.RecentSackCnt > 0U) {
      params.Sacks = std::span<const SeqRange>(conn.RecentSacks).first(conn.RecentSackCnt);
      if (auto channel = conn.OwnerChannel.lock()) {
        if (payload.empty()) {
          ++channel->_SackAcksSent;
        }
      }
    }
  }

  params.HasTs = true;
  params.TsVal = static_cast<uint32_t>(nowMs);
  params.TsEcr = ((flags & kTcpAck) != 0U) ? conn.TsRecent : 0U;
  params.Payload = payload;

  std::array<uint8_t, kMaxWirePacketLen> wire{};
  const std::size_t wireLen = BuildIpv4TcpPacket(params, wire);
  if (wireLen > 0U) {
    conn.LastTxMs = nowMs;
    if ((flags & kTcpAck) != 0U) {
      conn.AckImmediate = false;
      conn.PendingAckIncludeSacks = false;
      conn.RxSegsSinceAck = 0;
      conn.AckDeadlineMs = UINT64_MAX;
    }
    SendWirePacket(std::span<const uint8_t>(wire).first(wireLen));
  }
}

void FakeTcp::HandleIncomingWirePacket(std::span<const uint8_t> raw) {
  using namespace FakeTcpWire;
  ParsedTcpPacket pkt{};
  if (!ParseIpv4TcpPacket(raw, pkt, _Cfg.VerifyChecksum)) {
    return;
  }
  if (pkt.DstIp != _LocalIp) {
    return;
  }

  const uint64_t key = MakeFlowKey(pkt.SrcIp, pkt.SrcPort, pkt.DstPort);
  auto iter = _ConnMap.find(key);
  if (iter != _ConnMap.end() && iter->second) {
    ProcessConnSegment(iter->second, pkt);
    return;
  }

  if (_Cfg.LocalPort > 0U && pkt.DstPort == _Cfg.LocalPort) {
    if ((pkt.Flags & (kTcpSyn | kTcpAck | kTcpRst)) == kTcpSyn) {
      HandleServerSyn(pkt);
    }
  }
}

void FakeTcp::HandleServerSyn(const FakeTcpWire::ParsedTcpPacket& pkt) {
  using namespace FakeTcpWire;
  const uint64_t nowMs = TcpPoolProto::MonoMillis();

  if (_ConnMap.size() >= _Cfg.MaxServerConns * 2U) {
    uint64_t oldestKey = 0;
    uint64_t oldestRx = UINT64_MAX;
    for (const auto& [key, item] : _ConnMap) {
      if (item && item->IsServer && (!item->AuthDone || item->LastRxMs < oldestRx)) {
        oldestRx = item->LastRxMs;
        oldestKey = key;
        if (!item->AuthDone) {
          break;
        }
      }
    }
    if (oldestKey != 0U) {
      UnregisterConn(oldestKey, nullptr);
    }
  }

  auto conn = std::make_shared<ConnState>();
  conn->IsServer = true;
  conn->LocalPort = _Cfg.LocalPort;
  conn->PeerIp = pkt.SrcIp;
  conn->PeerPort = pkt.SrcPort;
  conn->Irs = pkt.Seq;
  conn->RcvNxt = pkt.Seq + 1U;

  std::array<uint8_t, 4> issBytes{};
  FillRandomBytes(issBytes);
  conn->Iss = ReadU32BE(issBytes);
  conn->SndUna = conn->Iss;
  conn->SndNxt = conn->Iss + 1U;
  conn->PeerWscale = pkt.HasWscale ? pkt.Wscale : 0U;
  if (pkt.HasTs) {
    conn->TsRecent = pkt.TsVal;
  }
  conn->CreatedMs = nowMs;
  conn->LastRxMs = nowMs;
  conn->LastProgressMs = nowMs;
  conn->LastSynTxMs = nowMs;
  conn->Phase = TcpPhase::kSynRecv;

  RegisterConn(MakeFlowKey(pkt.SrcIp, pkt.SrcPort, _Cfg.LocalPort), conn);
  SendTcpSegment(*conn, kTcpSyn | kTcpAck, conn->Iss, {}, false);
}

void FakeTcp::ProcessConnSegment(const std::shared_ptr<ConnState>& conn, const FakeTcpWire::ParsedTcpPacket& pkt) {
  using namespace FakeTcpWire;
  using namespace TcpPoolProto;
  const uint64_t nowMs = MonoMillis();

  if (conn->IsServer && conn->Phase == TcpPhase::kSynRecv && (pkt.Flags & (kTcpSyn | kTcpAck | kTcpRst)) == kTcpSyn) {
    if (pkt.Seq == conn->Irs) {
      if (pkt.HasTs) {
        conn->TsRecent = pkt.TsVal;
      }
      conn->LastRxMs = nowMs;
      SendTcpSegment(*conn, kTcpSyn | kTcpAck, conn->Iss, {}, false);
    }
    return;
  }

  // RFC 5961 sequence-checked RST handling defeats blind off-path RST injection
  if ((pkt.Flags & kTcpRst) != 0U) {
    if (conn->Phase == TcpPhase::kSynSent) {
      if ((pkt.Flags & kTcpAck) != 0U && pkt.Ack == conn->SndNxt) {
        conn->Phase = TcpPhase::kClosed;
        conn->ReconnectAfterMs = nowMs + 300ULL;
        UnregisterConn(conn->FlowKey, conn.get());
      }
    } else if (SeqGe(pkt.Seq, conn->RcvNxt - 16384U) && SeqLe(pkt.Seq, conn->RcvNxt + kAdvertisedWindowBytes)) {
      conn->Phase = TcpPhase::kClosed;
      conn->ReconnectAfterMs = nowMs + 250ULL;
      UnregisterConn(conn->FlowKey, conn.get());
    }
    return;
  }

  // Client completing 3-way handshake on SYN+ACK
  if (conn->Phase == TcpPhase::kSynSent) {
    if ((pkt.Flags & (kTcpSyn | kTcpAck)) == (kTcpSyn | kTcpAck) && pkt.Ack == conn->Iss + 1U) {
      conn->Irs = pkt.Seq;
      conn->RcvNxt = pkt.Seq + 1U;
      conn->SndUna = pkt.Ack;
      conn->PeerWscale = pkt.HasWscale ? pkt.Wscale : 0U;
      if (pkt.HasTs) {
        conn->TsRecent = pkt.TsVal;
      }
      if (conn->SynRetries == 0U && nowMs >= conn->LastSynTxMs) {
        conn->UpdateRttSample(nowMs - conn->LastSynTxMs, nowMs);
      }
      conn->LastRxMs = nowMs;
      conn->LastProgressMs = nowMs;
      conn->Phase = TcpPhase::kEstablished;

      // 1) Emit pure ACK completing stateful 3-way TCP handshake
      SendTcpSegment(*conn, kTcpAck, conn->SndNxt, {}, false);

      // 2) Immediately send mutual HMAC-SHA256 ClientHello as first reliable TCP segment
      auto channel = conn->OwnerChannel.lock();
      if (!channel) {
        conn->Phase = TcpPhase::kClosed;
        UnregisterConn(conn->FlowKey, conn.get());
        return;
      }

      FillRandomBytes(conn->ClientNonce);
      std::array<uint8_t, 1> padSeed{};
      FillRandomBytes(padSeed);
      const auto padLen = static_cast<uint8_t>(padSeed[0] & 0x3FU);

      std::array<uint8_t, kRecordHeaderSize + kClientHelloMaxLen> hello{};
      const std::size_t bodyLen = kClientHelloMinLen + padLen;
      WriteRecordHeader(hello, static_cast<uint16_t>(bodyLen));

      auto helloBody = std::span<uint8_t>(hello).subspan(kRecordHeaderSize, bodyLen);
      const uint8_t expectedFlags = EncodeHandshakeFlags(_Cfg.Cipher, _Cfg.ObfuscateLength);
      PacketBuilder<ClientHelloPrefixComponent, 0>{helloBody}(
          kProtoVersion, expectedFlags, static_cast<uint16_t>(conn->SlotIdx), UnixSeconds(),
          std::span<const uint8_t, kTransportNonceSize>(conn->ClientNonce), padLen);
      if (padLen > 0U) {
        FillRandomBytes(helloBody.subspan(kClientHelloPrefixLen, padLen));
      }
      const std::size_t signedLen = kClientHelloPrefixLen + padLen;
      const auto helloMac = HmacSha256(channel->_Psk, {AsBytes(kFakeTcpLabelC2S), helloBody.first(signedLen)});
      std::ranges::copy(helloMac, helloBody.subspan(signedLen, kSha256DigestSize).begin());

      const std::size_t totalHello = kRecordHeaderSize + bodyLen;
      auto seg = conn->AllocSeg();
      seg->Seq = conn->SndNxt;
      seg->Len = static_cast<uint16_t>(totalHello);
      seg->Flags = kTcpPsh | kTcpAck;
      seg->FirstTxMs = nowMs;
      seg->LastTxMs = nowMs;
      std::ranges::copy(std::span<const uint8_t>(hello).first(totalHello), seg->Payload.begin());

      conn->SndNxt += static_cast<uint32_t>(totalHello);
      conn->InflightBytes += static_cast<uint32_t>(totalHello);
      conn->TxDataBaseSeq32 = conn->SndNxt;
      conn->TxRelSeq64 = 0;
      conn->NextRtoDeadlineMs = nowMs + conn->CurrentRtoMs();
      SendTcpSegment(*conn, seg->Flags, seg->Seq, std::span<const uint8_t>(seg->Payload).first(seg->Len), false);
      conn->Unacked.push_back(std::move(seg));
    }
    return;
  }

  // Server completing 3-way handshake on 3rd ACK (or PSH+ACK carrying ClientHello)
  if (conn->Phase == TcpPhase::kSynRecv) {
    if ((pkt.Flags & kTcpAck) != 0U && pkt.Ack == conn->Iss + 1U) {
      conn->SndUna = pkt.Ack;
      conn->Phase = TcpPhase::kEstablished;
      conn->LastRxMs = nowMs;
      conn->LastProgressMs = nowMs;
      if (pkt.HasTs) {
        conn->TsRecent = pkt.TsVal;
      }
      if (conn->SynRetries == 0U && nowMs >= conn->LastSynTxMs) {
        conn->UpdateRttSample(nowMs - conn->LastSynTxMs, nowMs);
      }
    } else {
      return;
    }
  }

  if (conn->Phase == TcpPhase::kTarpit) {
    conn->LastRxMs = nowMs;
    if (!pkt.Payload.empty() && pkt.Seq == conn->RcvNxt && conn->HsRxLen < 65536U) {
      conn->RcvNxt += static_cast<uint32_t>(pkt.Payload.size());
      conn->HsRxLen += pkt.Payload.size();
      SendTcpSegment(*conn, kTcpAck, conn->SndNxt, {}, false);
    }
    if ((pkt.Flags & kTcpFin) != 0U) {
      conn->RcvNxt += 1U;
      SendTcpSegment(*conn, kTcpFin | kTcpAck, conn->SndNxt, {}, false);
      conn->Phase = TcpPhase::kClosed;
      UnregisterConn(conn->FlowKey, conn.get());
    }
    return;
  }

  if (conn->Phase != TcpPhase::kEstablished) {
    return;
  }

  conn->LastRxMs = nowMs;
  if (pkt.HasTs && SeqLe(pkt.Seq, conn->RcvNxt + kAdvertisedWindowBytes)) {
    conn->TsRecent = pkt.TsVal;
  }

  // ==================== 1. Process Incoming ACK & SACKs ====================
  if ((pkt.Flags & kTcpAck) != 0U) {
    if (SeqGt(pkt.Ack, conn->SndUna) && SeqLe(pkt.Ack, conn->SndNxt)) {
      conn->SndUna = pkt.Ack;
      conn->RtoBackoff = 0;
      conn->LastProgressMs = nowMs;
      bool holeHealed = false;
      uint64_t newestCleanTxMs = 0;

      while (!conn->Unacked.empty()) {
        auto& front = conn->Unacked.front();
        if (SeqLe(front->Seq + front->Len, conn->SndUna)) {
          if (front->Sacked || front->RetxCount > 0U) {
            holeHealed = true;
          } else {
            newestCleanTxMs = front->FirstTxMs;
          }
          if (conn->InflightBytes >= front->Len) {
            conn->InflightBytes -= front->Len;
          } else {
            conn->InflightBytes = 0;
          }
          std::erase(conn->RetxQueue, front.get());
          conn->FreeSeg(std::move(front));
          conn->Unacked.pop_front();
        } else {
          break;
        }
      }

      if (!holeHealed && newestCleanTxMs > 0U && nowMs >= newestCleanTxMs) {
        conn->UpdateRttSample(nowMs - newestCleanTxMs, nowMs);
      }
      conn->NextRtoDeadlineMs = conn->Unacked.empty() ? 0ULL : (nowMs + conn->CurrentRtoMs());

      if (conn->IsServer && conn->AuthDone && !conn->DataTxReady && SeqGe(conn->SndUna, conn->TxDataBaseSeq32)) {
        conn->DataTxReady = true;
        if (auto ch = conn->OwnerChannel.lock()) {
          ch->NotifyReadyStateChanged();
        }
      }
    }

    // RFC 2018 SACK processing & high-priority exact-byte hole-patching trigger
    if (pkt.SackCount > 0U && !conn->Unacked.empty()) {
      uint32_t maxSackEnd = conn->SndUna;
      for (std::size_t idx = 0; idx < pkt.SackCount; ++idx) {
        if (SeqGt(pkt.Sacks.at(idx).End, maxSackEnd) && SeqLe(pkt.Sacks.at(idx).End, conn->SndNxt)) {
          maxSackEnd = pkt.Sacks.at(idx).End;
        }
      }

      if (SeqGt(maxSackEnd, conn->SndUna)) {
        const uint64_t effSrtt = (conn->MinRttMs < UINT64_MAX)
                                     ? std::min<uint64_t>(conn->SrttMs, (conn->MinRttMs * 2ULL) + 40ULL)
                                     : conn->SrttMs;
        std::size_t newlyQueued = 0;
        for (auto& segPtr : conn->Unacked) {
          TxSeg& seg = *segPtr;
          const uint32_t segEnd = seg.Seq + seg.Len;
          if (SeqGe(seg.Seq, maxSackEnd)) {
            break;
          }
          if (!seg.Sacked) {
            for (std::size_t idx = 0; idx < pkt.SackCount; ++idx) {
              if (SeqLe(pkt.Sacks.at(idx).Begin, seg.Seq) && SeqGe(pkt.Sacks.at(idx).End, segEnd)) {
                if (idx == 0U && seg.RetxCount == 0U && segEnd == pkt.Sacks.at(0).End && nowMs >= seg.FirstTxMs) {
                  conn->UpdateRttSample(nowMs - seg.FirstTxMs, nowMs);
                }
                seg.Sacked = true;
                std::erase(conn->RetxQueue, &seg);
                seg.RetxQueued = false;
                break;
              }
            }
          }
          if (!seg.Sacked && !seg.RetxQueued && seg.RetxCount < kMaxSackRetxPerSeg &&
              newlyQueued < kMaxSackQueuePerAck && SeqLt(segEnd, maxSackEnd)) {
            const uint64_t elapsed = (nowMs >= seg.LastTxMs) ? (nowMs - seg.LastTxMs) : 0ULL;
            bool shouldPatch = false;
            if (seg.RetxCount == 0U) {
              const uint32_t sackSpan = maxSackEnd - segEnd;
              const uint64_t minFirstWait = std::max<uint64_t>(12ULL, effSrtt / 2ULL);
              shouldPatch = (sackSpan >= 2400U) || (elapsed >= minFirstWait);
            } else {
              const uint64_t rackWait = std::max<uint64_t>(35ULL, effSrtt + (effSrtt / 4ULL));
              shouldPatch = (elapsed >= rackWait);
            }
            if (shouldPatch) {
              seg.RetxQueued = true;
              conn->RetxQueue.push_back(&seg);
              ++newlyQueued;
            }
          }
        }
      }
    }
  }

  // Pace queued SACK hole-patching retransmissions through the channel token bucket
  if (!conn->RetxQueue.empty()) {
    if (auto channel = conn->OwnerChannel.lock()) {
      channel->DrainChannelTx(nowMs);
    } else {
      for (TxSeg* seg : conn->RetxQueue) {
        seg->RetxQueued = false;
      }
      conn->RetxQueue.clear();
    }
  }

  // ==================== 2. Process Handshake Payload (Pre-Auth) ====================
  if (!conn->AuthDone && !pkt.Payload.empty()) {
    const uint32_t hsBase = conn->Irs + 1U;
    if (SeqLt(pkt.Seq, hsBase) || pkt.Seq != conn->RcvNxt) {
      SendTcpSegment(*conn, kTcpAck, conn->SndNxt, {}, false);
      return;
    }
    if (conn->HsRxLen + pkt.Payload.size() > conn->HsRxBuf.size()) {
      ++_AuthFailures;
      conn->Phase = TcpPhase::kClosed;
      UnregisterConn(conn->FlowKey, conn.get());
      return;
    }
    std::ranges::copy(pkt.Payload, std::span<uint8_t>(conn->HsRxBuf).subspan(conn->HsRxLen).begin());
    conn->HsRxLen += pkt.Payload.size();
    conn->RcvNxt += static_cast<uint32_t>(pkt.Payload.size());

    if (conn->HsRxLen < kRecordHeaderSize) {
      SendTcpSegment(*conn, kTcpAck, conn->SndNxt, {}, false);
      return;
    }

    const auto rxView = std::span<const uint8_t>(conn->HsRxBuf).first(conn->HsRxLen);
    uint16_t recLen = 0;
    const std::size_t minLen = conn->IsServer ? kClientHelloMinLen : kServerAcceptMinLen;
    const std::size_t maxLen = conn->IsServer ? kClientHelloMaxLen : kServerAcceptMaxLen;
    bool bad = !ParseRecordHeader(rxView.first(kRecordHeaderSize), recLen) || recLen < minLen || recLen > maxLen;

    if (!bad && conn->HsRxLen < kRecordHeaderSize + recLen) {
      SendTcpSegment(*conn, kTcpAck, conn->SndNxt, {}, false);
      return;
    }

    if (conn->IsServer) {
      std::shared_ptr<Channel> matchedCh;
      uint16_t remoteSlot = 0;
      std::array<uint8_t, kTransportNonceSize> cliNonce{};

      if (!bad) {
        const auto body = rxView.subspan(kRecordHeaderSize, recLen);
        uint8_t ver = 0;
        uint8_t flags = 0;
        uint64_t cliTs = 0;
        uint8_t padLen = 0;
        PacketParser<int, ClientHelloPrefixComponent, 0>{body}(
            [&](uint8_t parsedVer, uint8_t parsedFlags, uint16_t slot, uint64_t tsSec,
                std::span<const uint8_t, kTransportNonceSize> nonceSpan, uint8_t plen) -> int {
              ver = parsedVer;
              flags = parsedFlags;
              remoteSlot = slot;
              cliTs = tsSec;
              std::ranges::copy(nonceSpan, cliNonce.begin());
              padLen = plen;
              return 0;
            });
        const uint8_t expectedFlags = EncodeHandshakeFlags(_Cfg.Cipher, _Cfg.ObfuscateLength);
        const uint64_t nowSec = UnixSeconds();
        const uint64_t diffSec = (nowSec > cliTs) ? (nowSec - cliTs) : (cliTs - nowSec);
        if (ver != kProtoVersion || flags != expectedFlags || padLen > kMaxHandshakePad ||
            recLen != kClientHelloMinLen + padLen || diffSec > _Cfg.ReplayWindowSec) {
          bad = true;
        } else {
          const std::size_t signedLen = kClientHelloPrefixLen + padLen;
          const auto gotMac = body.subspan(signedLen, kSha256DigestSize).first<kSha256DigestSize>();
          for (const auto& candidate : _Channels) {
            const auto expected = HmacSha256(candidate->_Psk, {AsBytes(kFakeTcpLabelC2S), body.first(signedLen)});
            if (ConstantTimeEqual32(expected, gotMac)) {
              matchedCh = candidate;
              break;
            }
          }
          if (!matchedCh || !_ReplayWindow.CheckAndRecord(cliNonce, nowSec, _Cfg.ReplayWindowSec)) {
            bad = true;
          }
        }
      }

      if (bad) {
        ++_AuthFailures;
        if (_ActiveTarpits < _Cfg.MaxTarpitConns && _Cfg.TarpitMaxMs > 0U) {
          ++_ActiveTarpits;
          ++_TarpitActivations;
          conn->Phase = TcpPhase::kTarpit;
          std::uniform_int_distribution<uint32_t> dist(_Cfg.TarpitMinMs, std::max(_Cfg.TarpitMinMs, _Cfg.TarpitMaxMs));
          conn->TarpitDeadlineMs = nowMs + dist(_Rng);
          SendTcpSegment(*conn, kTcpAck, conn->SndNxt, {}, false);
        } else {
          SendTcpSegment(*conn, kTcpFin | kTcpAck, conn->SndNxt, {}, false);
          conn->Phase = TcpPhase::kClosed;
          UnregisterConn(conn->FlowKey, conn.get());
        }
        return;
      }

      std::array<uint8_t, kTransportNonceSize> srvNonce{};
      FillRandomBytes(srvNonce);
      std::array<uint8_t, 1> padSeed{};
      FillRandomBytes(padSeed);
      const auto srvPadLen = static_cast<uint8_t>(padSeed[0] & 0x3FU);

      std::array<uint8_t, kRecordHeaderSize + kServerAcceptMaxLen> resp{};
      const std::size_t respBodyLen = kServerAcceptMinLen + srvPadLen;
      WriteRecordHeader(resp, static_cast<uint16_t>(respBodyLen));

      auto respBody = std::span<uint8_t>(resp).subspan(kRecordHeaderSize, respBodyLen);
      PacketBuilder<ServerAcceptPrefixComponent, 0>{respBody}(
          kProtoVersion, EncodeHandshakeFlags(_Cfg.Cipher, _Cfg.ObfuscateLength),
          std::span<const uint8_t, kTransportNonceSize>(srvNonce), srvPadLen);
      if (srvPadLen > 0U) {
        FillRandomBytes(respBody.subspan(kServerAcceptPrefixLen, srvPadLen));
      }
      const std::size_t respSignedLen = kServerAcceptPrefixLen + srvPadLen;
      const auto respMac =
          HmacSha256(matchedCh->_Psk, {AsBytes(kFakeTcpLabelS2C), cliNonce, respBody.first(respSignedLen)});
      std::ranges::copy(respMac, respBody.subspan(respSignedLen, kSha256DigestSize).begin());

      conn->SlotIdx = remoteSlot;
      DeriveTransportAeadPair(matchedCh->_Psk, cliNonce, srvNonce, kFakeTcpLabelKeys, true, _Cfg.Cipher,
                              _Cfg.ObfuscateLength, conn->TxAead, conn->RxAead);
      const auto helloWireLen = static_cast<uint32_t>(kRecordHeaderSize + recLen);
      conn->RxDataBaseSeq32 = (conn->Irs + 1U) + helloWireLen;
      conn->RcvNxt = conn->RxDataBaseSeq32;
      conn->RxContigRel64 = 0;

      const std::size_t totalResp = kRecordHeaderSize + respBodyLen;
      auto seg = conn->AllocSeg();
      seg->Seq = conn->SndNxt;
      seg->Len = static_cast<uint16_t>(totalResp);
      seg->Flags = kTcpPsh | kTcpAck;
      seg->FirstTxMs = nowMs;
      seg->LastTxMs = nowMs;
      std::ranges::copy(std::span<const uint8_t>(resp).first(totalResp), seg->Payload.begin());

      conn->SndNxt += static_cast<uint32_t>(totalResp);
      conn->InflightBytes += static_cast<uint32_t>(totalResp);
      conn->TxDataBaseSeq32 = conn->SndNxt;
      conn->TxRelSeq64 = 0;
      conn->NextRtoDeadlineMs = nowMs + conn->CurrentRtoMs();
      conn->AuthDone = true;
      conn->DataTxReady = false;

      matchedCh->AttachServerConn(conn);
      SendTcpSegment(*conn, seg->Flags, seg->Seq, std::span<const uint8_t>(seg->Payload).first(seg->Len), false);
      conn->Unacked.push_back(std::move(seg));
      return;
    }

    // Client validating ServerAccept
    auto channel = conn->OwnerChannel.lock();
    if (!channel) {
      conn->Phase = TcpPhase::kClosed;
      UnregisterConn(conn->FlowKey, conn.get());
      return;
    }

    if (!bad) {
      const auto srvBody = rxView.subspan(kRecordHeaderSize, recLen);
      uint8_t srvVer = 0;
      uint8_t srvFlags = 0;
      uint8_t srvPad = 0;
      std::array<uint8_t, kTransportNonceSize> srvNonce{};
      PacketParser<int, ServerAcceptPrefixComponent, 0>{srvBody}(
          [&](uint8_t parsedVer, uint8_t parsedFlags, std::span<const uint8_t, kTransportNonceSize> nonceSpan,
              uint8_t plen) -> int {
            srvVer = parsedVer;
            srvFlags = parsedFlags;
            std::ranges::copy(nonceSpan, srvNonce.begin());
            srvPad = plen;
            return 0;
          });

      const uint8_t expectedFlags = EncodeHandshakeFlags(_Cfg.Cipher, _Cfg.ObfuscateLength);
      if (srvVer != kProtoVersion || srvFlags != expectedFlags || srvPad > kMaxHandshakePad ||
          recLen != kServerAcceptMinLen + srvPad) {
        bad = true;
      } else {
        const std::size_t srvSigned = kServerAcceptPrefixLen + srvPad;
        const auto expected =
            HmacSha256(channel->_Psk, {AsBytes(kFakeTcpLabelS2C), conn->ClientNonce, srvBody.first(srvSigned)});
        const auto gotMac = srvBody.subspan(srvSigned, kSha256DigestSize).first<kSha256DigestSize>();
        if (!ConstantTimeEqual32(expected, gotMac)) {
          bad = true;
        } else {
          DeriveTransportAeadPair(channel->_Psk, conn->ClientNonce, srvNonce, kFakeTcpLabelKeys, false, _Cfg.Cipher,
                                  _Cfg.ObfuscateLength, conn->TxAead, conn->RxAead);
        }
      }
    }

    if (bad) {
      ++_AuthFailures;
      conn->Phase = TcpPhase::kClosed;
      conn->ReconnectAfterMs = nowMs + 1000ULL;
      UnregisterConn(conn->FlowKey, conn.get());
      return;
    }

    const auto acceptWireLen = static_cast<uint32_t>(kRecordHeaderSize + recLen);
    conn->RxDataBaseSeq32 = (conn->Irs + 1U) + acceptWireLen;
    conn->RcvNxt = conn->RxDataBaseSeq32;
    conn->RxContigRel64 = 0;
    conn->AuthDone = true;
    conn->DataTxReady = true;
    channel->NotifyReadyStateChanged();

    conn->AckImmediate = true;
    channel->DrainChannelTx(nowMs);
    if (conn->AckImmediate) {
      SendTcpSegment(*conn, kTcpAck, conn->SndNxt, {}, false);
    }
    return;
  }

  // ==================== 3. Process Data Segment (0-RTT Out-of-Order Direct Delivery) ====================
  if (conn->AuthDone && !pkt.Payload.empty()) {
    auto channel = conn->OwnerChannel.lock();
    if (!channel) {
      return;
    }
    if (conn->IsServer && !conn->DataTxReady && SeqGe(pkt.Seq, conn->RxDataBaseSeq32)) {
      conn->DataTxReady = true;
      channel->NotifyReadyStateChanged();
    }

    uint32_t segSeq = pkt.Seq;
    std::span<const uint8_t> pay = pkt.Payload;
    const uint32_t segEnd = segSeq + static_cast<uint32_t>(pay.size());

    if (SeqLe(segEnd, conn->RcvNxt)) {
      QueueOrSendPureAck(*conn, true);
      return;
    }
    if (SeqLt(segSeq, conn->RcvNxt)) {
      const uint32_t trim = conn->RcvNxt - segSeq;
      segSeq = conn->RcvNxt;
      pay = pay.subspan(trim);
    }
    if (SeqGt(segEnd, conn->RcvNxt + kAdvertisedWindowBytes)) {
      QueueOrSendPureAck(*conn, true);
      return;
    }

    bool alreadyCovered = false;
    for (const auto& range : conn->OooRanges) {
      if (SeqLe(range.Begin, segSeq) && SeqGe(range.End, segEnd)) {
        alreadyCovered = true;
        break;
      }
    }
    if (alreadyCovered) {
      QueueOrSendPureAck(*conn, true);
      return;
    }

    auto deliverFrame = [&](uint32_t frameSeq32, uint32_t frameEnd32, uint8_t rawType, Packet&& framePkt) {
      bool frameSeen = false;
      for (const auto& range : conn->OooRanges) {
        if (SeqLe(range.Begin, frameSeq32) && SeqGe(range.End, frameEnd32)) {
          frameSeen = true;
          break;
        }
      }
      if (frameSeen) {
        channel->ReleasePacket(std::move(framePkt));
        return;
      }
      const bool wasOoo = SeqGt(frameSeq32, conn->RcvNxt);
      const auto inner = framePkt.Data();
      if (rawType == static_cast<uint8_t>(SegFrameType::kData) && !inner.empty()) {
        channel->DeliverInnerRx(std::move(framePkt), wasOoo);
        return;
      }
      if (rawType == static_cast<uint8_t>(SegFrameType::kPing) && inner.size() >= 8U) {
        if (conn->DataTxReady && conn->InflightBytes < channel->_Cfg.InflightCapBytes) {
          auto pongSeg = conn->AllocSeg();
          const std::size_t pongLen = conn->TxAead.SealFakeTcpFrame(
              conn->TxRelSeq64, static_cast<uint8_t>(SegFrameType::kPong), inner.first(8U), pongSeg->Payload);
          if (pongLen > 0U) {
            pongSeg->Seq = conn->SndNxt;
            pongSeg->Len = static_cast<uint16_t>(pongLen);
            pongSeg->Flags = kTcpPsh | kTcpAck;
            pongSeg->FirstTxMs = nowMs;
            pongSeg->LastTxMs = nowMs;
            conn->SndNxt += static_cast<uint32_t>(pongLen);
            conn->TxRelSeq64 += pongLen;
            conn->InflightBytes += static_cast<uint32_t>(pongLen);
            if (conn->NextRtoDeadlineMs == 0U) {
              conn->NextRtoDeadlineMs = nowMs + conn->CurrentRtoMs();
            }
            SendTcpSegment(*conn, pongSeg->Flags, pongSeg->Seq,
                           std::span<const uint8_t>(pongSeg->Payload).first(pongSeg->Len), true);
            conn->Unacked.push_back(std::move(pongSeg));
          }
        }
      } else if (rawType == static_cast<uint8_t>(SegFrameType::kPong) && inner.size() >= 8U) {
        const uint64_t sentNs = ReadU64BE(inner.first(8U));
        const uint64_t curNs = MonoNanos();
        if (curNs >= sentNs) {
          conn->UpdateRttSample((curNs - sentNs) / 1000000ULL, nowMs);
        }
      }
      channel->ReleasePacket(std::move(framePkt));
    };

    const auto diff0 = static_cast<int32_t>(segSeq - conn->RcvNxt);
    if (diff0 < 0) {
      return;
    }
    Packet firstPkt = channel->AcquirePacket(Packet::kCapacity, channel->GetReadHeadroom());
    uint8_t firstType = 0;
    std::size_t firstInnerLen = 0;
    std::size_t firstWireUsed = 0;
    if (!conn->RxAead.OpenFakeTcpFrame(conn->RxContigRel64 + static_cast<uint64_t>(diff0), pay, firstType,
                                       firstPkt.Data(), firstInnerLen, firstWireUsed) ||
        firstWireUsed == 0U) {
      channel->ReleasePacket(std::move(firstPkt));
      BOOST_LOG_TRIVIAL(warning) << GetName() << " FakeTcp OpenFakeTcpFrame failed at seq=" << segSeq;
      return;
    }
    firstPkt._Length = firstInnerLen;

    if (firstWireUsed == pay.size()) {
      deliverFrame(segSeq, segSeq + static_cast<uint32_t>(firstWireUsed), firstType, std::move(firstPkt));
    } else {
      struct DecodedSegFrame {
        uint32_t FrameSeq32 = 0;
        uint32_t FrameEnd32 = 0;
        uint8_t RawType = 0;
        Packet Inner;
      };
      std::vector<DecodedSegFrame> decodedFrames;
      decodedFrames.reserve(4U);
      decodedFrames.push_back(DecodedSegFrame{
          .FrameSeq32 = segSeq,
          .FrameEnd32 = segSeq + static_cast<uint32_t>(firstWireUsed),
          .RawType = firstType,
          .Inner = std::move(firstPkt),
      });
      std::size_t off = firstWireUsed;
      while (off < pay.size()) {
        const uint32_t frameSeq32 = segSeq + static_cast<uint32_t>(off);
        const auto diffFromRcv = static_cast<int32_t>(frameSeq32 - conn->RcvNxt);
        if (diffFromRcv < 0) {
          for (auto& df : decodedFrames) {
            channel->ReleasePacket(std::move(df.Inner));
          }
          return;
        }
        Packet framePkt = channel->AcquirePacket(Packet::kCapacity, channel->GetReadHeadroom());
        uint8_t rawType = 0;
        std::size_t innerLen = 0;
        std::size_t wireUsed = 0;
        if (!conn->RxAead.OpenFakeTcpFrame(conn->RxContigRel64 + static_cast<uint64_t>(diffFromRcv), pay.subspan(off),
                                           rawType, framePkt.Data(), innerLen, wireUsed) ||
            wireUsed == 0U) {
          channel->ReleasePacket(std::move(framePkt));
          for (auto& df : decodedFrames) {
            channel->ReleasePacket(std::move(df.Inner));
          }
          BOOST_LOG_TRIVIAL(warning) << GetName() << " FakeTcp OpenFakeTcpFrame failed at seq=" << frameSeq32;
          return;
        }
        framePkt._Length = innerLen;
        decodedFrames.push_back(DecodedSegFrame{
            .FrameSeq32 = frameSeq32,
            .FrameEnd32 = frameSeq32 + static_cast<uint32_t>(wireUsed),
            .RawType = rawType,
            .Inner = std::move(framePkt),
        });
        off += wireUsed;
      }
      for (auto& frame : decodedFrames) {
        deliverFrame(frame.FrameSeq32, frame.FrameEnd32, frame.RawType, std::move(frame.Inner));
      }
    }

    // Merge [segSeq, segEnd) into sorted disjoint OooRanges & advance contiguous RcvNxt
    const bool hadOooBefore = !conn->OooRanges.empty();
    conn->OooRanges.push_back(SeqRange{.Begin = segSeq, .End = segEnd});
    std::ranges::sort(conn->OooRanges,
                      [](const SeqRange& lhs, const SeqRange& rhs) { return SeqLt(lhs.Begin, rhs.Begin); });

    std::vector<SeqRange> merged;
    merged.reserve(conn->OooRanges.size());
    for (const auto& range : conn->OooRanges) {
      if (merged.empty() || SeqGt(range.Begin, merged.back().End)) {
        merged.push_back(range);
      } else if (SeqGt(range.End, merged.back().End)) {
        merged.back().End = range.End;
      }
    }
    conn->OooRanges = std::move(merged);

    while (!conn->OooRanges.empty() && SeqLe(conn->OooRanges.front().Begin, conn->RcvNxt)) {
      if (SeqGt(conn->OooRanges.front().End, conn->RcvNxt)) {
        const uint32_t adv = conn->OooRanges.front().End - conn->RcvNxt;
        conn->RcvNxt += adv;
        conn->RxContigRel64 += adv;
      }
      conn->OooRanges.erase(conn->OooRanges.begin());
    }

    // Rebuild RFC 2018 RecentSacks: newest block first, anchor lowest & highest, sweep middle islands
    conn->RecentSackCnt = 0;
    if (!conn->OooRanges.empty()) {
      const std::size_t rangeCnt = conn->OooRanges.size();
      std::size_t newestIdx = 0;
      for (std::size_t idx = 0; idx < rangeCnt; ++idx) {
        if (SeqLe(conn->OooRanges[idx].Begin, segSeq) && SeqGe(conn->OooRanges[idx].End, segEnd)) {
          newestIdx = idx;
          break;
        }
      }
      auto appendUniqueSack = [&](std::size_t idx) {
        if (conn->RecentSackCnt >= 3U || idx >= rangeCnt) {
          return;
        }
        for (std::size_t k = 0; k < conn->RecentSackCnt; ++k) {
          if (conn->RecentSacks.at(k).Begin == conn->OooRanges[idx].Begin &&
              conn->RecentSacks.at(k).End == conn->OooRanges[idx].End) {
            return;
          }
        }
        conn->RecentSacks.at(conn->RecentSackCnt++) = conn->OooRanges[idx];
      };
      appendUniqueSack(newestIdx);
      appendUniqueSack(0U);
      appendUniqueSack(rangeCnt - 1U);
      if (conn->RecentSackCnt < 3U && rangeCnt > 2U) {
        const std::size_t midCnt = rangeCnt - 2U;
        for (std::size_t step = 0; step < midCnt && conn->RecentSackCnt < 3U; ++step) {
          const std::size_t midIdx = 1U + ((conn->SackCursor + step) % midCnt);
          appendUniqueSack(midIdx);
        }
        conn->SackCursor = (conn->SackCursor + 1U) % midCnt;
      }
      conn->AckImmediate = true;
    } else if (hadOooBefore) {
      conn->AckImmediate = true;
    } else {
      ++conn->RxSegsSinceAck;
      if (conn->RxSegsSinceAck >= 2U) {
        conn->AckImmediate = true;
      } else {
        conn->AckDeadlineMs = std::min<uint64_t>(conn->AckDeadlineMs, nowMs + 5ULL);
      }
    }
  }

  if ((pkt.Flags & kTcpFin) != 0U) {
    if (pkt.Seq + static_cast<uint32_t>(pkt.Payload.size()) == conn->RcvNxt) {
      conn->RcvNxt += 1U;
    }
    SendTcpSegment(*conn, kTcpFin | kTcpAck, conn->SndNxt, {}, false);
    conn->Phase = TcpPhase::kClosed;
    conn->ReconnectAfterMs = nowMs + 250ULL;
    UnregisterConn(conn->FlowKey, conn.get());
    return;
  }

  if (auto channel = conn->OwnerChannel.lock()) {
    channel->DrainChannelTx(nowMs);
  }
  if (conn->AckImmediate) {
    QueueOrSendPureAck(*conn, true);
  }
}

auto FakeTcp::TickLoop() -> Omni::Fiber::Coroutine<void> {
  using namespace FakeTcpWire;
  boost::asio::steady_timer timer(_Executor);

  while (!_Service.value()._Stop.IsTriggered()) {
    bool hasQueuedTx = false;
    for (const auto& channel : _Channels) {
      if (!channel->_AppTxQueue.empty() || channel->HasPendingRetx()) {
        hasQueuedTx = true;
        break;
      }
    }
    timer.expires_after(std::chrono::milliseconds(hasQueuedTx ? 1 : 5));
    auto [waitEc] = co_await timer.async_wait(_Service.value()._Stop.AsioSlot()());
    if (waitEc || _Service.value()._Stop.IsTriggered()) {
      break;
    }

    const uint64_t nowMs = TcpPoolProto::MonoMillis();

    std::vector<std::shared_ptr<ConnState>> active;
    active.reserve(_ConnMap.size());
    for (const auto& [key, item] : _ConnMap) {
      (void)key;
      if (item) {
        active.push_back(item);
      }
    }

    for (const auto& conn : active) {
      if (conn->Phase == TcpPhase::kClosed) {
        UnregisterConn(conn->FlowKey, conn.get());
        continue;
      }

      if (conn->Phase == TcpPhase::kTarpit) {
        if (nowMs >= conn->TarpitDeadlineMs) {
          SendTcpSegment(*conn, kTcpFin | kTcpAck, conn->SndNxt, {}, false);
          conn->Phase = TcpPhase::kClosed;
          UnregisterConn(conn->FlowKey, conn.get());
        }
        continue;
      }

      if (conn->Phase == TcpPhase::kSynSent) {
        const uint64_t waitMs = 250ULL << std::min<uint8_t>(conn->SynRetries, 3U);
        if (nowMs - conn->LastSynTxMs >= waitMs) {
          if (conn->SynRetries >= 6U) {
            conn->Phase = TcpPhase::kClosed;
            conn->ReconnectAfterMs = nowMs + 350ULL;
            UnregisterConn(conn->FlowKey, conn.get());
          } else {
            ++conn->SynRetries;
            conn->LastSynTxMs = nowMs;
            SendTcpSegment(*conn, kTcpSyn, conn->Iss, {}, false);
          }
        }
        continue;
      }

      if (conn->Phase == TcpPhase::kSynRecv) {
        const uint64_t waitMs = 250ULL << std::min<uint8_t>(conn->SynRetries, 3U);
        if (nowMs - conn->LastSynTxMs >= waitMs) {
          if (conn->SynRetries >= 5U) {
            conn->Phase = TcpPhase::kClosed;
            UnregisterConn(conn->FlowKey, conn.get());
          } else {
            ++conn->SynRetries;
            conn->LastSynTxMs = nowMs;
            SendTcpSegment(*conn, kTcpSyn | kTcpAck, conn->Iss, {}, false);
          }
        }
        continue;
      }

      if (conn->Phase == TcpPhase::kEstablished) {
        auto channel = conn->OwnerChannel.lock();
        const uint32_t idleTimeout = channel ? channel->_Cfg.TimeoutMs : 18000U;
        const uint64_t maxSilence = conn->AuthDone ? static_cast<uint64_t>(idleTimeout)
                                                   : static_cast<uint64_t>(std::max(_Cfg.HandshakeTimeoutMs, 500U));
        if (nowMs - conn->LastRxMs > maxSilence) {
          SendTcpSegment(*conn, kTcpFin | kTcpAck, conn->SndNxt, {}, false);
          conn->Phase = TcpPhase::kClosed;
          conn->ReconnectAfterMs = nowMs + 300ULL;
          UnregisterConn(conn->FlowKey, conn.get());
          continue;
        }

        if (conn->AckImmediate || nowMs >= conn->AckDeadlineMs) {
          SendTcpSegment(*conn, kTcpAck, conn->SndNxt, {}, true);
        }

        if (!conn->Unacked.empty() && conn->NextRtoDeadlineMs > 0U && nowMs >= conn->NextRtoDeadlineMs) {
          auto& oldest = conn->Unacked.front();
          ++oldest->RetxCount;
          oldest->LastTxMs = nowMs;
          if (conn->RtoBackoff < 5U) {
            ++conn->RtoBackoff;
          }
          conn->NextRtoDeadlineMs = nowMs + conn->CurrentRtoMs();
          SendTcpSegment(*conn, oldest->Flags, oldest->Seq,
                         std::span<const uint8_t>(oldest->Payload).first(oldest->Len), true);
          if (channel) {
            ++channel->_RtoRetransmits;
          }
        }
      }
    }

    for (const auto& channel : _Channels) {
      channel->OnConnTick(nowMs);
    }
  }
}

// ==================== FakeTcp::Channel ====================

FakeTcp::Channel::Channel(FakeTcp& parent, std::vector<uint8_t> psk, std::shared_ptr<ResolverEndpoint> resolver,
                          FakeTcpChannelConfig cfg, UdpDynMux::ChannelNotificationTarget* target)
    : _Parent(parent), _Psk(std::move(psk)), _PeerResolver(std::move(resolver)), _Cfg(cfg), _Target(target),
      _CurRateMbps(std::max(cfg.MinTxMbps, cfg.MaxTxMbps)), _LastTokenNs(TcpPoolProto::MonoNanos()),
      _PacingTimer(parent._Executor) {
  _Cfg.Conns = std::clamp<std::size_t>(_Cfg.Conns, 1U, 8U);
}

void FakeTcp::Channel::NotifyReadyStateChanged() {
  if (_StateWaiter) {
    auto waiter = std::exchange(_StateWaiter, nullptr);
    waiter->Fire();
  }
}

FakeTcp::Channel::~Channel() = default;

auto FakeTcp::Channel::GetName() const -> std::string {
  return std::format("FakeTcpChannel:{}:[psk0:{:02x}]", _Parent.GetName(), _Psk.empty() ? 0U : _Psk[0]);
}

auto FakeTcp::Channel::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }

auto FakeTcp::Channel::DoWork() -> Omni::Fiber::Coroutine<void> {
  auto& fiber = co_await Omni::Fiber::GetCurrentOmniFiber();

  if (_PeerResolver) {
    _Conns.resize(_Cfg.Conns);
    for (std::size_t idx = 0; idx < _Cfg.Conns; ++idx) {
      fiber.Spawn(std::format("FakeTcp:ClientSlot:{}", idx),
                  [this, idx]() -> Omni::Fiber::Coroutine<void> { co_await ClientSlotResolveAndConnect(idx); });
    }
  }

  bool notifiedEstablished = false;
  while (!_Service.value()._Stop.IsTriggered()) {
    if (_Target != nullptr) {
      const bool readyNow = (GetStatsSnapshot().ReadyConns > 0U);
      if (readyNow && !notifiedEstablished) {
        notifiedEstablished = true;
        co_await _Parent._Notification.get().OnChannelEstablished(*_Target);
        continue;
      }
      if (!readyNow && notifiedEstablished) {
        notifiedEstablished = false;
        co_await _Parent._Notification.get().OnChannelClosed(*_Target);
        continue;
      }
    }

    auto waiter = std::make_shared<Omni::Fiber::Event<void>>();
    _StateWaiter = waiter;
    if (_Target != nullptr && ((GetStatsSnapshot().ReadyConns > 0U) != notifiedEstablished)) {
      _StateWaiter.reset();
      continue;
    }
    (void)co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(*waiter, []() -> void {}));
    if (_StateWaiter == waiter) {
      _StateWaiter.reset();
    }
  }

  _PacingTimer.cancel();
  _PacingArmed = false;

  for (const auto& conn : _Conns) {
    if (conn) {
      conn->Phase = TcpPhase::kClosed;
      _Parent.UnregisterConn(conn->FlowKey, conn.get());
    }
  }
  if (_RxWaiter) {
    auto waiter = std::exchange(_RxWaiter, nullptr);
    waiter->Fire();
  }

  if (_Target != nullptr && notifiedEstablished) {
    notifiedEstablished = false;
    co_await _Parent._Notification.get().OnChannelClosed(*_Target);
  }

  co_await fiber.WaitAll();
}

auto FakeTcp::Channel::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  co_await _PipelineUsageCounter.WaitPipeline();
  _Conns.clear();
  _AppTxQueue.clear();
  _RxQueue.clear();
  _PktPool.clear();
  co_return ErrorCode{};
}

auto FakeTcp::Channel::ResolvePeerSerialized() -> Omni::Fiber::Coroutine<std::optional<std::pair<uint32_t, uint16_t>>> {
  const uint64_t now = TcpPoolProto::MonoMillis();
  if (_CachedPeer.has_value() && (now - _CachedPeerMs < 10000ULL)) {
    co_return _CachedPeer;
  }
  while (_ResolvingWaiter != nullptr) {
    auto waiter = _ResolvingWaiter;
    (void)co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(*waiter, []() -> void {}));
    if (_Service.value()._Stop.IsTriggered()) {
      co_return std::nullopt;
    }
    if (_CachedPeer.has_value() && (TcpPoolProto::MonoMillis() - _CachedPeerMs < 10000ULL)) {
      co_return _CachedPeer;
    }
  }
  auto waiter = std::make_shared<Omni::Fiber::Event<void>>();
  _ResolvingWaiter = waiter;
  auto res = co_await _PeerResolver->Resolve(_Service.value()._Stop);
  if (res.has_value()) {
    const auto addr = res.value().address();
    uint32_t ipU32 = 0;
    if (addr.is_v4()) {
      ipU32 = addr.to_v4().to_uint();
    } else if (addr.is_v6() && addr.to_v6().is_v4_mapped()) {
      ipU32 = boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6()).to_uint();
    }
    if (ipU32 != 0U) {
      _CachedPeer = std::make_pair(ipU32, res.value().port());
      _CachedPeerMs = TcpPoolProto::MonoMillis();
    }
  }
  _ResolvingWaiter.reset();
  waiter->Fire();
  co_return _CachedPeer;
}

auto FakeTcp::Channel::ClientSlotResolveAndConnect(std::size_t slotIdx) -> Omni::Fiber::Coroutine<void> {
  boost::asio::steady_timer timer(_Parent._Executor);
  bool first = true;

  while (!_Service.value()._Stop.IsTriggered()) {
    auto cur = _Conns[slotIdx];
    if (cur && cur->Phase != TcpPhase::kClosed && cur->Phase != TcpPhase::kIdle) {
      timer.expires_after(std::chrono::milliseconds(150));
      auto [waitEc] = co_await timer.async_wait(_Service.value()._Stop.AsioSlot()());
      if (waitEc) {
        break;
      }
      continue;
    }

    const uint64_t nowMs = TcpPoolProto::MonoMillis();
    if (cur && nowMs < cur->ReconnectAfterMs) {
      timer.expires_after(std::chrono::milliseconds(cur->ReconnectAfterMs - nowMs));
      auto [waitEc] = co_await timer.async_wait(_Service.value()._Stop.AsioSlot()());
      if (waitEc) {
        break;
      }
    }

    if (!first) {
      ++_Reconnects;
    }
    first = false;

    auto peerOpt = co_await ResolvePeerSerialized();
    if (!peerOpt.has_value()) {
      timer.expires_after(std::chrono::milliseconds(500));
      auto [waitEc] = co_await timer.async_wait(_Service.value()._Stop.AsioSlot()());
      if (waitEc) {
        break;
      }
      continue;
    }

    const uint64_t connNow = TcpPoolProto::MonoMillis();
    auto conn = std::make_shared<ConnState>();
    conn->IsServer = false;
    conn->SlotIdx = slotIdx;
    conn->LocalPort = _Parent.AllocateClientPort();
    conn->PeerIp = peerOpt->first;
    conn->PeerPort = peerOpt->second;

    std::array<uint8_t, 4> issBytes{};
    FillRandomBytes(issBytes);
    conn->Iss = FakeTcpWire::ReadU32BE(issBytes);
    conn->SndUna = conn->Iss;
    conn->SndNxt = conn->Iss + 1U;
    conn->CreatedMs = connNow;
    conn->LastRxMs = connNow;
    conn->LastProgressMs = connNow;
    conn->LastSynTxMs = connNow;
    conn->Phase = TcpPhase::kSynSent;
    conn->OwnerChannel = this->weak_from_this();

    _Conns[slotIdx] = conn;
    _Parent.RegisterConn(FakeTcp::MakeFlowKey(conn->PeerIp, conn->PeerPort, conn->LocalPort), conn);
    _Parent.SendTcpSegment(*conn, FakeTcpWire::kTcpSyn, conn->Iss, {}, false);
  }
}

void FakeTcp::Channel::AttachServerConn(const std::shared_ptr<ConnState>& conn) {
  conn->OwnerChannel = this->weak_from_this();
  std::erase_if(_Conns,
                [](const std::shared_ptr<ConnState>& item) { return !item || item->Phase == TcpPhase::kClosed; });
  while (_Conns.size() >= _Parent._Cfg.MaxServerConns) {
    auto oldest = _Conns.front();
    _Conns.erase(_Conns.begin());
    if (oldest) {
      oldest->Phase = TcpPhase::kClosed;
      _Parent.UnregisterConn(oldest->FlowKey, oldest.get());
    }
  }
  _Conns.push_back(conn);
  std::ranges::sort(_Conns, [](const auto& lhs, const auto& rhs) { return lhs->SlotIdx < rhs->SlotIdx; });
}

void FakeTcp::Channel::RefillTokens(uint64_t nowNs) {
  if (nowNs <= _LastTokenNs) {
    return;
  }
  const double dtSec = static_cast<double>(nowNs - _LastTokenNs) * 1e-9;
  _LastTokenNs = nowNs;
  const double bytesPerSec = _CurRateMbps * 125000.0;
  _TokensBytes = std::min<double>(kMaxPacingBurstBytes, _TokensBytes + (dtSec * bytesPerSec));
}

auto FakeTcp::Channel::GatherReadyConns(std::array<ConnState*, 16>& ready) const noexcept -> std::size_t {
  std::size_t readyCnt = 0;
  for (const auto& conn : _Conns) {
    if (conn && conn->Phase == TcpPhase::kEstablished && conn->AuthDone && conn->DataTxReady) {
      ready.at(readyCnt++) = conn.get();
      if (readyCnt == ready.size()) {
        break;
      }
    }
  }
  return readyCnt;
}

auto FakeTcp::Channel::SelectTxConn(std::span<const uint8_t> payload, std::span<ConnState*> ready) noexcept
    -> ConnState* {
  if (ready.empty()) {
    return nullptr;
  }
  auto hasHeadroom = [&](const ConnState* cand) noexcept -> bool {
    return cand->InflightBytes + payload.size() + 32U <= _Cfg.InflightCapBytes;
  };
  if (ready.size() == 1U) {
    return hasHeadroom(ready[0]) ? ready[0] : nullptr;
  }

  auto pickLeastInflight = [&]() noexcept -> ConnState* {
    ConnState* best = nullptr;
    uint32_t bestInflight = UINT32_MAX;
    for (std::size_t step = 0; step < ready.size(); ++step) {
      const std::size_t idx = (_TxRrCursor + step) % ready.size();
      ConnState* cand = ready[idx];
      if (hasHeadroom(cand) && cand->InflightBytes < bestInflight) {
        bestInflight = cand->InflightBytes;
        best = cand;
      }
    }
    if (best != nullptr) {
      _TxRrCursor = (_TxRrCursor + 1U) % ready.size();
    }
    return best;
  };

  if (_Cfg.Affinity == FlowAffinity::kRoundRobin) {
    for (std::size_t step = 0; step < ready.size(); ++step) {
      const std::size_t idx = (_TxRrCursor + step) % ready.size();
      if (hasHeadroom(ready[idx])) {
        _TxRrCursor = (idx + 1U) % ready.size();
        return ready[idx];
      }
    }
    return nullptr;
  }

  if (_Cfg.Affinity == FlowAffinity::kLeastUnsent) {
    return pickLeastInflight();
  }

  const auto flow = ClassifyTunnelPacket(payload);
  if (flow.IsValidIp) {
    ConnState* primary = ready[static_cast<std::size_t>(flow.Hash) % ready.size()];
    if (flow.L4Proto == 6U) {
      return hasHeadroom(primary) ? primary : nullptr;
    }
    const uint32_t spillThresh = std::min<uint32_t>(_Cfg.InflightCapBytes / 2U, kUdpSpilloverBytes);
    if (hasHeadroom(primary) && primary->InflightBytes <= spillThresh) {
      return primary;
    }
    return pickLeastInflight();
  }

  const std::size_t stripeSlot = _NonIpStriper.NextSlotIndex(ready.size());
  const uint32_t nonIpSpill = std::min<uint32_t>((_Cfg.InflightCapBytes * 3U) / 8U, kNonIpSpilloverBytes);
  ConnState* primary = ready[stripeSlot];
  if (hasHeadroom(primary) && primary->InflightBytes <= nonIpSpill) {
    return primary;
  }
  return pickLeastInflight();
}

void FakeTcp::Channel::ArmPacingTimer(double deficitBytes) {
  if (_PacingArmed || !_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
    return;
  }
  const double bytesPerUs = std::max(1.0, _CurRateMbps) * 0.125;
  const auto waitUs =
      std::clamp<int64_t>(static_cast<int64_t>(std::ceil(std::max(1.0, deficitBytes) / bytesPerUs)), 150, 2000);
  _PacingArmed = true;
  _PacingTimer.expires_after(std::chrono::microseconds(waitUs));
  const std::weak_ptr<Channel> weakSelf = this->weak_from_this();
  _PacingTimer.async_wait([weakSelf, this](const boost::system::error_code& waitEc) {
    auto locked = weakSelf.lock();
    if (!locked) {
      return;
    }
    _PacingArmed = false;
    if (waitEc || !_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
      return;
    }
    DrainChannelTx(TcpPoolProto::MonoMillis());
  });
}

auto FakeTcp::Channel::TryTransmitOne(std::span<const uint8_t> pkt, std::span<ConnState*> ready, uint64_t nowMs,
                                      bool& blockedByTokens, double& deficitOut) -> bool {
  blockedByTokens = false;
  deficitOut = 0.0;
  const std::size_t tagExtra = (_Parent._Cfg.Cipher == TransportCipher::kNone) ? 0U : kPoly1305TagSize;
  const std::size_t estWire = kFrameHeaderLen + pkt.size() + tagExtra + 52U;
  if (_TokensBytes < static_cast<double>(estWire)) {
    blockedByTokens = true;
    deficitOut = static_cast<double>(estWire) - _TokensBytes;
    return false;
  }

  ConnState* best = SelectTxConn(pkt, ready);
  if (best == nullptr) {
    return false;
  }

  auto seg = best->AllocSeg();
  const std::size_t segLen =
      best->TxAead.SealFakeTcpFrame(best->TxRelSeq64, static_cast<uint8_t>(SegFrameType::kData), pkt, seg->Payload);
  if (segLen == 0U) {
    return false;
  }

  seg->Seq = best->SndNxt;
  seg->Len = static_cast<uint16_t>(segLen);
  seg->Flags = FakeTcpWire::kTcpPsh | FakeTcpWire::kTcpAck;
  seg->FirstTxMs = nowMs;
  seg->LastTxMs = nowMs;

  best->SndNxt += static_cast<uint32_t>(segLen);
  best->TxRelSeq64 += segLen;
  best->InflightBytes += static_cast<uint32_t>(segLen);
  if (best->NextRtoDeadlineMs == 0U) {
    best->NextRtoDeadlineMs = nowMs + best->CurrentRtoMs();
  }

  _TokensBytes -= static_cast<double>(segLen + 52U);
  ++_TxPackets;
  _TxBytes += pkt.size();

  _Parent.SendTcpSegment(*best, seg->Flags, seg->Seq, std::span<const uint8_t>(seg->Payload).first(seg->Len), true);
  best->Unacked.push_back(std::move(seg));
  return true;
}

auto FakeTcp::Channel::HasPendingRetx() const noexcept -> bool {
  for (const auto& conn : _Conns) {
    if (conn && conn->Phase == TcpPhase::kEstablished && conn->AuthDone && !conn->RetxQueue.empty()) {
      return true;
    }
  }
  return false;
}

void FakeTcp::Channel::DrainChannelTx(uint64_t nowMs) {
  if (_AppTxQueue.empty() && !HasPendingRetx()) {
    return;
  }
  RefillTokens(TcpPoolProto::MonoNanos());

  // High-priority paced SACK hole-patch retransmission pass (round-robin across active flows)
  while (!_Conns.empty()) {
    bool progressed = false;
    for (std::size_t step = 0; step < _Conns.size(); ++step) {
      const std::size_t idx = (_RetxRrCursor + step) % _Conns.size();
      const auto& conn = _Conns[idx];
      if (!conn || conn->Phase != TcpPhase::kEstablished || !conn->AuthDone || conn->RetxQueue.empty()) {
        continue;
      }
      TxSeg* seg = conn->RetxQueue.front();
      if (seg->Sacked || FakeTcpWire::SeqLe(seg->Seq + seg->Len, conn->SndUna)) {
        conn->RetxQueue.pop_front();
        seg->RetxQueued = false;
        progressed = true;
        break;
      }
      const double wireCost = static_cast<double>(seg->Len) + 52.0;
      if (_TokensBytes < wireCost) {
        _RetxRrCursor = idx;
        ArmPacingTimer(wireCost - _TokensBytes);
        return;
      }
      conn->RetxQueue.pop_front();
      seg->RetxQueued = false;
      ++seg->RetxCount;
      seg->LastTxMs = nowMs;
      _TokensBytes -= wireCost;
      ++_HolePatchRetransmits;
      _Parent.SendTcpSegment(*conn, seg->Flags, seg->Seq, std::span<const uint8_t>(seg->Payload).first(seg->Len), true);
      _RetxRrCursor = (idx + 1U) % _Conns.size();
      progressed = true;
      break;
    }
    if (!progressed) {
      break;
    }
  }

  if (_AppTxQueue.empty()) {
    return;
  }

  std::array<ConnState*, 16> ready{};
  const std::size_t readyCnt = GatherReadyConns(ready);
  if (readyCnt == 0U) {
    return;
  }
  const auto readySpan = std::span<ConnState*>(ready).first(readyCnt);

  while (!_AppTxQueue.empty()) {
    auto& pkt = _AppTxQueue.front();
    bool blockedByTokens = false;
    double deficit = 0.0;
    if (!TryTransmitOne(pkt.Data(), readySpan, nowMs, blockedByTokens, deficit)) {
      if (blockedByTokens) {
        ArmPacingTimer(deficit);
      }
      break;
    }
    Packet sent = std::move(_AppTxQueue.front());
    _AppTxQueue.pop_front();
    ReleasePacket(std::move(sent));
  }
}

void FakeTcp::Channel::OnConnTick(uint64_t nowMs) {
  if (!_PeerResolver) {
    std::erase_if(_Conns,
                  [](const std::shared_ptr<ConnState>& item) { return !item || item->Phase == TcpPhase::kClosed; });
  }

  uint64_t minRtt = UINT64_MAX;
  uint64_t maxActiveSrtt = 0;
  for (const auto& conn : _Conns) {
    if (conn && conn->Phase == TcpPhase::kEstablished && conn->AuthDone) {
      minRtt = std::min(minRtt, conn->MinRttMs);
      if ((conn->InflightBytes > 0U || (nowMs >= conn->LastTxMs && nowMs - conn->LastTxMs <= 250ULL)) &&
          conn->SrttMs > maxActiveSrtt) {
        maxActiveSrtt = conn->SrttMs;
      }
      if (conn->DataTxReady && (nowMs - conn->LastTxMs >= _Cfg.KeepaliveMs) &&
          conn->InflightBytes < _Cfg.InflightCapBytes) {
        std::array<uint8_t, 8> tsBuf{};
        TcpPoolProto::WriteU64BE(tsBuf, TcpPoolProto::MonoNanos());
        auto pingSeg = conn->AllocSeg();
        const std::size_t wireLen = conn->TxAead.SealFakeTcpFrame(
            conn->TxRelSeq64, static_cast<uint8_t>(SegFrameType::kPing), tsBuf, pingSeg->Payload);
        if (wireLen > 0U) {
          pingSeg->Seq = conn->SndNxt;
          pingSeg->Len = static_cast<uint16_t>(wireLen);
          pingSeg->Flags = FakeTcpWire::kTcpPsh | FakeTcpWire::kTcpAck;
          pingSeg->FirstTxMs = nowMs;
          pingSeg->LastTxMs = nowMs;
          conn->SndNxt += static_cast<uint32_t>(wireLen);
          conn->TxRelSeq64 += wireLen;
          conn->InflightBytes += static_cast<uint32_t>(wireLen);
          if (conn->NextRtoDeadlineMs == 0U) {
            conn->NextRtoDeadlineMs = nowMs + conn->CurrentRtoMs();
          }
          _Parent.SendTcpSegment(*conn, pingSeg->Flags, pingSeg->Seq,
                                 std::span<const uint8_t>(pingSeg->Payload).first(pingSeg->Len), true);
          conn->Unacked.push_back(std::move(pingSeg));
        }
      }
    }
  }

  if (minRtt < UINT64_MAX) {
    const uint64_t interval = std::max<uint64_t>(40ULL, maxActiveSrtt > 0U ? maxActiveSrtt : minRtt);
    if (nowMs - _LastRateAdjustMs >= interval) {
      _LastRateAdjustMs = nowMs;
      if (maxActiveSrtt > minRtt + _Cfg.RttInflateMs) {
        _CurRateMbps = std::max<double>(_Cfg.MinTxMbps, _CurRateMbps * 0.85);
      } else if (_CurRateMbps < _Cfg.MaxTxMbps) {
        const double stepMbps = std::clamp(_CurRateMbps * 0.15, 2.0, 15.0);
        _CurRateMbps = std::min<double>(_Cfg.MaxTxMbps, _CurRateMbps + stepMbps);
      }
    }
  }

  DrainChannelTx(nowMs);
}

auto FakeTcp::Channel::EnqueueAppPacket(std::span<const uint8_t> payload, bool drainImmediately) -> bool {
  if (payload.empty()) {
    return true;
  }
  const std::size_t tagExtra = (_Parent._Cfg.Cipher == TransportCipher::kNone) ? 0U : kPoly1305TagSize;
  const std::size_t maxInner = kMaxInnerPayloadLen - tagExtra;
  if (payload.size() > maxInner) {
    BOOST_LOG_TRIVIAL(warning) << GetName() << " dropping oversized inner packet (" << payload.size() << " > "
                               << maxInner << ")";
    return true;
  }

  const auto flow = ClassifyTunnelPacket(payload);
  const std::size_t qCap = (flow.IsValidIp && flow.L4Proto == 17U) ? kMaxUdpTxQueuePkts : kMaxAppTxQueuePkts;

  if (drainImmediately && _AppTxQueue.empty() && !HasPendingRetx()) {
    RefillTokens(TcpPoolProto::MonoNanos());
    std::array<ConnState*, 16> ready{};
    const std::size_t readyCnt = GatherReadyConns(ready);
    if (readyCnt > 0U) {
      bool blockedByTokens = false;
      double deficit = 0.0;
      if (TryTransmitOne(payload, std::span<ConnState*>(ready).first(readyCnt), TcpPoolProto::MonoMillis(),
                         blockedByTokens, deficit)) {
        return true;
      }
      Packet queued = AcquirePacket(payload.size());
      std::memcpy(queued.Data().data(), payload.data(), payload.size());
      _AppTxQueue.push_back(std::move(queued));
      if (blockedByTokens) {
        ArmPacingTimer(deficit);
      }
      return true;
    }
  }

  if (_AppTxQueue.size() >= qCap) {
    DrainChannelTx(TcpPoolProto::MonoMillis());
    if (_AppTxQueue.size() >= qCap) {
      ++_AqmDrops;
      return true;
    }
  }
  Packet queued = AcquirePacket(payload.size());
  std::memcpy(queued.Data().data(), payload.data(), payload.size());
  _AppTxQueue.push_back(std::move(queued));
  if (drainImmediately) {
    DrainChannelTx(TcpPoolProto::MonoMillis());
  }
  return true;
}

auto FakeTcp::Channel::Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered() || !_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  EnqueueAppPacket(packet.Data(), true);
  co_return ErrorCode{};
}

auto FakeTcp::Channel::WriteBatch(std::span<Packet> packets, std::size_t& packetsWritten, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  packetsWritten = 0;
  if (cancel.IsTriggered() || !_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  for (auto& packet : packets) {
    EnqueueAppPacket(packet.Data(), false);
    ++packetsWritten;
  }
  DrainChannelTx(TcpPoolProto::MonoMillis());
  co_return ErrorCode{};
}

auto FakeTcp::Channel::AcquirePacket(std::size_t len, std::size_t headroom) -> Packet {
  if (!_PktPool.empty()) {
    Packet pkt = std::move(_PktPool.back());
    _PktPool.pop_back();
    if (pkt._Data.size() >= headroom + len) {
      pkt._Offset = headroom;
      pkt._Length = len;
      pkt.SetMark(nullptr);
      return pkt;
    }
  }
  return Packet(len, headroom);
}

void FakeTcp::Channel::ReleasePacket(Packet&& pkt) noexcept {
  if (_PktPool.size() < kMaxPacketPool && pkt._Data.size() >= Packet::kCapacity) {
    pkt.SetMark(nullptr);
    _PktPool.push_back(std::move(pkt));
  }
}

void FakeTcp::Channel::DeliverInnerRx(Packet&& pkt, bool wasOoo) {
  ++_RxPackets;
  _RxBytes += pkt.DataSize();
  if (wasOoo) {
    ++_OooDirectDeliveries;
  }

  if (_RxQueue.size() >= kMaxRxQueuePkts) {
    Packet dropped = std::move(_RxQueue.front());
    _RxQueue.pop_front();
    ReleasePacket(std::move(dropped));
  }
  _RxQueue.push_back(std::move(pkt));

  if (_RxWaiter) {
    auto waiter = std::exchange(_RxWaiter, nullptr);
    waiter->Fire();
  }
}

auto FakeTcp::Channel::Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  while (_RxQueue.empty()) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (!_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
      packet._Length = 0;
      co_return Error(AppErrorCategory::kEndOfStream);
    }
    auto waiter = std::make_shared<Omni::Fiber::Event<void>>();
    _RxWaiter = waiter;
    (void)co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(*waiter, []() -> void {}));
    if (_RxWaiter == waiter) {
      _RxWaiter.reset();
    }
  }
  const std::size_t need = std::max(packet._Offset, _ReadHeadroom.load(std::memory_order_relaxed));
  Packet src = std::move(_RxQueue.front());
  _RxQueue.pop_front();
  if (src.FrontSpace() < need) {
    Packet padded = AcquirePacket(src.DataSize(), need);
    std::ranges::copy(src.Data(), padded.Data().begin());
    if (src.HasMark()) {
      padded.SetMark(src._Mark);
    }
    ReleasePacket(std::move(src));
    ReleasePacket(std::move(packet));
    packet = std::move(padded);
  } else {
    ReleasePacket(std::move(packet));
    packet = std::move(src);
  }
  co_return ErrorCode{};
}

auto FakeTcp::Channel::ReadBatch(std::span<Packet> packets, std::size_t& packetsRead, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  packetsRead = 0;
  if (packets.empty()) {
    co_return ErrorCode{};
  }
  while (_RxQueue.empty()) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (!_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
      co_return Error(AppErrorCategory::kEndOfStream);
    }
    auto waiter = std::make_shared<Omni::Fiber::Event<void>>();
    _RxWaiter = waiter;
    (void)co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(*waiter, []() -> void {}));
    if (_RxWaiter == waiter) {
      _RxWaiter.reset();
    }
  }
  const std::size_t bumpedHeadroom = _ReadHeadroom.load(std::memory_order_relaxed);
  while (packetsRead < packets.size() && !_RxQueue.empty()) {
    const std::size_t need = std::max(packets[packetsRead]._Offset, bumpedHeadroom);
    Packet src = std::move(_RxQueue.front());
    _RxQueue.pop_front();
    if (src.FrontSpace() < need) {
      Packet padded = AcquirePacket(src.DataSize(), need);
      std::ranges::copy(src.Data(), padded.Data().begin());
      if (src.HasMark()) {
        padded.SetMark(src._Mark);
      }
      ReleasePacket(std::move(src));
      ReleasePacket(std::move(packets[packetsRead]));
      packets[packetsRead] = std::move(padded);
    } else {
      ReleasePacket(std::move(packets[packetsRead]));
      packets[packetsRead] = std::move(src);
    }
    ++packetsRead;
  }
  co_return ErrorCode{};
}

auto FakeTcp::Channel::GetStatsSnapshot() const noexcept -> FakeTcpStatsSnapshot {
  FakeTcpStatsSnapshot snap{};
  snap.TxPackets = _TxPackets;
  snap.RxPackets = _RxPackets;
  snap.TxBytes = _TxBytes;
  snap.RxBytes = _RxBytes;
  snap.OooDirectDeliveries = _OooDirectDeliveries;
  snap.HolePatchRetransmits = _HolePatchRetransmits;
  snap.RtoRetransmits = _RtoRetransmits;
  snap.SackAcksSent = _SackAcksSent;
  snap.AqmDrops = _AqmDrops;
  snap.AuthFailures = _Parent.AuthFailures();
  snap.TarpitActivations = _Parent.TarpitActivations();
  snap.Reconnects = _Reconnects;
  snap.CurPacingMbps = _CurRateMbps;

  uint64_t minRtt = UINT64_MAX;
  uint64_t maxSrtt = 0;
  for (const auto& conn : _Conns) {
    if (conn && conn->Phase == TcpPhase::kEstablished && conn->AuthDone && conn->DataTxReady) {
      ++snap.ReadyConns;
      minRtt = std::min(minRtt, conn->MinRttMs);
      maxSrtt = std::max(maxSrtt, conn->SrttMs);
    }
  }
  snap.MinRttMs = (minRtt == UINT64_MAX) ? 0U : minRtt;
  snap.SrttMs = maxSrtt;
  return snap;
}

auto FakeTcp::GetAggregateStatsSnapshot() const noexcept -> FakeTcpStatsSnapshot {
  FakeTcpStatsSnapshot total{};
  total.AuthFailures = _AuthFailures;
  total.TarpitActivations = _TarpitActivations;
  uint64_t minRtt = UINT64_MAX;
  uint64_t maxSrtt = 0;
  double maxPacing = 0.0;
  for (const auto& channel : _Channels) {
    if (!channel) {
      continue;
    }
    const auto sub = channel->GetStatsSnapshot();
    total.TxPackets += sub.TxPackets;
    total.RxPackets += sub.RxPackets;
    total.TxBytes += sub.TxBytes;
    total.RxBytes += sub.RxBytes;
    total.OooDirectDeliveries += sub.OooDirectDeliveries;
    total.HolePatchRetransmits += sub.HolePatchRetransmits;
    total.RtoRetransmits += sub.RtoRetransmits;
    total.SackAcksSent += sub.SackAcksSent;
    total.AqmDrops += sub.AqmDrops;
    total.Reconnects += sub.Reconnects;
    total.ReadyConns += sub.ReadyConns;
    if (sub.MinRttMs > 0U) {
      minRtt = std::min(minRtt, sub.MinRttMs);
    }
    maxSrtt = std::max(maxSrtt, sub.SrttMs);
    maxPacing = std::max(maxPacing, sub.CurPacingMbps);
  }
  total.MinRttMs = (minRtt == UINT64_MAX) ? 0U : minRtt;
  total.SrttMs = maxSrtt;
  total.CurPacingMbps = maxPacing;
  return total;
}

} // namespace gh
