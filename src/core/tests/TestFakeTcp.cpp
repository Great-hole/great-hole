#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <iostream>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointFakeTcp.hpp"
#include "EndpointNode.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "ErrorCode.hpp"
#include "Event.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "IPv4TcpPacket.hpp"
#include "Manager.hpp"
#include "Packet.hpp"
#include "PipelineGraph.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "TimeTravel.hpp"

namespace {

using namespace gh;
using boost::asio::ip::udp;

class AsioWarpListener final : public Omni::TimeTravel::IWarpListener {
public:
  explicit AsioWarpListener(boost::asio::io_context& ioCtx) : _Io(ioCtx) {}

  void OnPreWarp() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_prepare);
#endif
  }

  void OnPostWarpParent() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_parent);
#endif
  }

  void OnPostWarpChild() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_child);
#endif
    boost::asio::post(_Io, [] {});
    auto dummyTimer = std::make_shared<boost::asio::steady_timer>(_Io);
    dummyTimer->expires_at(std::chrono::steady_clock::time_point::min());
    dummyTimer->async_wait([dummyTimer](const std::error_code&) {});
  }

private:
  boost::asio::io_context& _Io;
};

// Cross-platform in-memory L3 Carrier Endpoint pair verifying FakeTcp's carrier Endpoint composition!
class InMemoryCarrierEndpoint final : public Endpoint {
public:
  explicit InMemoryCarrierEndpoint(std::string name) : _Name(std::move(name)) {}
  ~InMemoryCarrierEndpoint() override = default;

  InMemoryCarrierEndpoint(const InMemoryCarrierEndpoint&) = delete;
  auto operator=(const InMemoryCarrierEndpoint&) -> InMemoryCarrierEndpoint& = delete;
  InMemoryCarrierEndpoint(InMemoryCarrierEndpoint&&) = delete;
  auto operator=(InMemoryCarrierEndpoint&&) -> InMemoryCarrierEndpoint& = delete;

  void LinkPeer(const std::shared_ptr<InMemoryCarrierEndpoint>& peer) { _Peer = peer; }

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    while (_RxQueue.empty()) {
      if (cancel.IsTriggered() || !_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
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
    packet = std::move(_RxQueue.front());
    _RxQueue.pop_front();
    co_return ErrorCode{};
  }

  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (auto peer = _Peer.lock()) {
      Packet copy(packet.DataSize());
      std::ranges::copy(packet.Data(), copy.Data().begin());
      peer->DeliverFromPeer(std::move(copy));
    }
    co_return ErrorCode{};
  }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoWork() -> Omni::Fiber::Coroutine<void> override {
    co_await _Service.value()._Stop.GetFiberCancelEvent();
    if (_RxWaiter) {
      auto waiter = std::exchange(_RxWaiter, nullptr);
      waiter->Fire();
    }
  }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
    co_await _PipelineUsageCounter.WaitPipeline();
    _RxQueue.clear();
    co_return ErrorCode{};
  }

private:
  void DeliverFromPeer(Packet pkt) {
    _RxQueue.push_back(std::move(pkt));
    if (_RxWaiter) {
      auto waiter = std::exchange(_RxWaiter, nullptr);
      waiter->Fire();
    }
  }

  std::string _Name;
  std::weak_ptr<InMemoryCarrierEndpoint> _Peer;
  std::deque<Packet> _RxQueue;
  std::shared_ptr<Omni::Fiber::Event<void>> _RxWaiter;
};

// Simple stateful TCP firewall / conntrack validator verifying every FakeTcp segment passes
// realistic 3-way TCP state & checksum checks before reaching the peer.
class StatefulConntrackValidator final {
public:
  [[nodiscard]] auto ValidateAndRecord(std::span<const uint8_t> rawPkt) -> bool {
    FakeTcpWire::ParsedTcpPacket parsed{};
    if (!FakeTcpWire::ParseIpv4TcpPacket(rawPkt, parsed, true)) {
      return false;
    }
    const uint64_t fwdKey = MakeBidirectionalKey(parsed.SrcIp, parsed.SrcPort, parsed.DstIp, parsed.DstPort);
    auto& state = _Flows[fwdKey];
    const bool isInitiator =
        (state.InitiatorIp == 0U) || (state.InitiatorIp == parsed.SrcIp && state.InitiatorPort == parsed.SrcPort);
    if (state.Phase == 0) {
      if ((parsed.Flags & (FakeTcpWire::kTcpSyn | FakeTcpWire::kTcpAck)) != FakeTcpWire::kTcpSyn) {
        return false;
      }
      state.InitiatorIp = parsed.SrcIp;
      state.InitiatorPort = parsed.SrcPort;
      state.Phase = 1;
      return true;
    }
    if (state.Phase == 1) {
      if (!isInitiator && (parsed.Flags & (FakeTcpWire::kTcpSyn | FakeTcpWire::kTcpAck)) ==
                              (FakeTcpWire::kTcpSyn | FakeTcpWire::kTcpAck)) {
        state.Phase = 2;
        return true;
      }
      return isInitiator && ((parsed.Flags & FakeTcpWire::kTcpSyn) != 0U);
    }
    if (state.Phase == 2) {
      if (isInitiator && (parsed.Flags & FakeTcpWire::kTcpAck) != 0U) {
        state.Phase = 3;
        return true;
      }
      return !isInitiator && ((parsed.Flags & FakeTcpWire::kTcpSyn) != 0U);
    }
    return true;
  }

  [[nodiscard]] auto EstablishedFlowCount() const noexcept -> std::size_t {
    std::size_t cnt = 0;
    for (const auto& [key, entry] : _Flows) {
      (void)key;
      if (entry.Phase == 3) {
        ++cnt;
      }
    }
    return cnt;
  }

private:
  struct ConntrackEntry {
    uint32_t InitiatorIp = 0;
    uint16_t InitiatorPort = 0;
    int Phase = 0;
  };

  [[nodiscard]] static auto MakeBidirectionalKey(uint32_t ipA, uint16_t portA, uint32_t ipB, uint16_t portB) noexcept
      -> uint64_t {
    if (ipA > ipB || (ipA == ipB && portA > portB)) {
      std::swap(ipA, ipB);
      std::swap(portA, portB);
    }
    return ((static_cast<uint64_t>(ipA) ^ (static_cast<uint64_t>(ipB) << 1U)) << 16U) ^
           (static_cast<uint64_t>(portA) << 8U) ^ static_cast<uint64_t>(portB);
  }

  std::unordered_map<uint64_t, ConntrackEntry> _Flows;
};

auto MakeInnerIpv4Packet(uint32_t seqTag, std::size_t totalLen, uint8_t l4Proto = 6U) -> Packet {
  const std::size_t clamped = std::max<std::size_t>(totalLen, 28U);
  Packet pkt(clamped);
  auto buf = pkt.Data();
  std::ranges::fill(buf, 0U);
  buf[0] = 0x45U;
  FakeTcpWire::WriteU16BE(buf.subspan(2U, 2U), static_cast<uint16_t>(clamped));
  buf[8] = 64U;
  buf[9] = l4Proto;
  FakeTcpWire::WriteU32BE(buf.subspan(12U, 4U), 0x0A0A0001U + (seqTag % 4U));
  FakeTcpWire::WriteU32BE(buf.subspan(16U, 4U), 0x08080808U);
  FakeTcpWire::WriteU16BE(buf.subspan(20U, 2U), static_cast<uint16_t>(12000U + (seqTag % 4U)));
  FakeTcpWire::WriteU16BE(buf.subspan(22U, 2U), 443U);
  FakeTcpWire::WriteU32BE(buf.subspan(24U, 4U), seqTag);
  for (std::size_t idx = 28U; idx < clamped; ++idx) {
    buf[idx] = static_cast<uint8_t>((idx * 17U) ^ seqTag);
  }
  return pkt;
}

TEST(IPv4TcpPacketTest, BuildParseChecksumsSynOptionsAndSackBlocks) {
  using namespace FakeTcpWire;

  EXPECT_TRUE(SeqLt(0xFFFFFFF0U, 0x00000010U));
  EXPECT_TRUE(SeqGt(0x00000010U, 0xFFFFFFF0U));

  // 1) SYN packet with MSS, SACK_PERM, TS, WSCALE
  TcpBuildParams synParams{};
  synParams.SrcIp = 0xC6336402U;
  synParams.DstIp = 0xC6336401U;
  synParams.SrcPort = 45000U;
  synParams.DstPort = 8443U;
  synParams.Seq = 0x11223344U;
  synParams.Flags = kTcpSyn;
  synParams.Window = 65535U;
  synParams.SynOpts = true;
  synParams.Mss = 1460U;
  synParams.Wscale = 10U;
  synParams.SackPerm = true;
  synParams.HasTs = true;
  synParams.TsVal = 123456U;

  std::array<uint8_t, kMaxWirePacketLen> wire{};
  const std::size_t synLen = BuildIpv4TcpPacket(synParams, wire);
  ASSERT_EQ(synLen, 60U);

  ParsedTcpPacket parsedSyn{};
  ASSERT_TRUE(ParseIpv4TcpPacket(std::span<const uint8_t>(wire).first(synLen), parsedSyn, true));
  EXPECT_EQ(parsedSyn.SrcIp, 0xC6336402U);
  EXPECT_EQ(parsedSyn.DstIp, 0xC6336401U);
  EXPECT_EQ(parsedSyn.SrcPort, 45000U);
  EXPECT_EQ(parsedSyn.DstPort, 8443U);
  EXPECT_EQ(parsedSyn.Seq, 0x11223344U);
  EXPECT_TRUE(parsedSyn.HasMss);
  EXPECT_EQ(parsedSyn.Mss, 1460U);
  EXPECT_TRUE(parsedSyn.HasWscale);
  EXPECT_EQ(parsedSyn.Wscale, 10U);
  EXPECT_TRUE(parsedSyn.SackPerm);
  EXPECT_TRUE(parsedSyn.HasTs);
  EXPECT_EQ(parsedSyn.TsVal, 123456U);

  // Flipping 1 bit must fail TCP checksum verification
  wire[synLen - 1U] ^= 0x01U;
  EXPECT_FALSE(ParseIpv4TcpPacket(std::span<const uint8_t>(wire).first(synLen), parsedSyn, true));

  // 2) Established ACK carrying 3 RFC 2018 SACK blocks + payload
  const std::array<SeqRange, 3> sacks = {
      SeqRange{.Begin = 3000U, .End = 4000U},
      SeqRange{.Begin = 1500U, .End = 2000U},
      SeqRange{.Begin = 5000U, .End = 6000U},
  };
  const std::array<uint8_t, 5> payload = {10U, 20U, 30U, 40U, 50U};
  TcpBuildParams ackParams{};
  ackParams.SrcIp = 0xC6336401U;
  ackParams.DstIp = 0xC6336402U;
  ackParams.SrcPort = 8443U;
  ackParams.DstPort = 45000U;
  ackParams.Seq = 9000U;
  ackParams.Ack = 1000U;
  ackParams.Flags = kTcpPsh | kTcpAck;
  ackParams.HasTs = true;
  ackParams.TsVal = 777U;
  ackParams.TsEcr = 666U;
  ackParams.Sacks = sacks;
  ackParams.Payload = payload;

  const std::size_t ackLen = BuildIpv4TcpPacket(ackParams, wire);
  ASSERT_GT(ackLen, 60U);

  ParsedTcpPacket parsedAck{};
  ASSERT_TRUE(ParseIpv4TcpPacket(std::span<const uint8_t>(wire).first(ackLen), parsedAck, true));
  ASSERT_EQ(parsedAck.SackCount, 3U);
  EXPECT_EQ(parsedAck.Sacks[0].Begin, 3000U);
  EXPECT_EQ(parsedAck.Sacks[0].End, 4000U);
  EXPECT_EQ(parsedAck.Payload.size(), 5U);
  EXPECT_EQ(parsedAck.Payload[4], 50U);
}

TEST(FakeTcpTest, ZeroRttOutOfOrderDeliveryAndRfc2018SackHolePatchingUnderConntrack) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  FakeTcpConfig srvCfg{};
  srvCfg.LocalIp = "198.51.100.1";
  srvCfg.LocalPort = 8443;

  FakeTcpConfig cliCfg{};
  cliCfg.LocalIp = "198.51.100.2";

  auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCfg);
  auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCfg);

  StatefulConntrackValidator conntrack;
  std::deque<std::vector<uint8_t>> c2sWire;
  std::deque<std::vector<uint8_t>> s2cWire;
  uint32_t c2sDataSegCount = 0;
  bool droppedHoleOnce = false;

  client->SetVirtualWireSender([&](std::span<const uint8_t> raw) {
    EXPECT_TRUE(conntrack.ValidateAndRecord(raw));
    FakeTcpWire::ParsedTcpPacket parsed{};
    ASSERT_TRUE(FakeTcpWire::ParseIpv4TcpPacket(raw, parsed, true));
    if (!parsed.Payload.empty()) {
      ++c2sDataSegCount;
      // c2sDataSegCount == 1 is ClientHello; c2sDataSegCount == 3 is the 2nd app packet (index 1) -> drop once!
      if (c2sDataSegCount == 3U && !droppedHoleOnce) {
        droppedHoleOnce = true;
        return;
      }
    }
    c2sWire.emplace_back(raw.begin(), raw.end());
  });
  server->SetVirtualWireSender([&](std::span<const uint8_t> raw) {
    EXPECT_TRUE(conntrack.ValidateAndRecord(raw));
    s2cWire.emplace_back(raw.begin(), raw.end());
  });

  auto pumpVirtualWire = [&]() {
    while (!c2sWire.empty() || !s2cWire.empty()) {
      while (!c2sWire.empty()) {
        auto pkt = std::move(c2sWire.front());
        c2sWire.pop_front();
        server->InjectVirtualWirePacket(pkt);
      }
      while (!s2cWire.empty()) {
        auto pkt = std::move(s2cWire.front());
        s2cWire.pop_front();
        client->InjectVirtualWirePacket(pkt);
      }
    }
  };

  bool passed = false;
  manager.SpawnRoot("fake_tcp_ooo_sack", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0x5AU);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 1; // Single flow to deterministically exercise 0-RTT OOO + SACK hole-patch

    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetEp(boost::asio::ip::make_address_v4("198.51.100.1"), 8443);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetEp), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    for (int step = 0; step < 30 && cliCh->GetStatsSnapshot().ReadyConns < 1U; ++step) {
      pumpVirtualWire();
      timer.expires_after(std::chrono::milliseconds(2));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    pumpVirtualWire();
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 1U);
    EXPECT_EQ(conntrack.EstablishedFlowCount(), 1U);

    Cancel cancelObj;
    constexpr uint32_t kTotalPkts = 8;
    for (uint32_t idx = 0; idx < kTotalPkts; ++idx) {
      Packet pkt = MakeInnerIpv4Packet(idx, 700U);
      EXPECT_FALSE(co_await cliCh->Write(pkt, cancelObj));
    }
    pumpVirtualWire();

    EXPECT_TRUE(droppedHoleOnce);
    std::set<uint32_t> receivedTags;
    std::vector<uint32_t> deliveryOrder;
    while (receivedTags.size() < kTotalPkts) {
      Packet rxPkt;
      const ErrorCode readErr = co_await srvCh->Read(rxPkt, cancelObj);
      EXPECT_FALSE(readErr);
      if (readErr) {
        break;
      }
      EXPECT_EQ(rxPkt.DataSize(), 700U);
      const uint32_t tag = FakeTcpWire::ReadU32BE(rxPkt.Data().subspan(24U, 4U));
      receivedTags.insert(tag);
      deliveryOrder.push_back(tag);
    }

    EXPECT_EQ(receivedTags.size(), kTotalPkts);
    // Packet 0 arrived first; packet 1 was dropped so packets 2..7 were delivered out-of-order BEFORE packet 1!
    EXPECT_EQ(deliveryOrder.size(), kTotalPkts);
    if (deliveryOrder.size() < 2U) {
      co_return;
    }
    EXPECT_EQ(deliveryOrder.front(), 0U);
    EXPECT_NE(deliveryOrder[1], 1U);

    const auto srvStats = srvCh->GetStatsSnapshot();
    const auto cliStats = cliCh->GetStatsSnapshot();
    EXPECT_GT(srvStats.OooDirectDeliveries, 0U);
    EXPECT_GT(srvStats.SackAcksSent, 0U);
    EXPECT_GE(cliStats.HolePatchRetransmits, 1U);
    EXPECT_EQ(cliStats.RtoRetransmits, 0U);

    co_await client->Stop();
    co_await server->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(FakeTcpTest, TailLossRtoRecoveryAndInvalidProbeTarpitViaTimeTravel) {
  boost::asio::io_context ioCtx;
  AsioWarpListener warpListener(ioCtx);
  Omni::TimeTravel::Client timeClient;
  timeClient.RegisterListener(warpListener);

  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  FakeTcpConfig srvCfg{};
  srvCfg.LocalIp = "198.51.100.1";
  srvCfg.LocalPort = 9443;
  srvCfg.TarpitMinMs = 3000;
  srvCfg.TarpitMaxMs = 4000;

  FakeTcpConfig cliCfg{};
  cliCfg.LocalIp = "198.51.100.2";

  auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCfg);
  auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCfg);

  std::deque<std::vector<uint8_t>> c2sWire;
  std::deque<std::vector<uint8_t>> s2cWire;
  bool dropNextCliData = false;
  bool sawTarpitFin = false;

  client->SetVirtualWireSender([&](std::span<const uint8_t> raw) {
    FakeTcpWire::ParsedTcpPacket parsed{};
    if (dropNextCliData && FakeTcpWire::ParseIpv4TcpPacket(raw, parsed, true) && !parsed.Payload.empty()) {
      dropNextCliData = false;
      return;
    }
    c2sWire.emplace_back(raw.begin(), raw.end());
  });
  server->SetVirtualWireSender([&](std::span<const uint8_t> raw) {
    FakeTcpWire::ParsedTcpPacket parsed{};
    if (FakeTcpWire::ParseIpv4TcpPacket(raw, parsed, true) && parsed.DstPort == 55555U &&
        (parsed.Flags & FakeTcpWire::kTcpFin) != 0U) {
      sawTarpitFin = true;
    }
    s2cWire.emplace_back(raw.begin(), raw.end());
  });

  auto pumpVirtualWire = [&]() {
    while (!c2sWire.empty() || !s2cWire.empty()) {
      while (!c2sWire.empty()) {
        auto pkt = std::move(c2sWire.front());
        c2sWire.pop_front();
        server->InjectVirtualWirePacket(pkt);
      }
      while (!s2cWire.empty()) {
        auto pkt = std::move(s2cWire.front());
        s2cWire.pop_front();
        client->InjectVirtualWirePacket(pkt);
      }
    }
  };

  bool passed = false;
  manager.SpawnRoot("fake_tcp_rto_tarpit", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0x99U);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 1;
    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetEp(boost::asio::ip::make_address_v4("198.51.100.1"), 9443);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetEp), chCfg);

    boost::asio::steady_timer yieldTimer(ioCtx);
    for (int step = 0; step < 30 && cliCh->GetStatsSnapshot().ReadyConns < 1U; ++step) {
      pumpVirtualWire();
      yieldTimer.expires_after(std::chrono::milliseconds(2));
      (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    pumpVirtualWire();
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 1U);

    // 1) Tail-loss RTO recovery via TimeTravel
    dropNextCliData = true;
    Cancel cancelObj;
    Packet tailPkt = MakeInnerIpv4Packet(42U, 400U);
    EXPECT_FALSE(co_await cliCh->Write(tailPkt, cancelObj));
    pumpVirtualWire();
    EXPECT_FALSE(dropNextCliData);
    EXPECT_EQ(srvCh->GetStatsSnapshot().RxPackets, 0U);

    for (int step = 0; step < 30 && srvCh->GetStatsSnapshot().RxPackets == 0U; ++step) {
      timeClient.FastForward(std::chrono::milliseconds(25));
      yieldTimer.expires_after(std::chrono::milliseconds(1));
      (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
      pumpVirtualWire();
    }

    Packet recovered;
    EXPECT_FALSE(co_await srvCh->Read(recovered, cancelObj));
    EXPECT_EQ(recovered.DataSize(), 400U);
    EXPECT_GE(cliCh->GetStatsSnapshot().RtoRetransmits, 1U);

    // 2) Unauthorized probe 3-way handshake + HTTP garbage triggers silent tarpit until virtual deadline!
    std::array<uint8_t, FakeTcpWire::kMaxWirePacketLen> rawBuf{};
    FakeTcpWire::TcpBuildParams probeSyn{};
    probeSyn.SrcIp = 0xC63364FEU;
    probeSyn.DstIp = 0xC6336401U;
    probeSyn.SrcPort = 55555U;
    probeSyn.DstPort = 9443U;
    probeSyn.Seq = 1000U;
    probeSyn.Flags = FakeTcpWire::kTcpSyn;
    probeSyn.SynOpts = true;
    const std::size_t synLen = FakeTcpWire::BuildIpv4TcpPacket(probeSyn, rawBuf);
    server->InjectVirtualWirePacket(std::span<const uint8_t>(rawBuf).first(synLen));

    EXPECT_FALSE(s2cWire.empty());
    if (s2cWire.empty()) {
      co_return;
    }
    FakeTcpWire::ParsedTcpPacket synAck{};
    EXPECT_TRUE(FakeTcpWire::ParseIpv4TcpPacket(s2cWire.back(), synAck, true));
    s2cWire.clear();

    const auto httpProbe = TcpPoolProto::AsBytes("GET / HTTP/1.1\r\nHost: probe\r\n\r\n");
    FakeTcpWire::TcpBuildParams probeData{};
    probeData.SrcIp = 0xC63364FEU;
    probeData.DstIp = 0xC6336401U;
    probeData.SrcPort = 55555U;
    probeData.DstPort = 9443U;
    probeData.Seq = 1001U;
    probeData.Ack = synAck.Seq + 1U;
    probeData.Flags = FakeTcpWire::kTcpPsh | FakeTcpWire::kTcpAck;
    probeData.Payload = httpProbe;
    const std::size_t dataLen = FakeTcpWire::BuildIpv4TcpPacket(probeData, rawBuf);
    server->InjectVirtualWirePacket(std::span<const uint8_t>(rawBuf).first(dataLen));
    s2cWire.clear();

    EXPECT_EQ(server->AuthFailures(), 1U);
    EXPECT_EQ(server->TarpitActivations(), 1U);
    EXPECT_FALSE(sawTarpitFin);

    for (int step = 0; step < 20 && !sawTarpitFin; ++step) {
      timeClient.FastForward(std::chrono::milliseconds(500));
      yieldTimer.expires_after(std::chrono::milliseconds(1));
      (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
      pumpVirtualWire();
    }
    EXPECT_TRUE(sawTarpitFin);

    co_await client->Stop();
    co_await server->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(FakeTcpTest, CarrierEndpointCompositionMultiConnPipelineGraphEcho) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto srvCarrier = std::make_shared<InMemoryCarrierEndpoint>("srv-l3-carrier");
  auto cliCarrier = std::make_shared<InMemoryCarrierEndpoint>("cli-l3-carrier");
  srvCarrier->LinkPeer(cliCarrier);
  cliCarrier->LinkPeer(srvCarrier);

  FakeTcpConfig srvCfg{};
  srvCfg.LocalIp = "198.51.100.1";
  srvCfg.LocalPort = 8443;

  FakeTcpConfig cliCfg{};
  cliCfg.LocalIp = "198.51.100.2";

  auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCarrier, srvCfg);
  auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCarrier, cliCfg);

  bool passed = false;
  manager.SpawnRoot("fake_tcp_carrier_graph", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await srvCarrier->Start());
    EXPECT_FALSE(co_await cliCarrier->Start());
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0x3CU);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 4;

    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetEp(boost::asio::ip::make_address_v4("198.51.100.1"), 8443);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetEp), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    for (int step = 0; step < 50 && cliCh->GetStatsSnapshot().ReadyConns < 4U; ++step) {
      timer.expires_after(std::chrono::milliseconds(10));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 4U);

    // Wire server channel into PipelineGraph echo node back to client
    auto srvNode = std::make_shared<EndpointNode>(srvCh, "srv_fake_tcp");
    auto graph = std::make_shared<PipelineGraph>("fake_tcp_echo_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(srvNode, srvNode->GetOutputSink()));

    Cancel cancelObj;
    constexpr uint32_t kTotal = 80;
    for (uint32_t idx = 0; idx < kTotal; ++idx) {
      Packet pkt = MakeInnerIpv4Packet(idx, 512U);
      EXPECT_FALSE(co_await cliCh->Write(pkt, cancelObj));
    }

    uint32_t echoed = 0;
    while (echoed < kTotal) {
      Packet rxPkt;
      const ErrorCode err = co_await cliCh->Read(rxPkt, cancelObj);
      EXPECT_FALSE(err);
      if (err) {
        break;
      }
      EXPECT_EQ(rxPkt.DataSize(), 512U);
      ++echoed;
    }
    EXPECT_EQ(echoed, kTotal);

    co_await graph->Stop();
    co_await client->Stop();
    co_await server->Stop();
    co_await cliCarrier->Stop();
    co_await srvCarrier->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(FakeTcpTest, MultiHoleDisjointSackSweepAndBoundedPacedRetransmits) {
  boost::asio::io_context ioCtx;
  AsioWarpListener warpListener(ioCtx);
  Omni::TimeTravel::Client timeClient;
  timeClient.RegisterListener(warpListener);

  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  FakeTcpConfig srvCfg{};
  srvCfg.LocalIp = "198.51.100.1";
  srvCfg.LocalPort = 8445;

  FakeTcpConfig cliCfg{};
  cliCfg.LocalIp = "198.51.100.2";

  auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCfg);
  auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCfg);

  std::deque<std::vector<uint8_t>> c2sWire;
  std::deque<std::vector<uint8_t>> s2cWire;
  uint32_t c2sDataSegCount = 0;
  std::set<uint32_t> droppedInitialIdx = {1U, 4U, 7U, 10U, 13U};
  std::optional<uint32_t> hole1Seq;
  uint32_t hole1RetxDropped = 0;

  client->SetVirtualWireSender([&](std::span<const uint8_t> raw) {
    FakeTcpWire::ParsedTcpPacket parsed{};
    ASSERT_TRUE(FakeTcpWire::ParseIpv4TcpPacket(raw, parsed, true));
    if (!parsed.Payload.empty()) {
      ++c2sDataSegCount;
      // Seg 1 is ClientHello; inner packet idx maps to c2sDataSegCount - 2
      if (c2sDataSegCount >= 2U && c2sDataSegCount <= 21U) {
        const uint32_t pktIdx = c2sDataSegCount - 2U;
        if (droppedInitialIdx.erase(pktIdx) > 0U) {
          if (pktIdx == 1U) {
            hole1Seq = parsed.Seq;
          }
          return;
        }
      }
      // Drop first 2 SACK retransmits of hole 1 to prove per-segment SACK retx cap works
      if (hole1Seq.has_value() && parsed.Seq == hole1Seq.value() && hole1RetxDropped < 2U) {
        ++hole1RetxDropped;
        return;
      }
    }
    c2sWire.emplace_back(raw.begin(), raw.end());
  });
  server->SetVirtualWireSender([&](std::span<const uint8_t> raw) { s2cWire.emplace_back(raw.begin(), raw.end()); });

  auto pumpVirtualWire = [&]() {
    while (!c2sWire.empty() || !s2cWire.empty()) {
      while (!c2sWire.empty()) {
        auto pkt = std::move(c2sWire.front());
        c2sWire.pop_front();
        server->InjectVirtualWirePacket(pkt);
      }
      while (!s2cWire.empty()) {
        auto pkt = std::move(s2cWire.front());
        s2cWire.pop_front();
        client->InjectVirtualWirePacket(pkt);
      }
    }
  };

  bool passed = false;
  manager.SpawnRoot("fake_tcp_multihole_sack", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0x33U);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 1;
    chCfg.MaxTxMbps = 50.0;
    chCfg.MinTxMbps = 10.0;
    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetEp(boost::asio::ip::make_address_v4("198.51.100.1"), 8445);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetEp), chCfg);

    boost::asio::steady_timer yieldTimer(ioCtx);
    for (int step = 0; step < 30 && cliCh->GetStatsSnapshot().ReadyConns < 1U; ++step) {
      pumpVirtualWire();
      yieldTimer.expires_after(std::chrono::milliseconds(2));
      (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    pumpVirtualWire();
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 1U);

    Cancel cancelObj;
    constexpr uint32_t kTotalPkts = 20;
    for (uint32_t idx = 0; idx < kTotalPkts; ++idx) {
      Packet pkt = MakeInnerIpv4Packet(idx, 500U);
      EXPECT_FALSE(co_await cliCh->Write(pkt, cancelObj));
    }
    pumpVirtualWire();

    for (int step = 0; step < 40 && srvCh->GetStatsSnapshot().RxPackets < kTotalPkts; ++step) {
      timeClient.FastForward(std::chrono::milliseconds(25));
      yieldTimer.expires_after(std::chrono::milliseconds(1));
      (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
      pumpVirtualWire();
    }

    std::set<uint32_t> receivedTags;
    while (receivedTags.size() < kTotalPkts) {
      Packet rxPkt;
      const ErrorCode readErr = co_await srvCh->Read(rxPkt, cancelObj);
      EXPECT_FALSE(readErr);
      if (readErr) {
        break;
      }
      receivedTags.insert(FakeTcpWire::ReadU32BE(rxPkt.Data().subspan(24U, 4U)));
    }
    EXPECT_EQ(receivedTags.size(), kTotalPkts);

    const auto cliStats = cliCh->GetStatsSnapshot();
    EXPECT_GE(cliStats.HolePatchRetransmits, 4U);
    EXPECT_LE(cliStats.HolePatchRetransmits, 10U);
    EXPECT_GE(cliStats.RtoRetransmits, 1U);

    co_await client->Stop();
    co_await server->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(FakeTcpTest, ConcurrentMultiConnMicroBurstStripingDistributesWithinSingleRtt) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  FakeTcpConfig srvCfg{};
  srvCfg.LocalIp = "198.51.100.1";
  srvCfg.LocalPort = 8447;

  FakeTcpConfig cliCfg{};
  cliCfg.LocalIp = "198.51.100.2";

  auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCfg);
  auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCfg);

  std::deque<std::vector<uint8_t>> c2sWire;
  std::deque<std::vector<uint8_t>> s2cWire;
  std::set<uint16_t> distinctOuterPorts;
  uint32_t c2sPostAuthCount = 0;

  client->SetVirtualWireSender([&](std::span<const uint8_t> raw) {
    FakeTcpWire::ParsedTcpPacket parsed{};
    ASSERT_TRUE(FakeTcpWire::ParseIpv4TcpPacket(raw, parsed, true));
    if (!parsed.Payload.empty()) {
      ++c2sPostAuthCount;
      // First 4 payload segments are the 4 ClientHellos; subsequent segments are inner FEC frames.
      if (c2sPostAuthCount > 4U) {
        distinctOuterPorts.insert(parsed.SrcPort);
      }
    }
    c2sWire.emplace_back(raw.begin(), raw.end());
  });
  server->SetVirtualWireSender([&](std::span<const uint8_t> raw) { s2cWire.emplace_back(raw.begin(), raw.end()); });

  auto pumpVirtualWire = [&]() {
    while (!c2sWire.empty() || !s2cWire.empty()) {
      while (!c2sWire.empty()) {
        auto pkt = std::move(c2sWire.front());
        c2sWire.pop_front();
        server->InjectVirtualWirePacket(pkt);
      }
      while (!s2cWire.empty()) {
        auto pkt = std::move(s2cWire.front());
        s2cWire.pop_front();
        client->InjectVirtualWirePacket(pkt);
      }
    }
  };

  bool passed = false;
  manager.SpawnRoot("fake_tcp_micro_stripe", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0x55U);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 4;
    chCfg.Affinity = FlowAffinity::kFiveTuple;
    chCfg.MaxTxMbps = 1000.0;
    chCfg.MinTxMbps = 200.0;
    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetEp(boost::asio::ip::make_address_v4("198.51.100.1"), 8447);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetEp), chCfg);

    boost::asio::steady_timer yieldTimer(ioCtx);
    for (int step = 0; step < 30 && cliCh->GetStatsSnapshot().ReadyConns < 4U; ++step) {
      pumpVirtualWire();
      yieldTimer.expires_after(std::chrono::milliseconds(2));
      (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    pumpVirtualWire();
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 4U);

    Cancel cancelObj;
    constexpr uint32_t kBurstPkts = 1600U;
    for (uint32_t idx = 0; idx < kBurstPkts; ++idx) {
      Packet pkt(400U);
      std::ranges::fill(pkt.Data(), static_cast<uint8_t>(idx & 0xFFU));
      pkt.Data()[0] = 0x83U; // Non-IP FEC-like frame
      EXPECT_FALSE(co_await cliCh->Write(pkt, cancelObj));
      if ((idx + 1U) % 64U == 0U) {
        pumpVirtualWire();
        yieldTimer.expires_after(std::chrono::milliseconds(1));
        (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
      }
    }
    for (int step = 0; step < 80 && srvCh->GetStatsSnapshot().RxPackets < kBurstPkts; ++step) {
      pumpVirtualWire();
      yieldTimer.expires_after(std::chrono::milliseconds(2));
      (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    pumpVirtualWire();

    EXPECT_EQ(distinctOuterPorts.size(), 4U);
    EXPECT_EQ(srvCh->GetStatsSnapshot().RxPackets, kBurstPkts);

    co_await client->Stop();
    co_await server->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}


TEST(FakeTcpTest, CarrierReadLoopExitsOnBoostEof) {
  class EofCarrier final : public Endpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "eof_carrier"; }
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await _PipelineUsageCounter.WaitPipeline();
      co_return ErrorCode{};
    }
    auto Read(Packet& /*pkt*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      ++ReadCalls;
      co_return ErrorCode(boost::asio::error::make_error_code(boost::asio::error::eof));
    }
    auto Write(Packet& /*pkt*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_return ErrorCode{};
    }
    std::size_t ReadCalls = 0;
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  auto carrier = std::make_shared<EofCarrier>();
  FakeTcpConfig cfg{};
  cfg.LocalIp = "198.51.100.1";
  cfg.LocalPort = 8451;
  auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), carrier, cfg);
  bool passed = false;

  manager.SpawnRoot("ftcp_eof", [&]() -> Omni::Fiber::Coroutine<void> {
    EXPECT_FALSE(co_await carrier->Start());
    EXPECT_FALSE(co_await server->Start());
    boost::asio::steady_timer timer(ioCtx);
    timer.expires_after(std::chrono::milliseconds(15));
    (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    EXPECT_EQ(carrier->ReadCalls, 1U);
    EXPECT_FALSE(co_await server->Stop());
    EXPECT_FALSE(co_await carrier->Stop());
    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(FakeTcpTest, ChannelReadPreservesBumpedHeadroomForPreBufferedRx) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  FakeTcpConfig srvCfg{};
  srvCfg.LocalIp = "198.51.100.1";
  srvCfg.LocalPort = 8452;
  FakeTcpConfig cliCfg{};
  cliCfg.LocalIp = "198.51.100.2";
  auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCfg);
  auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCfg);
  client->SetVirtualWireSender([&](std::span<const uint8_t> raw) { server->InjectVirtualWirePacket(raw); });
  server->SetVirtualWireSender([&](std::span<const uint8_t> raw) { client->InjectVirtualWirePacket(raw); });

  bool passed = false;
  manager.SpawnRoot("ftcp_rx_hr", [&]() -> Omni::Fiber::Coroutine<void> {
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());
    std::vector<uint8_t> psk(32, 0x99U);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 1;
    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint ep(boost::asio::ip::make_address_v4("198.51.100.1"), 8452);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(ep), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    for (int i = 0; i < 40 && cliCh->GetStatsSnapshot().ReadyConns < 1U; ++i) {
      timer.expires_after(std::chrono::milliseconds(5));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 1U);

    Cancel cancel;
    Packet tx(32);
    std::ranges::fill(tx.Data(), static_cast<uint8_t>(0x5AU));
    EXPECT_FALSE(co_await cliCh->Write(tx, cancel));
    for (int i = 0; i < 40 && srvCh->GetStatsSnapshot().RxPackets < 1U; ++i) {
      timer.expires_after(std::chrono::milliseconds(5));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(srvCh->GetStatsSnapshot().RxPackets, 1U);

    srvCh->SetReadHeadroom(14U);
    Packet rx(Packet::kCapacity, 14U);
    EXPECT_FALSE(co_await srvCh->Read(rx, cancel));
    EXPECT_GE(rx.FrontSpace(), 14U);
    EXPECT_EQ(rx.DataSize(), 32U);
    EXPECT_EQ(rx.Data()[0], static_cast<uint8_t>(0x5AU));

    EXPECT_FALSE(co_await client->Stop());
    EXPECT_FALSE(co_await server->Stop());
    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}


TEST(FakeTcpTest, CarrierReadBatchCoalescesSackAcksAndChannelBatchRoundTrips) {
  class BatchCarrier final : public Endpoint {
  public:
    explicit BatchCarrier(std::string name) : _Name(std::move(name)) {}
    [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await _PipelineUsageCounter.WaitPipeline();
      co_return ErrorCode{};
    }
    void EnqueueBatch(std::vector<std::vector<uint8_t>> pkts) {
      for (auto& raw : pkts) {
        Packet p(raw.size());
        std::ranges::copy(raw, p.Data().begin());
        _InQueue.push_back(std::move(p));
      }
      if (_Waiter) {
        auto w = std::exchange(_Waiter, nullptr);
        w->Fire();
      }
    }
    auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      std::size_t n = 0;
      std::array<Packet, 1> one{Packet{}};
      auto err = co_await ReadBatch(one, n, cancel);
      if (!err && n == 1U) {
        packet = std::move(one[0]);
      }
      co_return err;
    }
    auto ReadBatch(std::span<Packet> packets, std::size_t& packetsRead, Cancel& cancel)
        -> Omni::Fiber::Coroutine<ErrorCode> override {
      packetsRead = 0;
      while (_InQueue.empty()) {
        if (cancel.IsTriggered() || !_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
          co_return Error(AppErrorCategory::kEndOfStream);
        }
        auto w = std::make_shared<Omni::Fiber::Event<void>>();
        _Waiter = w;
        (void)co_await Omni::Fiber::Select(
            Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), []() -> void {}),
            Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), []() -> void {}),
            Omni::Fiber::SelectPair(*w, []() -> void {}));
        if (_Waiter == w) {
          _Waiter.reset();
        }
      }
      while (packetsRead < packets.size() && !_InQueue.empty()) {
        packets[packetsRead] = std::move(_InQueue.front());
        _InQueue.pop_front();
        ++packetsRead;
      }
      co_return ErrorCode{};
    }
    auto Write(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      auto d = packet.Data();
      OutWire.emplace_back(d.begin(), d.end());
      co_return ErrorCode{};
    }
    std::vector<std::vector<uint8_t>> OutWire;

  private:
    std::string _Name;
    std::deque<Packet> _InQueue;
    std::shared_ptr<Omni::Fiber::Event<void>> _Waiter;
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto srvCarrier = std::make_shared<BatchCarrier>("srv_carrier");
  FakeTcpConfig srvCfg{};
  srvCfg.LocalIp = "198.51.100.1";
  srvCfg.LocalPort = 8449;
  FakeTcpConfig cliCfg{};
  cliCfg.LocalIp = "198.51.100.2";

  auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCarrier, srvCfg);
  auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCfg);

  std::vector<std::vector<uint8_t>> c2sCaptured;
  client->SetVirtualWireSender([&](std::span<const uint8_t> raw) { c2sCaptured.emplace_back(raw.begin(), raw.end()); });

  bool passed = false;
  manager.SpawnRoot("fake_tcp_batch_coalesce", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await srvCarrier->Start());
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0x77U);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 1;
    chCfg.MaxTxMbps = 500.0;
    chCfg.MinTxMbps = 100.0;
    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetEp(boost::asio::ip::make_address_v4("198.51.100.1"), 8449);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetEp), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    auto pumpHandshake = [&]() -> Omni::Fiber::Coroutine<void> {
      if (!c2sCaptured.empty()) {
        srvCarrier->EnqueueBatch(std::exchange(c2sCaptured, {}));
      }
      timer.expires_after(std::chrono::milliseconds(2));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
      auto out = std::exchange(srvCarrier->OutWire, {});
      for (const auto& pkt : out) {
        client->InjectVirtualWirePacket(pkt);
      }
    };

    for (int step = 0; step < 30 && cliCh->GetStatsSnapshot().ReadyConns < 1U; ++step) {
      co_await pumpHandshake();
    }
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 1U);
    srvCarrier->OutWire.clear();
    c2sCaptured.clear();

    Cancel cancelObj;
    constexpr std::size_t kBatchCount = 17U;
    std::vector<Packet> txBatch;
    txBatch.reserve(kBatchCount);
    for (std::size_t idx = 0; idx < kBatchCount; ++idx) {
      Packet pkt(256U);
      std::ranges::fill(pkt.Data(), static_cast<uint8_t>(idx + 1U));
      FakeTcpWire::WriteU32BE(pkt.Data().first(4U), static_cast<uint32_t>(idx));
      txBatch.push_back(std::move(pkt));
    }
    std::size_t written = 0;
    EXPECT_FALSE(co_await cliCh->WriteBatch(txBatch, written, cancelObj));
    EXPECT_EQ(written, kBatchCount);

    std::vector<std::vector<uint8_t>> oooSegs;
    for (const auto& raw : c2sCaptured) {
      FakeTcpWire::ParsedTcpPacket parsed{};
      if (FakeTcpWire::ParseIpv4TcpPacket(raw, parsed, true) && !parsed.Payload.empty()) {
        oooSegs.push_back(raw);
      }
    }
    EXPECT_EQ(oooSegs.size(), kBatchCount);
    if (oooSegs.size() == kBatchCount) {
      oooSegs.erase(oooSegs.begin());
    }
    const uint64_t sackAcksBefore = srvCh->GetStatsSnapshot().SackAcksSent;
    srvCarrier->OutWire.clear();
    srvCarrier->EnqueueBatch(std::move(oooSegs));

    for (int step = 0; step < 10 && srvCh->GetStatsSnapshot().RxPackets < kBatchCount - 1U; ++step) {
      timer.expires_after(std::chrono::milliseconds(2));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    EXPECT_EQ(srvCh->GetStatsSnapshot().RxPackets, kBatchCount - 1U);
    EXPECT_EQ(srvCh->GetStatsSnapshot().SackAcksSent - sackAcksBefore, 1U);

    std::vector<Packet> rxBatch(kBatchCount);
    std::size_t rxCount = 0;
    EXPECT_FALSE(co_await srvCh->ReadBatch(rxBatch, rxCount, cancelObj));
    EXPECT_EQ(rxCount, kBatchCount - 1U);
    for (std::size_t idx = 0; idx < rxCount; ++idx) {
      EXPECT_EQ(rxBatch[idx].DataSize(), 256U);
      EXPECT_EQ(FakeTcpWire::ReadU32BE(rxBatch[idx].Data().first(4U)), static_cast<uint32_t>(idx + 1U));
    }

    co_await client->Stop();
    co_await server->Stop();
    co_await srvCarrier->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}


TEST(FakeTcpTest, ChannelReadBatchPreservesCallerAndBumpedHeadroom) {
  class CaptureCarrier final : public Endpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "cap_rb_hr"; }
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await _PipelineUsageCounter.WaitPipeline();
      co_return ErrorCode{};
    }
    auto Read(Packet& /*pkt*/, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await cancel.GetFiberCancelEvent();
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto Write(Packet& /*pkt*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_return ErrorCode{};
    }
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("rb_hr_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto srvCarrier = std::make_shared<CaptureCarrier>();
    FakeTcpConfig srvCfg{};
    srvCfg.LocalIp = "198.51.100.1";
    srvCfg.LocalPort = 8451;
    FakeTcpConfig cliCfg{};
    cliCfg.LocalIp = "198.51.100.2";

    auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCarrier, srvCfg);
    auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCfg);
    std::vector<std::vector<uint8_t>> c2s;
    client->SetVirtualWireSender([&](std::span<const uint8_t> raw) { c2s.emplace_back(raw.begin(), raw.end()); });
    std::vector<std::vector<uint8_t>> s2c;
    server->SetVirtualWireSender([&](std::span<const uint8_t> raw) { s2c.emplace_back(raw.begin(), raw.end()); });

    EXPECT_FALSE(co_await srvCarrier->Start());
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0x81U);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 1;
    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetEp(boost::asio::ip::make_address_v4("198.51.100.1"), 8451);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetEp), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    auto pump = [&]() -> Omni::Fiber::Coroutine<void> {
      for (const auto& p : std::exchange(c2s, {})) {
        server->InjectVirtualWirePacket(p);
      }
      for (const auto& p : std::exchange(s2c, {})) {
        client->InjectVirtualWirePacket(p);
      }
      timer.expires_after(std::chrono::milliseconds(2));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    };
    for (int i = 0; i < 30 && cliCh->GetStatsSnapshot().ReadyConns < 1U; ++i) {
      co_await pump();
    }
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 1U);

    Cancel cancel;
    Packet p1(32U);
    std::ranges::fill(p1.Data(), static_cast<uint8_t>(0xA1U));
    Packet p2(32U);
    std::ranges::fill(p2.Data(), static_cast<uint8_t>(0xB2U));
    EXPECT_FALSE(co_await cliCh->Write(p1, cancel));
    EXPECT_FALSE(co_await cliCh->Write(p2, cancel));
    for (int i = 0; i < 10 && srvCh->GetStatsSnapshot().RxPackets < 2U; ++i) {
      co_await pump();
    }
    EXPECT_EQ(srvCh->GetStatsSnapshot().RxPackets, 2U);

    // Bump headroom AFTER packets are pre-buffered in _RxQueue.
    srvCh->SetReadHeadroom(14U);
    std::vector<Packet> rxBatch;
    rxBatch.emplace_back(Packet::kCapacity, 20U);
    rxBatch.emplace_back(Packet::kCapacity, 0U);
    std::size_t nRead = 0;
    EXPECT_FALSE(co_await srvCh->ReadBatch(rxBatch, nRead, cancel));
    EXPECT_EQ(nRead, 2U);
    EXPECT_GE(rxBatch[0].FrontSpace(), 20U);
    EXPECT_GE(rxBatch[1].FrontSpace(), 14U);
    EXPECT_EQ(rxBatch[0].Data()[0], static_cast<uint8_t>(0xA1U));
    EXPECT_EQ(rxBatch[1].Data()[0], static_cast<uint8_t>(0xB2U));

    EXPECT_FALSE(co_await client->Stop());
    EXPECT_FALSE(co_await server->Stop());
    EXPECT_FALSE(co_await srvCarrier->Stop());
    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(FakeTcpTest, WriteBatchDrainsReadyConnectionBeforeAqmDrop) {
  class SinkCarrier final : public Endpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "sink_aqm"; }
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await _PipelineUsageCounter.WaitPipeline();
      co_return ErrorCode{};
    }
    auto Read(Packet& /*pkt*/, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await cancel.GetFiberCancelEvent();
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto Write(Packet& /*pkt*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_return ErrorCode{};
    }
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("wb_aqm_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto srvCarrier = std::make_shared<SinkCarrier>();
    FakeTcpConfig srvCfg{};
    srvCfg.LocalIp = "198.51.100.1";
    srvCfg.LocalPort = 8452;
    FakeTcpConfig cliCfg{};
    cliCfg.LocalIp = "198.51.100.2";

    auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCarrier, srvCfg);
    auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCfg);
    std::vector<std::vector<uint8_t>> c2s;
    std::vector<std::vector<uint8_t>> s2c;
    client->SetVirtualWireSender([&](std::span<const uint8_t> raw) { c2s.emplace_back(raw.begin(), raw.end()); });
    server->SetVirtualWireSender([&](std::span<const uint8_t> raw) { s2c.emplace_back(raw.begin(), raw.end()); });

    EXPECT_FALSE(co_await srvCarrier->Start());
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0x93U);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 1;
    chCfg.MaxTxMbps = 1000.0;
    chCfg.MinTxMbps = 500.0;
    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetEp(boost::asio::ip::make_address_v4("198.51.100.1"), 8452);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetEp), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    for (int i = 0; i < 30 && cliCh->GetStatsSnapshot().ReadyConns < 1U; ++i) {
      for (const auto& p : std::exchange(c2s, {})) {
        server->InjectVirtualWirePacket(p);
      }
      for (const auto& p : std::exchange(s2c, {})) {
        client->InjectVirtualWirePacket(p);
      }
      timer.expires_after(std::chrono::milliseconds(2));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 1U);

    // Push a large batch exceeding kMaxUdpTxQueuePkts (256) in one WriteBatch call.
    // With drain-before-AQM-drop, the ready connection drains mid-batch instead of dropping everything >= qCap.
    constexpr std::size_t kLargeBatch = 300U;
    std::vector<Packet> txBatch;
    txBatch.reserve(kLargeBatch);
    for (std::size_t i = 0; i < kLargeBatch; ++i) {
      Packet pkt(28U);
      auto d = pkt.Data();
      d[0] = 0x45U;
      d[3] = 28U;
      d[9] = 17U;
      d[12] = 10U;
      d[13] = 1U;
      d[14] = 1U;
      d[15] = 2U;
      d[16] = 10U;
      d[17] = 1U;
      d[18] = 1U;
      d[19] = 1U;
      d[20] = static_cast<uint8_t>((i >> 8) & 0xFFU);
      d[21] = static_cast<uint8_t>(i & 0xFFU);
      txBatch.push_back(std::move(pkt));
    }
    Cancel cancel;
    std::size_t written = 0;
    EXPECT_FALSE(co_await cliCh->WriteBatch(txBatch, written, cancel));
    EXPECT_EQ(written, kLargeBatch);
    // Verify packets actually drained into TX path (no premature mass AQM drop before draining).
    EXPECT_GT(cliCh->GetStatsSnapshot().TxPackets, 0U);
    EXPECT_LT(cliCh->GetStatsSnapshot().AqmDrops, kLargeBatch - 256U);

    EXPECT_FALSE(co_await client->Stop());
    EXPECT_FALSE(co_await server->Stop());
    EXPECT_FALSE(co_await srvCarrier->Stop());
    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

} // namespace

auto main(int argc, char* argv[]) -> int {
  if (std::getenv("OMNI_TIMETRAVEL_IS_CHILD") != nullptr) {
    std::cout << "[Child] Running Google Test suite..." << std::endl;
    testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
  }

  std::cout << "[Parent] Starting orchestrator..." << std::endl;
  Omni::TimeTravel::Orchestrator orchestrator;
  const int status = orchestrator.Run(argv);
  std::cout << "[Parent] Orchestrator completed. Child status: " << status << std::endl;
  return status;
}
