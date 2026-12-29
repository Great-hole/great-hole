#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointNode.hpp"
#include "EndpointTcpPool.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "ErrorCode.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "MultiConnScheduler.hpp"
#include "Packet.hpp"
#include "PipelineGraph.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "TimeTravel.hpp"
#include "TransportAuth.hpp"

namespace {

using namespace gh;
using boost::asio::ip::tcp;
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

auto MakeIpv4Packet(uint32_t srcIp, uint32_t dstIp, uint16_t srcPort, uint16_t dstPort, uint8_t proto, uint32_t seqTag,
                    std::size_t totalLen) -> Packet {
  const std::size_t clampedLen = std::max<std::size_t>(totalLen, 28U);
  Packet pkt(clampedLen);
  auto buf = pkt.Data();
  std::ranges::fill(buf, 0U);
  buf[0] = 0x45U; // IPv4, IHL=20
  buf[2] = static_cast<uint8_t>((clampedLen >> 8U) & 0xFFU);
  buf[3] = static_cast<uint8_t>(clampedLen & 0xFFU);
  buf[8] = 64U;
  buf[9] = proto;
  TcpPoolProto::WriteU16BE(buf.subspan(12U, 2U), static_cast<uint16_t>((srcIp >> 16U) & 0xFFFFU));
  TcpPoolProto::WriteU16BE(buf.subspan(14U, 2U), static_cast<uint16_t>(srcIp & 0xFFFFU));
  TcpPoolProto::WriteU16BE(buf.subspan(16U, 2U), static_cast<uint16_t>((dstIp >> 16U) & 0xFFFFU));
  TcpPoolProto::WriteU16BE(buf.subspan(18U, 2U), static_cast<uint16_t>(dstIp & 0xFFFFU));
  TcpPoolProto::WriteU16BE(buf.subspan(20U, 2U), srcPort);
  TcpPoolProto::WriteU16BE(buf.subspan(22U, 2U), dstPort);
  buf[24] = static_cast<uint8_t>((seqTag >> 24U) & 0xFFU);
  buf[25] = static_cast<uint8_t>((seqTag >> 16U) & 0xFFU);
  buf[26] = static_cast<uint8_t>((seqTag >> 8U) & 0xFFU);
  buf[27] = static_cast<uint8_t>(seqTag & 0xFFU);
  for (std::size_t idx = 28U; idx < clampedLen; ++idx) {
    buf[idx] = static_cast<uint8_t>((idx * 31U) + seqTag);
  }
  return pkt;
}

TEST(TransportAuthAndClassifierTest, RfcSha256HmacReplayAndExactIpLengthValidation) {
  // RFC 6234 SHA-256("abc")
  const std::array<uint8_t, 3> abc = {'a', 'b', 'c'};
  const auto digest = Sha256(abc);
  EXPECT_EQ(digest[0], 0xbaU);
  EXPECT_EQ(digest[1], 0x78U);
  EXPECT_EQ(digest[2], 0x16U);
  EXPECT_EQ(digest[3], 0xbfU);
  EXPECT_EQ(digest[31], 0xadU);

  // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
  const auto key = TcpPoolProto::AsBytes("Jefe");
  const auto msg1 = TcpPoolProto::AsBytes("what do ya ");
  const auto msg2 = TcpPoolProto::AsBytes("want for nothing?");
  const auto mac = HmacSha256(key, {msg1, msg2});
  EXPECT_EQ(mac[0], 0x5bU);
  EXPECT_EQ(mac[1], 0xdcU);
  EXPECT_EQ(mac[2], 0xc1U);
  EXPECT_EQ(mac[3], 0x46U);
  EXPECT_EQ(mac[31], 0x43U);
  EXPECT_TRUE(ConstantTimeEqual32(mac, mac));

  ReplayWindow replay;
  std::array<uint8_t, kTransportNonceSize> nonce{};
  nonce[0] = 0x42U;
  EXPECT_TRUE(replay.CheckAndRecord(nonce, 1000ULL, 300U));
  EXPECT_FALSE(replay.CheckAndRecord(nonce, 1100ULL, 300U));
  EXPECT_TRUE(replay.CheckAndRecord(nonce, 1400ULL, 300U)); // expired outside window

  // Exact IP length validation prevents FEC frames starting with 0x4x / 0x6x from posing as IP
  auto validIp = MakeIpv4Packet(0x0A000001U, 0x08080808U, 12345U, 443U, 6U, 1U, 120U);
  const auto ipClass = ClassifyTunnelPacket(validIp.Data());
  EXPECT_TRUE(ipClass.IsValidIp);
  EXPECT_EQ(ipClass.L4Proto, 6U);
  EXPECT_TRUE(ipClass.IsPriority);

  std::vector<uint8_t> fakeFecFrame(200, 0x45U); // leading nibble 4, but tot_len != 200
  const auto nonIpClass = ClassifyTunnelPacket(fakeFecFrame);
  EXPECT_FALSE(nonIpClass.IsValidIp);

  NonIpBurstStriper striper(4U);
  EXPECT_EQ(striper.NextSlotIndex(3U), 0U);
  EXPECT_EQ(striper.NextSlotIndex(3U), 0U);
  EXPECT_EQ(striper.NextSlotIndex(3U), 0U);
  EXPECT_EQ(striper.NextSlotIndex(3U), 0U);
  EXPECT_EQ(striper.NextSlotIndex(3U), 1U);
}

TEST(TcpPoolTest, MultiConnectionBidirectionalPipelineGraphAndCoalescing) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  TcpPoolConfig poolCfg{};
  auto server = std::make_shared<TcpPool>(ioCtx.get_executor(),
                                          tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);
  auto client = std::make_shared<TcpPool>(ioCtx.get_executor(), poolCfg);

  bool passed = false;
  manager.SpawnRoot("tcp_pool_e2e", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0xA5U);
    TcpPoolChannelConfig chCfg{};
    chCfg.Conns = 4;

    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetUdp(server->LocalEndpoint().address(), server->LocalEndpoint().port());
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetUdp), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    for (int retry = 0; retry < 50 && cliCh->GetStatsSnapshot().ReadyConns < 4U; ++retry) {
      timer.expires_after(std::chrono::milliseconds(10));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 4U);

    // Wire server channel into PipelineGraph echo node back to client!
    auto srvNode = std::make_shared<EndpointNode>(srvCh, "srv_tcp_pool");
    auto graph = std::make_shared<PipelineGraph>("tcp_pool_echo_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(srvNode, srvNode->GetOutputSink()));

    Cancel cancelObj;
    constexpr uint32_t kTotal = 120;
    for (uint32_t idx = 0; idx < kTotal; ++idx) {
      Packet pkt = MakeIpv4Packet(0x0A000001U + (idx % 8U), 0x08080808U, static_cast<uint16_t>(10000U + (idx % 8U)),
                                  443U, 6U, idx, 512U);
      EXPECT_FALSE(co_await cliCh->Write(pkt, cancelObj));
    }

    uint32_t echoed = 0;
    while (echoed < kTotal) {
      Packet rxPkt;
      auto err = co_await cliCh->Read(rxPkt, cancelObj);
      EXPECT_FALSE(err);
      if (err) {
        break;
      }
      EXPECT_EQ(rxPkt.DataSize(), 512U);
      ++echoed;
    }
    EXPECT_EQ(echoed, kTotal);
    EXPECT_LT(cliCh->GetStatsSnapshot().TxRecords, kTotal); // Coalesced super-records!

    co_await graph->Stop();
    co_await client->Stop();
    co_await server->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(TcpPoolTest, InvalidProbeTriggersAuthFailureAndTarpitTimeoutViaTimeTravel) {
  boost::asio::io_context ioCtx;
  AsioWarpListener warpListener(ioCtx);
  Omni::TimeTravel::Client timeClient;
  timeClient.RegisterListener(warpListener);

  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  TcpPoolConfig poolCfg{};
  poolCfg.TarpitMinMs = 4000;
  poolCfg.TarpitMaxMs = 5000;
  auto server = std::make_shared<TcpPool>(ioCtx.get_executor(),
                                          tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);

  bool passed = false;
  manager.SpawnRoot("tcp_pool_tarpit", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());

    std::vector<uint8_t> psk(32, 0x77U);
    (void)co_await server->CreateChannel(psk);

    // Connect a raw unauthorized probe socket and send HTTP garbage
    tcp::socket probe(ioCtx);
    auto [connEc] = co_await probe.async_connect(server->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(connEc);

    const auto garbage = TcpPoolProto::AsBytes("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    (void)co_await probe.async_write_some(boost::asio::buffer(garbage.data(), garbage.size()),
                                          Omni::Fiber::AsioUseFiber);

    boost::asio::steady_timer yieldTimer(ioCtx);
    yieldTimer.expires_after(std::chrono::milliseconds(10));
    (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);

    EXPECT_EQ(server->AuthFailures(), 1U);
    EXPECT_EQ(server->TarpitActivations(), 1U);

    // Fast-forward 6 seconds virtual time so tarpit timer closes the probe socket cleanly in 0ms wall time!
    timeClient.FastForward(std::chrono::seconds(6));
    yieldTimer.expires_at(std::chrono::steady_clock::time_point::min());
    (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);

    std::array<uint8_t, 64> rxBuf{};
    auto [eofEc, gotBytes] = co_await probe.async_read_some(boost::asio::buffer(rxBuf), Omni::Fiber::AsioUseFiber);
    EXPECT_TRUE(eofEc || gotBytes == 0U);

    probe.close();
    co_await server->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(TcpPoolTest, HighThroughputEagainDrainStressUnderSmallSocketBuffers) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  TcpPoolConfig poolCfg{};
  auto server = std::make_shared<TcpPool>(ioCtx.get_executor(),
                                          tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);
  auto client = std::make_shared<TcpPool>(ioCtx.get_executor(), poolCfg);

  bool passed = false;
  manager.SpawnRoot("tcp_pool_stress", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0xCCU);
    TcpPoolChannelConfig tinyCfg{};
    tinyCfg.Conns = 4;
    tinyCfg.SendBuf = 32768;
    tinyCfg.TcpMaxUnsent = 16 * 1024 * 1024;

    auto srvCh = co_await server->CreateChannel(psk, tinyCfg);
    const udp::endpoint targetUdp(server->LocalEndpoint().address(), server->LocalEndpoint().port());
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetUdp), tinyCfg);

    boost::asio::steady_timer waitTimer(ioCtx);
    for (int retry = 0; retry < 50 && cliCh->GetStatsSnapshot().ReadyConns < 4U; ++retry) {
      waitTimer.expires_after(std::chrono::milliseconds(10));
      (void)co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 4U);

    Cancel cancelObj;
    constexpr uint32_t kTotal = 3000;
    uint32_t rxCount = 0;

    auto srvReader = current.Spawn("srvReader", [&]() -> Omni::Fiber::Coroutine<void> {
      boost::asio::steady_timer stallTimer(ioCtx);
      for (;;) {
        Packet rxPkt;
        auto err = co_await srvCh->Read(rxPkt, cancelObj);
        if (err) {
          break;
        }
        EXPECT_EQ(rxPkt.DataSize(), 1340U);
        ++rxCount;
        if ((rxCount % 500U) == 0U) {
          stallTimer.expires_after(std::chrono::milliseconds(2));
          (void)co_await stallTimer.async_wait(Omni::Fiber::AsioUseFiber);
        }
        if (rxCount >= kTotal) {
          break;
        }
      }
    });

    auto cliWriter = current.Spawn("cliWriter", [&]() -> Omni::Fiber::Coroutine<void> {
      boost::asio::steady_timer paceTimer(ioCtx);
      for (uint32_t idx = 0; idx < kTotal; ++idx) {
        Packet pkt = MakeIpv4Packet(0x0A000100U + (idx % 16U), 0x08080808U, static_cast<uint16_t>(20000U + (idx % 16U)),
                                    443U, 6U, idx, 1340U);
        EXPECT_FALSE(co_await cliCh->Write(pkt, cancelObj));
        if ((idx % 150U) == 149U) {
          paceTimer.expires_after(std::chrono::milliseconds(1));
          (void)co_await paceTimer.async_wait(Omni::Fiber::AsioUseFiber);
        }
      }
    });

    co_await current.Join(cliWriter);

    for (int step = 0;
         step < 100 && (srvCh->GetStatsSnapshot().RxPackets + cliCh->GetStatsSnapshot().AqmDropsTcp) < kTotal; ++step) {
      waitTimer.expires_after(std::chrono::milliseconds(10));
      (void)co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    cancelObj.Trigger();
    co_await current.Join(srvReader);

    const auto cliSt = cliCh->GetStatsSnapshot();
    const auto srvSt = srvCh->GetStatsSnapshot();
    EXPECT_EQ(cliSt.ReadyConns, 4U);
    EXPECT_EQ(cliSt.Reconnects, 0U);
    EXPECT_EQ(srvSt.RxPackets + cliSt.AqmDropsTcp, kTotal);
    EXPECT_GT(srvSt.RxPackets, 1000U);

    co_await client->Stop();
    co_await server->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(TcpPoolTest, ReadPreservesCallerAndBumpedHeadroomForPreBufferedRxPacket) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  TcpPoolConfig poolCfg{};
  auto server = std::make_shared<TcpPool>(ioCtx.get_executor(),
                                          tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);
  auto client = std::make_shared<TcpPool>(ioCtx.get_executor(), poolCfg);
  bool passed = false;

  manager.SpawnRoot("tcp_pool_rx_hr", [&]() -> Omni::Fiber::Coroutine<void> {
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());
    std::vector<uint8_t> psk(32, 0xABU);
    TcpPoolChannelConfig chCfg{};
    chCfg.Conns = 1;
    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetUdp(server->LocalEndpoint().address(), server->LocalEndpoint().port());
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetUdp), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    for (int i = 0; i < 50 && cliCh->GetStatsSnapshot().ReadyConns < 1U; ++i) {
      timer.expires_after(std::chrono::milliseconds(10));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 1U);

    Cancel cancel;
    Packet tx(16);
    std::ranges::fill(tx.Data(), static_cast<uint8_t>(0x3CU));
    EXPECT_FALSE(co_await cliCh->Write(tx, cancel));
    for (int i = 0; i < 50 && srvCh->GetStatsSnapshot().RxPackets < 1U; ++i) {
      timer.expires_after(std::chrono::milliseconds(5));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(srvCh->GetStatsSnapshot().RxPackets, 1U);

    // Bump headroom AFTER packet was queued with offset 0.
    srvCh->SetReadHeadroom(14U);
    Packet rx(Packet::kCapacity, 14U);
    EXPECT_FALSE(co_await srvCh->Read(rx, cancel));
    EXPECT_GE(rx.FrontSpace(), 14U);
    EXPECT_EQ(rx.DataSize(), 16U);
    EXPECT_EQ(rx.Data()[0], static_cast<uint8_t>(0x3CU));

    EXPECT_FALSE(co_await client->Stop());
    EXPECT_FALSE(co_await server->Stop());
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
