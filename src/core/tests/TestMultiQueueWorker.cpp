#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointNode.hpp"
#include "EndpointUdp.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "MultiQueueWorker.hpp"
#include "Packet.hpp"
#include "PipelineGraph.hpp"
#include "ResolverStaticEndpoint.hpp"

#ifndef _WIN32
#include "EndpointTun.hpp"
#endif

namespace {

using namespace gh;
using boost::asio::ip::udp;

TEST(MultiQueueWorkerTest, SubkeyDerivationDeterminismAndDomainSeparation) {
  const std::array<uint8_t, 16> master = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  const auto keyW1A = DeriveWorkerSubkey(master, 1U, 16U);
  const auto keyW1B = DeriveWorkerSubkey(master, 1U, 16U);
  const auto keyW2 = DeriveWorkerSubkey(master, 2U, 16U);
  const auto key32 = DeriveWorkerSubkey(master, 1U, 32U);

  EXPECT_EQ(keyW1A, keyW1B);
  EXPECT_NE(keyW1A, keyW2);
  EXPECT_EQ(key32.size(), 32U);
  EXPECT_GE(ResolveMultiQueueWorkerCount(0U), 1U);
  EXPECT_EQ(ResolveMultiQueueWorkerCount(4U), 4U);
}

#ifndef _WIN32
TEST(MultiQueueWorkerTest, TunMultiQueueOptionAccessor) {
  boost::asio::io_context ioCtx;
  Tun::Options opts{};
  opts.MultiQueue = true;
  opts.SendBufferBytes = 4 * 1024 * 1024;
  Tun tun(ioCtx.get_executor(), "tun_mq_unit", opts);
  EXPECT_TRUE(tun.IsMultiQueue());
  EXPECT_EQ(tun.GetSendBufferBytes(), 4 * 1024 * 1024);
}
#endif

TEST(MultiQueueWorkerTest, FourWorkersShareNothingParallelPipelineGraphsAndReusePort) {
  // Probe an available UDP port first, then close so 4 share-nothing workers can bind it via SO_REUSEPORT
  uint16_t sharedPort = 0;
  {
    boost::asio::io_context probeIo;
    udp::socket probeSock(probeIo, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    sharedPort = probeSock.local_endpoint().port();
  }
  ASSERT_GT(sharedPort, 0U);

  constexpr uint32_t kWorkers = 4;
  constexpr uint32_t kPktsPerWorker = 32;
  std::atomic<uint32_t> totalReceived{0};
  std::atomic<uint32_t> readyServers{0};

  MultiQueueRunner runner(kWorkers);
  runner.Run([&](MultiQueueWorkerContext ctx) -> Omni::Fiber::Coroutine<void> {
    // 1) Verify SO_REUSEPORT allows all 4 share-nothing worker threads to bind sharedPort simultaneously
    auto sharedRx =
        std::make_shared<Udp>(ctx.Executor, udp::endpoint(boost::asio::ip::address_v6::loopback(), sharedPort));
    sharedRx->SetReusePort(true);
    EXPECT_FALSE(co_await sharedRx->Start());

    // 2) Run a dedicated share-nothing UdpDynMux + PipelineGraph echo pair per worker queue
    const std::array<uint8_t, 16> masterPsk = {9, 9, 9, 9, 8, 8, 8, 8, 7, 7, 7, 7, 6, 6, 6, 6};
    const auto subVec = DeriveWorkerSubkey(masterPsk, ctx.WorkerId, 16U);
    UdpDynMux::PskType workerPsk{};
    std::ranges::copy(subVec, workerPsk.begin());

    UdpDynMux::NoopChannelNotification noopNotif;
    auto srvMux =
        std::make_shared<UdpDynMux>(ctx.Executor, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), noopNotif);
    auto cliMux =
        std::make_shared<UdpDynMux>(ctx.Executor, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), noopNotif);
    EXPECT_FALSE(co_await srvMux->Start());
    EXPECT_FALSE(co_await cliMux->Start());

    readyServers.fetch_add(1U, std::memory_order_release);
    boost::asio::steady_timer timer(ctx.Executor);
    while (readyServers.load(std::memory_order_acquire) < kWorkers) {
      timer.expires_after(std::chrono::milliseconds(2));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    UdpDynMux::ChannelNotificationTarget srvTarget;
    UdpDynMux::ChannelNotificationTarget cliTarget;
    auto srvCh = co_await srvMux->CreateChannel(workerPsk, srvTarget);
    auto cliCh = co_await cliMux->CreateChannel(workerPsk, cliTarget,
                                                std::make_shared<ResolverStaticEndpoint>(srvMux->LocalEndpoint()));

    auto srvNode = std::make_shared<EndpointNode>(srvCh, "mq_srv");
    auto graph = std::make_shared<PipelineGraph>("mq_echo_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(srvNode, srvNode->GetOutputSink()));

    // Wait for UdpDynMux channel handshake
    for (int step = 0; step < 80 && cliCh->GetChannelState() != UdpDynMux::Channel::State::kRunning; ++step) {
      Packet probe(16);
      (void)co_await cliCh->Write(probe, ctx.StopApplication);
      timer.expires_after(std::chrono::milliseconds(5));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(cliCh->GetChannelState(), UdpDynMux::Channel::State::kRunning);

    for (uint32_t idx = 0; idx < kPktsPerWorker; ++idx) {
      Packet pkt(128);
      std::ranges::fill(pkt.Data(), static_cast<uint8_t>(ctx.WorkerId));
      EXPECT_FALSE(co_await cliCh->Write(pkt, ctx.StopApplication));
    }

    uint32_t got = 0;
    while (got < kPktsPerWorker) {
      Packet rxPkt;
      const ErrorCode err = co_await cliCh->Read(rxPkt, ctx.StopApplication);
      EXPECT_FALSE(err);
      if (err) {
        break;
      }
      if (rxPkt.DataSize() == 128U && rxPkt.Data()[0] == static_cast<uint8_t>(ctx.WorkerId)) {
        ++got;
      }
    }
    totalReceived.fetch_add(got, std::memory_order_relaxed);

    co_await graph->Stop();
    co_await cliMux->Stop();
    co_await srvMux->Stop();
    co_await sharedRx->Stop();
  });

  EXPECT_EQ(totalReceived.load(), kWorkers * kPktsPerWorker);
}

TEST(MultiQueueWorkerTest, RequestStopAllWakesAndJoinsBlockedWorkersCleanly) {
  MultiQueueRunner runner(3U);
  std::atomic<uint32_t> entered{0};
  std::atomic<uint32_t> exited{0};

  std::thread stopper([&]() {
    while (entered.load(std::memory_order_acquire) < 3U) {
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    runner.RequestStopAll();
  });

  runner.Run([&](MultiQueueWorkerContext ctx) -> Omni::Fiber::Coroutine<void> {
    entered.fetch_add(1U, std::memory_order_release);
    co_await ctx.StopApplication.GetFiberCancelEvent();
    exited.fetch_add(1U, std::memory_order_release);
  });

  stopper.join();
  EXPECT_EQ(exited.load(), 3U);
}

} // namespace
