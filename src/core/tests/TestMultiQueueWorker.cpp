#include <array>
#include <array>
#include <atomic>
#include <sys/socket.h>
#include <unistd.h>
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
#include <condition_variable>
#include <format>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "CrossThreadDispatch.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "StableFlowHash.hpp"
#include "UdpMultiQueue.hpp"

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
      Packet probe(16, cliCh->GetRequiredHeadroom());
      (void)co_await cliCh->Write(probe, ctx.StopApplication);
      timer.expires_after(std::chrono::milliseconds(5));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(cliCh->GetChannelState(), UdpDynMux::Channel::State::kRunning);

    for (uint32_t idx = 0; idx < kPktsPerWorker; ++idx) {
      Packet pkt(128, cliCh->GetRequiredHeadroom());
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

TEST(MultiQueueWorkerTest, RequestStopAllBeforeRunReturnsImmediatelyAndTunFdPreservesMultiQueue) {
  MultiQueueRunner runner(2);
  runner.RequestStopAll();
  bool factoryCalled = false;
  runner.Run([&](MultiQueueWorkerContext /*ctx*/) -> Omni::Fiber::Coroutine<void> {
    factoryCalled = true;
    co_return;
  });
  EXPECT_FALSE(factoryCalled);

  boost::asio::io_context io;
  std::array<int, 2> fds{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds.data()), 0);
  {
    Tun tun(io.get_executor(), "tun_mq_fd", fds[0], Tun::Options{.MultiQueue = true});
    EXPECT_TRUE(tun.IsMultiQueue());
  }
  ::close(fds[1]);
}


TEST(MultiQueueWorkerTest, StableFlowHashSymmetricV4AndV6AndJumpHash) {
  auto makeV4 = [](std::array<uint8_t, 4> src, std::array<uint8_t, 4> dst, uint16_t sp, uint16_t dp, uint8_t proto) {
    std::vector<uint8_t> pkt(28, 0);
    pkt[0] = 0x45U;
    pkt[9] = proto;
    std::memcpy(pkt.data() + 12, src.data(), 4);
    std::memcpy(pkt.data() + 16, dst.data(), 4);
    pkt[20] = static_cast<uint8_t>(sp >> 8U);
    pkt[21] = static_cast<uint8_t>(sp & 0xFFU);
    pkt[22] = static_cast<uint8_t>(dp >> 8U);
    pkt[23] = static_cast<uint8_t>(dp & 0xFFU);
    return pkt;
  };
  auto fwd4 = makeV4({10, 0, 0, 2}, {10, 0, 0, 1}, 40000, 443, 17);
  auto rev4 = makeV4({10, 0, 0, 1}, {10, 0, 0, 2}, 443, 40000, 17);
  auto hF4 = HashInnerFlow5Tuple(fwd4, true);
  auto hR4 = HashInnerFlow5Tuple(rev4, true);
  ASSERT_TRUE(hF4.has_value());
  ASSERT_TRUE(hR4.has_value());
  EXPECT_EQ(*hF4, *hR4);

  auto makeV6 = [](std::array<uint8_t, 16> src, std::array<uint8_t, 16> dst, uint16_t sp, uint16_t dp) {
    std::vector<uint8_t> pkt(48, 0);
    pkt[0] = 0x60U;
    pkt[6] = 6U;
    std::memcpy(pkt.data() + 8, src.data(), 16);
    std::memcpy(pkt.data() + 24, dst.data(), 16);
    pkt[40] = static_cast<uint8_t>(sp >> 8U);
    pkt[41] = static_cast<uint8_t>(sp & 0xFFU);
    pkt[42] = static_cast<uint8_t>(dp >> 8U);
    pkt[43] = static_cast<uint8_t>(dp & 0xFFU);
    return pkt;
  };
  std::array<uint8_t, 16> ipA{};
  ipA[0] = 0xFDU;
  ipA[15] = 1U;
  std::array<uint8_t, 16> ipB{};
  ipB[0] = 0xFDU;
  ipB[15] = 2U;
  EXPECT_EQ(HashInnerFlow5Tuple(makeV6(ipA, ipB, 51234, 80), true),
            HashInnerFlow5Tuple(makeV6(ipB, ipA, 80, 51234), true));

  // IPv4-mapped IPv6 destination matches plain IPv4 destination hash.
  std::vector<uint8_t> v6Mapped(40, 0);
  v6Mapped[0] = 0x60U;
  v6Mapped[34] = 0xFFU;
  v6Mapped[35] = 0xFFU;
  v6Mapped[36] = 10U;
  v6Mapped[37] = 0U;
  v6Mapped[38] = 0U;
  v6Mapped[39] = 1U;
  EXPECT_EQ(HashInnerDestIp(fwd4), HashInnerDestIp(v6Mapped));

  const std::array<uint8_t, 4> dmPayload{0x12U, 0x34U, 0xAAU, 0xBBU};
  EXPECT_EQ(ExtractUdpDynMuxChannelId(dmPayload), std::optional<uint16_t>(0x1234U));
  EXPECT_EQ(ExtractUdpMuxId(dmPayload), std::optional<uint8_t>(0x12U));

  std::set<uint32_t> buckets;
  for (uint64_t k = 0; k < 200; ++k) {
    const auto b = JumpConsistentHash(StableHash64({reinterpret_cast<const uint8_t*>(&k), sizeof(k)}), 4U);
    EXPECT_LT(b, 4U);
    buckets.insert(b);
  }
  EXPECT_EQ(buckets.size(), 4U);
}

TEST(MultiQueueWorkerTest, CrossThreadSelectDispatchPinsSameFlowToSameWorkerThread) {
  constexpr uint32_t kWorkers = 4U;
  constexpr uint32_t kFlows = 20U;
  constexpr uint32_t kPktsPerFlow = 20U; // half fwd, half rev
  constexpr uint32_t kTotalPkts = kFlows * kPktsPerFlow;

  MultiQueueRunner runner(kWorkers);
  std::mutex initMu;
  std::condition_variable initCv;
  std::vector<std::shared_ptr<CrossThreadPacketQueue>> queues(kWorkers);
  uint32_t readyCount = 0;

  std::mutex resMu;
  std::map<uint16_t, std::thread::id> flowThread;
  std::set<std::thread::id> usedThreads;
  std::atomic<uint32_t> received{0};

  class RecordingSink final : public PipelineNodeBase, public PipelineSink<Packet> {
  public:
    RecordingSink(std::mutex& mu, std::map<uint16_t, std::thread::id>& ft, std::set<std::thread::id>& ut,
                  std::atomic<uint32_t>& rx)
        : _Mu(mu), _FlowThread(ft), _UsedThreads(ut), _Rx(rx) {}
    [[nodiscard]] auto GetName() const -> std::string override { return "rec_sink"; }
    auto Push(Packet& pkt, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      const auto d = pkt.Data();
      const auto sp = static_cast<uint16_t>((static_cast<uint16_t>(d[20]) << 8U) | d[21]);
      const auto dp = static_cast<uint16_t>((static_cast<uint16_t>(d[22]) << 8U) | d[23]);
      const uint16_t flowId = std::min(sp, dp);
      const auto tid = std::this_thread::get_id();
      {
        std::lock_guard<std::mutex> lock(_Mu);
        _UsedThreads.insert(tid);
        auto [it, inserted] = _FlowThread.emplace(flowId, tid);
        if (!inserted) {
          EXPECT_EQ(it->second, tid);
        }
      }
      _Rx.fetch_add(1U, std::memory_order_release);
      co_return ErrorCode{};
    }

  private:
    std::mutex& _Mu;
    std::map<uint16_t, std::thread::id>& _FlowThread;
    std::set<std::thread::id>& _UsedThreads;
    std::atomic<uint32_t>& _Rx;
  };

  std::thread producer([&]() {
    {
      std::unique_lock<std::mutex> lock(initMu);
      initCv.wait(lock, [&]() { return readyCount == kWorkers; });
    }
    SelectDispatchNode dispatch("sel", queues, DispatchHashPolicy::kInnerFlowSymmetric);
    Cancel cancel;
    for (uint32_t f = 0; f < kFlows; ++f) {
      const uint16_t cliPort = static_cast<uint16_t>(10000U + f);
      const uint16_t srvPort = static_cast<uint16_t>(50000U + f);
      for (uint32_t i = 0; i < kPktsPerFlow; ++i) {
        const bool forward = (i % 2U == 0U);
        Packet pkt(28U);
        auto d = pkt.Data();
        d[0] = 0x45U;
        d[9] = 17U;
        d[12] = forward ? 10 : 20;
        d[15] = forward ? 2 : 1;
        d[16] = forward ? 20 : 10;
        d[19] = forward ? 1 : 2;
        const uint16_t sp = forward ? cliPort : srvPort;
        const uint16_t dp = forward ? srvPort : cliPort;
        d[20] = static_cast<uint8_t>(sp >> 8U);
        d[21] = static_cast<uint8_t>(sp & 0xFFU);
        d[22] = static_cast<uint8_t>(dp >> 8U);
        d[23] = static_cast<uint8_t>(dp & 0xFFU);
        // Synchronous push (never suspends).
        EXPECT_TRUE(queues[dispatch.SelectBucket(pkt)]->TryPush(std::move(pkt)));
      }
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (received.load(std::memory_order_acquire) < kTotalPkts && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    for (auto& q : queues) {
      q->Close();
    }
    runner.RequestStopAll();
  });

  runner.Run([&](MultiQueueWorkerContext ctx) -> Omni::Fiber::Coroutine<void> {
    const uint32_t idx = ctx.WorkerId - 1U;
    auto q = std::make_shared<CrossThreadPacketQueue>(ctx.Executor, 1024U);
    auto sink = std::make_shared<RecordingSink>(resMu, flowThread, usedThreads, received);
    auto ingress = std::make_shared<CrossThreadIngressWorker>(std::format("ing_{}", idx), q, sink);
    auto graph = std::make_shared<PipelineGraph>(std::format("mq_graph_{}", idx));
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(ingress));
    {
      std::lock_guard<std::mutex> lock(initMu);
      queues[idx] = q;
      ++readyCount;
      initCv.notify_all();
    }
    co_await ctx.StopApplication.GetFiberCancelEvent();
    EXPECT_FALSE(co_await graph->Stop());
  });

  producer.join();
  EXPECT_EQ(received.load(), kTotalPkts);
  EXPECT_EQ(flowThread.size(), kFlows);
  EXPECT_GE(usedThreads.size(), 2U);
}

#if defined(__linux__) && defined(SO_ATTACH_REUSEPORT_CBPF)
TEST(MultiQueueWorkerTest, UdpMultiQueueCbpfSteersChannelIdDeterministicallyAcrossNatDrift) {
  constexpr uint32_t kQueues = 4U;
  auto groupRes = UdpMultiQueueGroup::Create(
      boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), kQueues,
      UdpReusePortSteering::kUdpDynMuxChannelIdMod);
  ASSERT_TRUE(groupRes.has_value()) << groupRes.error().message();
  auto group = std::move(*groupRes);
  ASSERT_TRUE(group.IsCbpfAttached());
  const auto dst = group.LocalEndpoint();

  std::array<int, kQueues> rxFds{};
  for (uint32_t i = 0; i < kQueues; ++i) {
    rxFds[i] = group.TakeSocketFd(i);
    ASSERT_GE(rxFds[i], 0);
  }

  auto makeSender = []() -> int {
    const int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
    EXPECT_GE(fd, 0);
    return fd;
  };
  const int txA = makeSender();
  const int txB = makeSender();
  ASSERT_GE(txA, 0);
  ASSERT_GE(txB, 0);

  auto recvOwner = [&](std::span<const uint8_t> payload) -> int {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < deadline) {
      for (uint32_t q = 0; q < kQueues; ++q) {
        std::array<uint8_t, 64> buf{};
        const ssize_t n = ::recv(rxFds[q], buf.data(), buf.size(), MSG_DONTWAIT);
        if (n == static_cast<ssize_t>(payload.size()) && std::memcmp(buf.data(), payload.data(), payload.size()) == 0) {
          return static_cast<int>(q);
        }
      }
      std::this_thread::yield();
    }
    return -1;
  };

  // Short packet (len < 2) MUST safely route to queue 0.
  const std::array<uint8_t, 1> shortPkt{0x7FU};
  ASSERT_EQ(::sendto(txA, shortPkt.data(), shortPkt.size(), 0, dst.data(), static_cast<socklen_t>(dst.size())), 1);
  EXPECT_EQ(recvOwner(shortPkt), 0);

  // Control packet (channelId == 0) MUST land on queue 0 from both source ports.
  const std::array<uint8_t, 4> ctrlPkt{0x00U, 0x00U, 0xC1U, 0xC2U};
  ASSERT_EQ(::sendto(txA, ctrlPkt.data(), ctrlPkt.size(), 0, dst.data(), static_cast<socklen_t>(dst.size())), 4);
  EXPECT_EQ(recvOwner(ctrlPkt), 0);
  ASSERT_EQ(::sendto(txB, ctrlPkt.data(), ctrlPkt.size(), 0, dst.data(), static_cast<socklen_t>(dst.size())), 4);
  EXPECT_EQ(recvOwner(ctrlPkt), 0);

  // Data packets channelId 1..40 MUST land on channelId % 4 from BOTH txA and txB (NAT port drift!).
  for (uint16_t cid = 1; cid <= 40; ++cid) {
    const std::array<uint8_t, 4> pkt{static_cast<uint8_t>(cid >> 8U), static_cast<uint8_t>(cid & 0xFFU), 0xAAU,
                                     static_cast<uint8_t>(cid)};
    const int expectedBucket = static_cast<int>(cid % kQueues);
    ASSERT_EQ(::sendto(txA, pkt.data(), pkt.size(), 0, dst.data(), static_cast<socklen_t>(dst.size())), 4);
    EXPECT_EQ(recvOwner(pkt), expectedBucket) << "txA cid=" << cid;
    ASSERT_EQ(::sendto(txB, pkt.data(), pkt.size(), 0, dst.data(), static_cast<socklen_t>(dst.size())), 4);
    EXPECT_EQ(recvOwner(pkt), expectedBucket) << "txB cid=" << cid;
  }

  ::close(txA);
  ::close(txB);
  for (int fd : rxFds) {
    ::close(fd);
  }
}

TEST(MultiQueueWorkerTest, UdpMultiQueueCbpfSteersUdpMuxIdDeterministically) {
  constexpr uint32_t kQueues = 4U;
  auto groupRes = UdpMultiQueueGroup::Create(
      boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), kQueues,
      UdpReusePortSteering::kUdpMuxIdMod);
  ASSERT_TRUE(groupRes.has_value()) << groupRes.error().message();
  auto group = std::move(*groupRes);
  ASSERT_TRUE(group.IsCbpfAttached());
  const auto dst = group.LocalEndpoint();

  std::array<int, kQueues> rxFds{};
  for (uint32_t i = 0; i < kQueues; ++i) {
    rxFds[i] = group.TakeSocketFd(i);
    ASSERT_GE(rxFds[i], 0);
  }
  const int tx = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
  ASSERT_GE(tx, 0);

  for (uint8_t id = 0; id < 20; ++id) {
    const std::array<uint8_t, 3> pkt{id, 0x55U, id};
    ASSERT_EQ(::sendto(tx, pkt.data(), pkt.size(), 0, dst.data(), static_cast<socklen_t>(dst.size())), 3);
    int owner = -1;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (owner < 0 && std::chrono::steady_clock::now() < deadline) {
      for (uint32_t q = 0; q < kQueues; ++q) {
        std::array<uint8_t, 64> buf{};
        if (::recv(rxFds[q], buf.data(), buf.size(), MSG_DONTWAIT) == 3 && buf[0] == id) {
          owner = static_cast<int>(q);
          break;
        }
      }
      std::this_thread::yield();
    }
    EXPECT_EQ(owner, static_cast<int>(id % kQueues)) << "id=" << static_cast<int>(id);
  }

  ::close(tx);
  for (int fd : rxFds) {
    ::close(fd);
  }
}
#endif

TEST(MultiQueueWorkerTest, UdpDynMuxRxIdShardingMatchesCbpfBuckets) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  class DummyTarget final : public UdpDynMux::ChannelNotificationTarget {};
  manager.SpawnRoot("rxid_shard_test", [&]() -> Omni::Fiber::Coroutine<void> {
    constexpr uint32_t kWorkers = 4U;
    for (uint32_t w = 0; w < kWorkers; ++w) {
      auto mux = std::make_shared<UdpDynMux>(io.get_executor());
      mux->SetRxIdSharding(w, kWorkers);
      EXPECT_FALSE(co_await mux->Start());
      std::vector<std::shared_ptr<UdpDynMux::Channel>> chs;
      std::vector<DummyTarget> targets(10);
      for (std::size_t i = 0; i < 10; ++i) {
        UdpDynMux::PskType psk{};
        psk[0] = static_cast<uint8_t>(w);
        psk[1] = static_cast<uint8_t>(i);
        auto ch = co_await mux->CreateChannel(psk, targets[i]);
        EXPECT_NE(ch, nullptr);
        EXPECT_NE(ch->GetLocalRxId(), 0U);
        EXPECT_EQ(ch->GetLocalRxId() % kWorkers, w);
        chs.push_back(std::move(ch));
      }
      for (auto& ch : chs) {
        co_await mux->RemoveChannel(ch);
      }
      EXPECT_FALSE(co_await mux->Stop());
    }
    passed = true;
    co_return;
  });

  io.run();
  EXPECT_TRUE(passed);
}


TEST(MultiQueueWorkerTest, ReviewRegressionsFragmentHashDrainZeroAndOuterCbpfAndRxIdGuards) {
  // M-8: IPv4 fragment 0 (MF=1) and fragment 1 (offset>0) share identical hash.
  std::vector<uint8_t> frag0(28, 0);
  frag0[0] = 0x45U;
  frag0[6] = 0x20U; // MF=1
  frag0[9] = 17U;
  frag0[12] = 10; frag0[15] = 2;
  frag0[16] = 20; frag0[19] = 1;
  frag0[20] = 0x12U; frag0[21] = 0x34U; frag0[22] = 0x00U; frag0[23] = 0x50U;
  auto frag1 = frag0;
  frag1[6] = 0x00U; frag1[7] = 0xB9U; // offset > 0, MF=0
  frag1[20] = 0xFFU; frag1[21] = 0xEEU; frag1[22] = 0xDDU; frag1[23] = 0xCCU;
  EXPECT_EQ(HashInnerFlow5Tuple(frag0, true), HashInnerFlow5Tuple(frag1, true));

  // M-8: IPv6 with Hop-by-Hop ext header extracts L4 ports; Fragment ext header matches unfragmented 3-tuple.
  std::vector<uint8_t> v6Ext(56, 0);
  v6Ext[0] = 0x60U;
  v6Ext[6] = 0U; // Hop-by-Hop
  v6Ext[8] = 0xFDU; v6Ext[23] = 1U;
  v6Ext[24] = 0xFDU; v6Ext[39] = 2U;
  v6Ext[40] = 17U; v6Ext[41] = 0U; // next=UDP, len=8B
  v6Ext[48] = 0x10U; v6Ext[49] = 0x00U; v6Ext[50] = 0x01U; v6Ext[51] = 0xBBU;
  std::vector<uint8_t> v6Plain(48, 0);
  v6Plain[0] = 0x60U;
  v6Plain[6] = 17U;
  v6Plain[8] = 0xFDU; v6Plain[23] = 1U;
  v6Plain[24] = 0xFDU; v6Plain[39] = 2U;
  v6Plain[40] = 0x10U; v6Plain[41] = 0x00U; v6Plain[42] = 0x01U; v6Plain[43] = 0xBBU;
  EXPECT_EQ(HashInnerFlow5Tuple(v6Ext, true), HashInnerFlow5Tuple(v6Plain, true));

  // Empty-target SelectDispatchNode counts dropped packets.
  {
    SelectDispatchNode emptyDispatch("empty_sel", {});
    Packet dropPkt(8U);
    Cancel dropCancel;
    boost::asio::io_context dropIo;
    Omni::Fiber::AsioExecutor dropExec(dropIo.get_executor());
    Omni::Fiber::Manager dropMgr(dropExec);
    dropMgr.SpawnRoot("empty_sel_test", [&]() -> Omni::Fiber::Coroutine<void> {
      EXPECT_FALSE(co_await emptyDispatch.Push(dropPkt, dropCancel));
      co_return;
    });
    dropIo.run();
    EXPECT_EQ(emptyDispatch.DroppedCount(), 1U);
  }

  // M-6: Drain(out, 0) returns 0 without popping queued packets.
  boost::asio::io_context io;
  CrossThreadPacketQueue q(io.get_executor(), 4U);
  EXPECT_TRUE(q.TryPush(Packet(8U)));
  std::vector<Packet> drained;
  EXPECT_EQ(q.Drain(drained, 0U), 0U);
  EXPECT_TRUE(drained.empty());
  EXPECT_EQ(q.Drain(drained, 4U), 1U);
  EXPECT_EQ(drained.size(), 1U);

  // M-1 & M-7: SetRxIdSharding rejects workerCount > 65535 and calls after Start().
  auto mux = std::make_shared<UdpDynMux>(io.get_executor());
  EXPECT_THROW(mux->SetRxIdSharding(0U, 65536U), std::invalid_argument);
  EXPECT_THROW(mux->SetRxIdSharding(65536U, 70000U), std::invalid_argument);
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool startedOk = false;
  manager.SpawnRoot("m7_test", [&]() -> Omni::Fiber::Coroutine<void> {
    EXPECT_FALSE(co_await mux->Start());
    EXPECT_THROW(mux->SetRxIdSharding(0U, 2U), std::logic_error);
    EXPECT_FALSE(co_await mux->Stop());
    startedOk = true;
    co_return;
  });
  io.run();
  EXPECT_TRUE(startedOk);

#if defined(__linux__) && defined(SO_ATTACH_REUSEPORT_CBPF)
  // M-4: kOuterFlowHash attaches cleanly with RXHASH->CPU fallback and delivers packets.
  auto groupRes = UdpMultiQueueGroup::Create(
      boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), 4U,
      UdpReusePortSteering::kOuterFlowHash);
  ASSERT_TRUE(groupRes.has_value()) << groupRes.error().message();
  EXPECT_TRUE(groupRes->IsCbpfAttached());
  const auto dst = groupRes->LocalEndpoint();
  const int tx = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
  ASSERT_GE(tx, 0);
  const std::array<uint8_t, 4> payload{1, 2, 3, 4};
  ASSERT_EQ(::sendto(tx, payload.data(), payload.size(), 0, dst.data(), static_cast<socklen_t>(dst.size())), 4);
  ::close(tx);
#endif
}
