#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "ChaCha20Poly1305.hpp"
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointTcpPool.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "EventQueue.hpp"
#include "FecCodec.hpp"
#include "FecConfig.hpp"
#include "EndpointTunSplitIp.hpp"
#include "FilterChaCha20Poly1305.hpp"
#include "MuxTransport.hpp"
#include "PipelineGraph.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "VpnServer.hpp"
#include <sys/socket.h>
#include <unistd.h>
#include "InterfaceCommonTypes.hpp"
#include "Manager.hpp"
#include "MuxTransport.hpp"
#include "Packet.hpp"
#include "RoutingModeForTests.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "TunnelStatsLogger.hpp"
#include "VpnClient.hpp"

using namespace gh;
namespace fs = std::filesystem;

namespace {

class TempDirGuard {
public:
  explicit TempDirGuard(std::string_view tag) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    _Path = fs::temp_directory_path() / std::format("gh_stats_test_{}_{}", tag, stamp);
    fs::create_directories(_Path);
  }
  ~TempDirGuard() {
    std::error_code ec;
    fs::remove_all(_Path, ec);
  }

  TempDirGuard(const TempDirGuard&) = delete;
  auto operator=(const TempDirGuard&) -> TempDirGuard& = delete;
  TempDirGuard(TempDirGuard&&) = delete;
  auto operator=(TempDirGuard&&) -> TempDirGuard& = delete;

  [[nodiscard]] auto Path() const -> const fs::path& { return _Path; }

private:
  fs::path _Path;
};

class NoopCallbacks final : public Interface::DataPlaneCallbacks {
public:
  void OnVpnStateChanged(Interface::TunnelState /*state*/, const std::string& /*error*/) override {}
  void OnEndpointStateChanged(Interface::VpnEndpoint /*endpoint*/, Interface::TunnelState /*state*/,
                              const std::string& /*error*/) override {}
};

class TestMockTun final : public Endpoint {
public:
  [[nodiscard]] auto GetName() const -> std::string override { return "TestMockTun"; }

  auto Read(Packet& pkt, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    while (_Rx.IsEmpty()) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto [cFired, qFired] =
          co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
                                       Omni::Fiber::SelectPair(_Rx, [] -> void {}));
      (void)qFired;
      if (cFired) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
    }
    pkt = _Rx.PopFront();
    co_return ErrorCode{};
  }

  auto Write(Packet& pkt, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    Packet copy(pkt.DataSize());
    std::ranges::copy(pkt.Data(), copy.Data().begin());
    _Tx.Push(std::move(copy));
    co_return ErrorCode{};
  }

  void PushFromOs(Packet pkt) { _Rx.Push(std::move(pkt)); }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoWork() -> Omni::Fiber::Coroutine<void> override { co_await _Service.value()._Stop.GetFiberCancelEvent(); }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

private:
  Omni::Fiber::EventQueue<Packet> _Rx;
  Omni::Fiber::EventQueue<Packet> _Tx;
};

auto MakeIpv4UdpPacket(uint16_t srcPort, uint16_t dstPort) -> Packet {
  constexpr std::size_t kTotalLen = 28;
  Packet pkt(kTotalLen);
  auto buf = pkt.Data();
  std::ranges::fill(buf, 0);
  buf[0] = 0x45;
  buf[2] = 0;
  buf[3] = kTotalLen;
  buf[8] = 64;
  buf[9] = 17;
  buf[12] = 10;
  buf[13] = 0;
  buf[14] = 0;
  buf[15] = 1;
  buf[16] = 10;
  buf[17] = 0;
  buf[18] = 0;
  buf[19] = 2;
  buf[20] = static_cast<uint8_t>((srcPort >> 8U) & 0xFFU);
  buf[21] = static_cast<uint8_t>(srcPort & 0xFFU);
  buf[22] = static_cast<uint8_t>((dstPort >> 8U) & 0xFFU);
  buf[23] = static_cast<uint8_t>(dstPort & 0xFFU);
  buf[24] = 0;
  buf[25] = 8;
  return pkt;
}

} // namespace

TEST(TunnelStatsLoggerTest, RuntimeMidnightRolloverAndKeepDaysPruning) {
  TempDirGuard tmp("rollover");
  boost::asio::io_context io;

  // Unrelated file in same directory must never be touched by retention cleanup
  const fs::path unrelated = tmp.Path() / "unrelated-note.txt";
  {
    std::ofstream keepOut(unrelated);
    keepOut << "preserve me";
  }

  TunnelStatsConfig cfg{};
  cfg.CsvDir = tmp.Path().string();
  cfg.FilePrefix = "fec-prod";
  cfg.KeepDays = 3;
  cfg.MinFreeDiskBytes = 0;
  cfg.WorkerId = 2;
  cfg.WorkerCount = 4;

  auto logger = std::make_shared<TunnelStatsLogger>(io.get_executor(), cfg);
  EXPECT_EQ(logger->GetEffectivePrefix(), "fec-prod-w2");

  // Base UTC day: 2026-09-01 00:10:00 UTC (1788221400)
  constexpr int64_t kBaseDaySec = 1788221400LL;
  constexpr int64_t kDaySec = 86400LL;
  for (int day = 0; day < 7; ++day) {
    (void)logger->SampleNow(kBaseDaySec + (static_cast<int64_t>(day) * kDaySec));
  }
  logger->Flush();

  EXPECT_TRUE(fs::exists(unrelated));

  std::vector<std::string> csvNames;
  for (const auto& entry : fs::directory_iterator(tmp.Path())) {
    if (entry.path().extension() == ".csv") {
      csvNames.push_back(entry.path().filename().string());
    }
  }
  std::ranges::sort(csvNames);

  // With KeepDays = 3 and 7 consecutive days (day 0..6), days 0..3 (>= 3 days older than day 6) are pruned,
  // leaving days 4, 5, 6 (3 daily CSV files).
  EXPECT_EQ(csvNames.size(), 3U);
  const auto health = logger->GetHealthSnapshot();
  EXPECT_EQ(health.CsvRowsWritten, 7U);
  EXPECT_GE(health.CsvFilesPruned, 4U);
}

TEST(TunnelStatsLoggerTest, PerFileSizeRotationAndHardMaxTotalBytesQuota) {
  TempDirGuard tmp("quota");
  boost::asio::io_context io;

  TunnelStatsConfig cfg{};
  cfg.CsvDir = tmp.Path().string();
  cfg.FilePrefix = "quota-check";
  cfg.KeepDays = 0;
  cfg.MaxFileBytes = 1100;
  cfg.MaxTotalBytes = 3300;
  cfg.MinFreeDiskBytes = 0;

  auto logger = std::make_shared<TunnelStatsLogger>(io.get_executor(), cfg);
  constexpr int64_t kFixedTs = 1788221400LL;
  for (int idx = 0; idx < 45; ++idx) {
    (void)logger->SampleNow(kFixedTs + idx);
  }
  logger->Flush();

  uint64_t totalBytes = 0;
  std::size_t fileCount = 0;
  for (const auto& entry : fs::directory_iterator(tmp.Path())) {
    if (entry.path().extension() == ".csv") {
      ++fileCount;
      const auto fsize = static_cast<uint64_t>(entry.file_size());
      EXPECT_LE(fsize, cfg.MaxFileBytes);
      totalBytes += fsize;
    }
  }

  EXPECT_GE(fileCount, 1U);
  EXPECT_LE(totalBytes, cfg.MaxTotalBytes);

  const auto health = logger->GetHealthSnapshot();
  EXPECT_EQ(health.CsvRowsWritten, 45U);
  EXPECT_GT(health.CsvRotations, 5U);
  EXPECT_GT(health.CsvFilesPruned, 5U);
}

TEST(TunnelStatsLoggerTest, FreeDiskSpaceCircuitBreakerTripsAndAutoRecovers) {
  TempDirGuard tmp("circuit");
  boost::asio::io_context io;

  std::atomic<uint64_t> simulatedFreeBytes{8ULL * 1024ULL * 1024ULL}; // 8 MiB (< 64 MiB threshold)

  TunnelStatsConfig cfg{};
  cfg.CsvDir = tmp.Path().string();
  cfg.FilePrefix = "cb-test";
  cfg.MinFreeDiskBytes = 64ULL * 1024ULL * 1024ULL;

  auto logger = std::make_shared<TunnelStatsLogger>(io.get_executor(), cfg);
  logger->SetFreeSpaceProbe(
      [&simulatedFreeBytes](const fs::path&) -> std::optional<uint64_t> { return simulatedFreeBytes.load(); });

  constexpr int64_t kStartTs = 1788221400LL;
  for (int idx = 0; idx < 5; ++idx) {
    (void)logger->SampleNow(kStartTs + idx);
  }
  logger->Flush();

  auto healthOpen = logger->GetHealthSnapshot();
  EXPECT_TRUE(healthOpen.CircuitBreakerOpen);
  EXPECT_EQ(healthOpen.DiskCircuitBreaks, 5U);
  EXPECT_EQ(healthOpen.CsvRowsWritten, 0U);
  // In-memory ring buffer stays 100% operational while disk circuit breaker is open
  EXPECT_EQ(logger->GetRecentRows(10).size(), 5U);

  // Simulate disk space freed -> circuit breaker closes and resumes CSV writing automatically
  simulatedFreeBytes.store(512ULL * 1024ULL * 1024ULL);
  for (int idx = 5; idx < 8; ++idx) {
    (void)logger->SampleNow(kStartTs + idx);
  }
  logger->Flush();

  auto healthClosed = logger->GetHealthSnapshot();
  EXPECT_FALSE(healthClosed.CircuitBreakerOpen);
  EXPECT_EQ(healthClosed.CsvRowsWritten, 3U);
  EXPECT_FALSE(healthClosed.ActiveCsvPath.empty());
  EXPECT_TRUE(fs::exists(healthClosed.ActiveCsvPath));
}

TEST(TunnelStatsLoggerTest, EndToEndVpnClientTcpPoolAndFecTelemetryIntegration) {
  TempDirGuard tmp("e2e");
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  NoopCallbacks callbacks;
  std::shared_ptr<VpnClientSession> activeSession;
  bool testPassed = false;

  std::array<uint8_t, 32> psk{};
  psk.fill(0x42U);

  manager.SpawnRoot("Root", [&]() -> Omni::Fiber::Coroutine<void> {
    TcpPoolConfig poolCfg{};
    poolCfg.Cipher = TransportCipher::kChaCha20Poly1305;
    TcpPoolChannelConfig chCfg{};
    chCfg.Conns = 2;

    auto serverPool = std::make_shared<TcpPool>(
        io.get_executor(), boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);
    EXPECT_FALSE(co_await serverPool->Start());
    const uint16_t port = serverPool->LocalEndpoint().port();
    auto serverCh = co_await serverPool->CreateChannel(std::vector<uint8_t>(psk.begin(), psk.end()), chCfg);
    EXPECT_NE(serverCh, nullptr);

    TunnelStatsConfig statsCfg{};
    statsCfg.CsvDir = tmp.Path().string();
    statsCfg.FilePrefix = "vpn-e2e";
    statsCfg.IntervalMs = 120;
    statsCfg.MinFreeDiskBytes = 0;
    auto statsLogger = std::make_shared<TunnelStatsLogger>(io.get_executor(), statsCfg);

    FecConfig fecCfg{};
    fecCfg.Overhead = 0.25F;
    fecCfg.MaxOverhead = 0.25F;
    fecCfg.TimeoutMs = 5;
    fecCfg.MaxBatch = 4;

    auto mockTun = std::make_shared<TestMockTun>();
    auto clientPool = std::make_shared<TcpPool>(io.get_executor(), poolCfg);
    auto transport = std::make_shared<TcpPoolMuxTransport>(clientPool, chCfg);

    auto mode = std::make_unique<RoutingModeForTests>(
        [&](const ConnectionTracker::ConnectionKey&) -> std::optional<ConnectionTracker::Selector::Action> {
          if (activeSession) {
            return ConnectionTracker::Selector::Action(
                std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{activeSession}));
          }
          return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
        });
    mode->PushEndpoint(mockTun);

    auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    VpnClient::TunnelOptions opts{};
    opts.Transport = transport;
    opts.CustomFilter = std::shared_ptr<Filter>{nullptr};
    opts.Fec = fecCfg;
    opts.StatsLogger = statsLogger;
    EXPECT_FALSE(co_await client->StartWithOptions(std::move(mode), std::move(opts)));

    auto sessionWeak = client->AddEndpoint(std::span<const uint8_t>(psk), std::format("127.0.0.1:{}", port));
    activeSession = sessionWeak.lock();
    co_await client->StartEndpoint(sessionWeak);

    while (!activeSession->State.IsState<VpnClientSession::State::kRunning>()) {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(5));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    for (uint16_t idx = 0; idx < 4; ++idx) {
      mockTun->PushFromOs(MakeIpv4UdpPacket(static_cast<uint16_t>(15000 + idx), 16000));
    }

    boost::asio::steady_timer settleTimer(io.get_executor());
    settleTimer.expires_after(std::chrono::milliseconds(160));
    co_await settleTimer.async_wait(Omni::Fiber::AsioUseFiber);

    const auto snapRow = statsLogger->SampleNow();
    statsLogger->Flush();

    EXPECT_GE(snapRow.ReadyConns, 1U);
    EXPECT_GE(snapRow.TransportTxPkts, 1U);
    EXPECT_GE(snapRow.EncSmall + snapRow.EncSrc, 4U);
    EXPECT_EQ(snapRow.ForwardPackets, 0U);
    EXPECT_EQ(snapRow.BackwardPackets, 4U);

    // Reconnect / stop endpoint: retired session counters must remain monotonic
    co_await client->StopEndpoint(sessionWeak);
    const auto postStopRow = statsLogger->SampleNow();
    statsLogger->Flush();
    EXPECT_GE(postStopRow.EncSmall + postStopRow.EncSrc, snapRow.EncSmall + snapRow.EncSrc);

    const auto health = statsLogger->GetHealthSnapshot();
    EXPECT_GE(health.CsvRowsWritten, 2U);
    EXPECT_TRUE(fs::exists(health.ActiveCsvPath));

    EXPECT_FALSE(co_await client->Stop());
    co_await serverPool->Stop();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}


TEST(TunnelStatsLoggerTest, PreventsDuplicateConcurrentSamplingLoops) {
  TempDirGuard tmp("dup-loop");
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool testPassed = false;

  manager.SpawnRoot("Root", [&]() -> Omni::Fiber::Coroutine<void> {
    TunnelStatsConfig cfg{};
    cfg.CsvDir = tmp.Path().string();
    cfg.FilePrefix = "dup-loop";
    cfg.IntervalMs = 100;
    cfg.MinFreeDiskBytes = 0;
    auto logger = std::make_shared<TunnelStatsLogger>(io.get_executor(), cfg);

    auto graph = std::make_shared<PipelineGraph>("stats_dup_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(logger));

    // Allow RunWorker to enter RunSamplingLoop.
    boost::asio::steady_timer t(io.get_executor());
    t.expires_after(std::chrono::milliseconds(20));
    co_await t.async_wait(Omni::Fiber::AsioUseFiber);
    EXPECT_TRUE(logger->IsSamplingActive());

    // Starting ServiceBase while attached as a worker must not run a second sampling loop.
    EXPECT_FALSE(co_await logger->Start());
    t.expires_after(std::chrono::milliseconds(20));
    co_await t.async_wait(Omni::Fiber::AsioUseFiber);
    EXPECT_TRUE(logger->IsSamplingActive());

    EXPECT_FALSE(co_await logger->Stop());
    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(logger->IsSamplingActive());
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(TunnelStatsLoggerTest, VpnServerSetStatsLoggerValidatesLifecycleAndWatchesActivePeers) {
  TempDirGuard tmp("vpn-srv-stats");
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  int fdsServer[2];
  ASSERT_GE(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fdsServer), 0);
  bool testPassed = false;

  manager.SpawnRoot("Root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto tunServer = std::make_shared<EndpointTunSplitIp>(io.get_executor(), "srv_stats_tun", fdsServer[0]);
    EXPECT_FALSE(co_await tunServer->Start());
    TcpPoolConfig poolCfg{};
    poolCfg.Cipher = TransportCipher::kNone;
    TcpPoolChannelConfig chCfg{};
    chCfg.Conns = 1;
    auto tcpServer = std::make_shared<TcpPool>(
        io.get_executor(), boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);
    EXPECT_FALSE(co_await tcpServer->Start());
    auto serverTransport = std::make_shared<TcpPoolMuxTransport>(tcpServer, chCfg);

    TunnelStatsConfig cfg{};
    cfg.CsvDir = tmp.Path().string();
    cfg.FilePrefix = "srv-stats";
    cfg.IntervalMs = 500;
    cfg.MinFreeDiskBytes = 0;

    // Case 1: owned worker attached in DoStart() cannot be replaced or detached while running.
    {
      auto ownedLogger = std::make_shared<TunnelStatsLogger>(io.get_executor(), cfg);
      auto otherLogger = std::make_shared<TunnelStatsLogger>(io.get_executor(), cfg);
      auto vpn = std::make_shared<VpnServer>(tunServer, serverTransport, nullptr, std::nullopt, ownedLogger);
      EXPECT_FALSE(co_await vpn->Start());
      EXPECT_THROW(vpn->SetStatsLogger(nullptr), std::logic_error);
      EXPECT_THROW(vpn->SetStatsLogger(otherLogger), std::logic_error);
      EXPECT_NO_THROW(vpn->SetStatsLogger(ownedLogger));
      EXPECT_FALSE(co_await vpn->Stop());
    }

    // Case 2: unstarted logger rejected after Start(), already-started logger accepted and watches active peer.
    {
      std::array<uint8_t, 32> psk{};
      psk.fill(0x61U);
      auto vpn = std::make_shared<VpnServer>(tunServer, serverTransport);
      co_await vpn->RegisterPeer(std::span<const uint8_t>(psk),
                                 {boost::asio::ip::make_address_v6("::ffff:10.55.0.2")});
      EXPECT_FALSE(co_await vpn->Start());

      auto clientPool = std::make_shared<TcpPool>(io.get_executor(), poolCfg);
      EXPECT_FALSE(co_await clientPool->Start());
      auto resolver = std::make_shared<ResolverStaticEndpoint>(
          boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), tcpServer->LocalEndpoint().port()));
      auto ch = co_await clientPool->CreateChannel(std::vector<uint8_t>(psk.begin(), psk.end()), resolver, chCfg);

      for (int i = 0; i < 200; ++i) {
        const auto snap = vpn->GetPipelineGraph();
        if (snap.has_value() && snap->Workers.size() == 2U) {
          break;
        }
        boost::asio::steady_timer t(io.get_executor());
        t.expires_after(std::chrono::milliseconds(5));
        co_await t.async_wait(Omni::Fiber::AsioUseFiber);
      }

      auto unstarted = std::make_shared<TunnelStatsLogger>(io.get_executor(), cfg);
      EXPECT_THROW(vpn->SetStatsLogger(unstarted), std::logic_error);

      auto started = std::make_shared<TunnelStatsLogger>(io.get_executor(), cfg);
      EXPECT_FALSE(co_await started->Start());
      EXPECT_NO_THROW(vpn->SetStatsLogger(started));

      Cancel cancel;
      Packet pkt(28);
      auto d = pkt.Data();
      d[0] = 0x45;
      d[3] = 28;
      d[9] = 17;
      d[12] = 10;
      d[13] = 55;
      d[14] = 0;
      d[15] = 2;
      d[16] = 10;
      d[17] = 55;
      d[18] = 0;
      d[19] = 1;
      EXPECT_FALSE(co_await ch->Write(pkt, cancel));

      boost::asio::steady_timer waitT(io.get_executor());
      waitT.expires_after(std::chrono::milliseconds(40));
      co_await waitT.async_wait(Omni::Fiber::AsioUseFiber);
      const auto row = started->SampleNow();
      EXPECT_GE(row.TransportRxPkts, 1U);

      co_await clientPool->RemoveChannel(ch);
      co_await clientPool->Stop();
      EXPECT_FALSE(co_await vpn->Stop());
      EXPECT_FALSE(co_await started->Stop());
    }

    co_await tcpServer->Stop();
    co_await tunServer->Stop();
    ::close(fdsServer[1]);
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}
