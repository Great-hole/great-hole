#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio/any_io_executor.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointFakeTcp.hpp"
#include "EndpointNode.hpp"
#include "EndpointTcpPool.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "ErrorCode.hpp"
#include "FecCodec.hpp"
#include "InterfaceCommonTypes.hpp"
#include "MuxTransport.hpp"
#include "PipelineNode.hpp"
#include "ServiceBase.hpp"

namespace gh {

struct TunnelStatsConfig {
  bool Enabled = true;
  uint32_t IntervalMs = 60000;
  uint32_t SystemSampleIntervalMs = 10000;
  bool CsvEnabled = true;
  std::string CsvDir = "/var/log/great-hole/stats";
  std::string FilePrefix = "tunnel-stats";
  std::string SysInterface;
  bool EventLog = true;
  uint32_t RingBufferEntries = 3600;

  // 4-layer disk-full protection defaults:
  // 1) Runtime midnight date rotation + per-file size cap (default 8 MiB)
  // 2) Hard total directory quota across <prefix>-*.csv (default 64 MiB)
  // 3) Age retention window in days (default 7 days; 0 = disabled)
  // 4) Filesystem free-space circuit breaker (default 256 MiB available)
  uint64_t MaxFileBytes = 8ULL * 1024ULL * 1024ULL;
  uint64_t MaxTotalBytes = 64ULL * 1024ULL * 1024ULL;
  uint32_t KeepDays = 7;
  uint64_t MinFreeDiskBytes = 256ULL * 1024ULL * 1024ULL;
  std::size_t AsyncQueueCapacity = 256;

  // Optional Share-Nothing multi-queue worker disambiguation (<prefix>-w<id>-<YYYYMMDD>.csv)
  std::optional<uint32_t> WorkerId;
  uint32_t WorkerCount = 1;
};

struct TunnelStatsRow {
  int64_t UnixTimestampSec = 0;

  // Inner / EndpointNode traffic
  uint64_t ForwardPackets = 0;
  uint64_t ForwardBytes = 0;
  uint64_t BackwardPackets = 0;
  uint64_t BackwardBytes = 0;

  // RS(256) FEC decoder & recovery
  uint64_t DecSrc = 0;
  uint64_t DecMissing = 0;
  uint64_t DecSmall = 0;
  uint64_t DecCtrl = 0;
  uint64_t DecDup = 0;
  uint64_t RecoverAttempts = 0;
  uint64_t RecoverSuccess = 0;
  uint64_t RecoverShards = 0;
  uint64_t RecoverFailed = 0;
  uint64_t RecoverAbandoned = 0;
  uint64_t ReorderEarly = 0;
  uint64_t DecodeTimeouts = 0;
  float WireLossRate = 0.0F;
  float WireBurstLen = 1.0F;

  // RS(256) FEC encoder & adaptive overhead
  uint64_t EncSrc = 0;
  uint64_t EncSmall = 0;
  uint64_t EncRepair = 0;
  uint64_t EncCtrl = 0;
  uint64_t DeadbandSupp = 0;
  float Overhead = 0.0F;
  uint64_t OverheadMaxHits = 0;
  uint64_t BatchFull = 0;
  uint64_t BatchTimeout = 0;
  uint64_t FeedbackTimeouts = 0;
  uint64_t FecRttUs = 0;
  float PeerLossRate = 0.0F;
  uint32_t PingLostStreak = 0;

  // Outer transport (TcpPool / FakeTcp / UdpDynMux)
  uint64_t TransportTxPkts = 0;
  uint64_t TransportRxPkts = 0;
  uint64_t TransportTxBytes = 0;
  uint64_t TransportRxBytes = 0;
  uint32_t ReadyConns = 0;
  uint64_t Reconnects = 0;
  uint64_t AuthFailures = 0;
  uint64_t TarpitActivations = 0;
  uint64_t AqmDrops = 0;
  uint64_t OooDeliveries = 0;
  uint64_t SackHolePatches = 0;
  uint64_t RtoRetx = 0;
  uint64_t TransportRttUs = 0;
  double PacingMbps = 0.0;

  // OS / interface resource counters
  uint64_t SysRxPkts = 0;
  uint64_t SysRxDropped = 0;
  uint64_t SysTxPkts = 0;
  uint64_t SysTxDropped = 0;
  uint64_t VmRssKb = 0;
  uint64_t MemAvailKb = 0;
  double CpuPct = 0.0;
};

struct TunnelStatsHealthSnapshot {
  uint64_t SamplesCollected = 0;
  uint64_t CsvRowsWritten = 0;
  uint64_t CsvRotations = 0;
  uint64_t CsvFilesPruned = 0;
  uint64_t DiskCircuitBreaks = 0;
  uint64_t DiskWriteErrors = 0;
  uint64_t QueueDroppedRows = 0;
  bool CircuitBreakerOpen = false;
  std::string ActiveCsvPath;
};

// Cross-platform C++ tunnel telemetry sampler and bounded async CSV logger.
// Harvests lock-free/in-memory snapshots from FecSession, EndpointNode, TcpPool,
// FakeTcp, MuxTransport, and OS interface/process counters on a periodic timer,
// maintains a bounded in-memory ring buffer, and offloads all filesystem rotation,
// quota enforcement, and row-level fflush() I/O onto a dedicated background writer
// thread so data-plane fibers never experience disk-induced latency spikes.
class TunnelStatsLogger final : public ServiceBase, public GraphWorkerNode {
public:
  using FreeSpaceProbeFn = std::function<std::optional<uint64_t>(const std::filesystem::path&)>;

  TunnelStatsLogger(boost::asio::any_io_executor executor, TunnelStatsConfig config = {});
  ~TunnelStatsLogger() override;

  TunnelStatsLogger(const TunnelStatsLogger&) = delete;
  auto operator=(const TunnelStatsLogger&) -> TunnelStatsLogger& = delete;
  TunnelStatsLogger(TunnelStatsLogger&&) = delete;
  auto operator=(TunnelStatsLogger&&) -> TunnelStatsLogger& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _WorkerName; }
  [[nodiscard]] auto GetWorkerName() const -> std::string override { return _WorkerName; }
  [[nodiscard]] auto GetConfig() const noexcept -> const TunnelStatsConfig& { return _Cfg; }
  [[nodiscard]] auto GetEffectivePrefix() const -> const std::string& { return _EffectivePrefix; }

  // Non-owning weak_ptr registration (safe across dynamic session churn; retired
  // cumulative counters are folded automatically so CSV totals remain monotonic).
  void WatchFecSession(std::weak_ptr<FecSession> session);
  void WatchEndpointNode(std::weak_ptr<EndpointNode> node);
  void WatchEndpoint(std::weak_ptr<Endpoint> endpoint);
  void WatchTcpPool(std::weak_ptr<TcpPool> tcpPool);
  void WatchFakeTcp(std::weak_ptr<FakeTcp> fakeTcp);
  void WatchMuxTransport(std::weak_ptr<MuxTransport> transport);

  // Test / custom free-space probe injection for deterministic disk-full circuit-breaker tests.
  void SetFreeSpaceProbe(FreeSpaceProbeFn probe);

  // Collects one snapshot immediately (optionally with an explicit Unix timestamp for rollover tests).
  auto SampleNow(std::optional<int64_t> overrideUnixSec = std::nullopt) -> TunnelStatsRow;

  // Blocks caller thread until the background writer drains and flushes all queued CSV rows.
  void Flush();

  [[nodiscard]] auto GetLatestRow() const -> std::optional<TunnelStatsRow>;
  [[nodiscard]] auto GetRecentRows(std::size_t maxCount = 60) const -> std::vector<TunnelStatsRow>;
  [[nodiscard]] auto GetHealthSnapshot() const -> TunnelStatsHealthSnapshot;
  [[nodiscard]] auto IsSamplingActive() const noexcept -> bool {
    return _SamplingActive.load(std::memory_order_acquire);
  }

  // GraphWorkerNode entry point when attached to PipelineGraph via AttachWorker().
  auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> override;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  struct WatchedFecEntry {
    std::weak_ptr<FecSession> Weak;
    FecMetricsSnapshot Last{};
  };
  struct WatchedNodeEntry {
    std::weak_ptr<EndpointNode> Weak;
    Interface::TrafficStats Last{};
  };
  struct WatchedTcpChannelEntry {
    std::weak_ptr<TcpPool::Channel> Weak;
    TcpPoolStatsSnapshot Last{};
  };
  struct WatchedFakeChannelEntry {
    std::weak_ptr<FakeTcp::Channel> Weak;
    FakeTcpStatsSnapshot Last{};
  };

  auto RunSamplingLoop(Cancel& stop) -> Omni::Fiber::Coroutine<void>;
  void SampleSystemCounters(std::chrono::steady_clock::time_point now);
  void CheckEvents(const TunnelStatsRow& row);
  void EnqueueCsvRow(const TunnelStatsRow& row);

  void WriterThreadMain();
  void WriteRowOnBackgroundThread(const TunnelStatsRow& row);
  void CloseActiveCsvFile() noexcept;
  auto OpenOrRotateCsvFile(const std::string& dateStr, int64_t nowUnixSec, std::size_t incomingBytes) -> bool;
  void EnforceQuotaAndRetention(int64_t nowUnixSec, uint64_t reserveBytes);
  [[nodiscard]] auto CheckDiskSpaceCircuitBreaker(int64_t nowUnixSec) -> bool;
  void LogRateLimitedDiskWarning(int64_t nowUnixSec, const std::string& msg);

  boost::asio::any_io_executor _Executor;
  TunnelStatsConfig _Cfg;
  std::string _EffectivePrefix;
  std::string _WorkerName;

  mutable std::mutex _WatchMutex;
  std::vector<WatchedFecEntry> _FecSessions;
  FecMetricsSnapshot _RetiredFec{};
  std::vector<WatchedNodeEntry> _EndpointNodes;
  Interface::TrafficStats _RetiredTraffic{};
  std::vector<WatchedTcpChannelEntry> _TcpChannels;
  TcpPoolStatsSnapshot _RetiredTcpCh{};
  std::vector<WatchedFakeChannelEntry> _FakeChannels;
  FakeTcpStatsSnapshot _RetiredFakeCh{};
  std::vector<std::weak_ptr<UdpDynMux::Channel>> _UdpDynChannels;
  std::vector<std::weak_ptr<TcpPool>> _TcpPools;
  std::vector<std::weak_ptr<FakeTcp>> _FakeTcps;

  // System sampling state (protected by _WatchMutex)
  std::chrono::steady_clock::time_point _LastSysSample{};
  bool _SysFirst = true;
  uint64_t _SysRxPkts = 0;
  uint64_t _SysRxDropped = 0;
  uint64_t _SysTxPkts = 0;
  uint64_t _SysTxDropped = 0;
  uint64_t _SysVmRssKb = 0;
  uint64_t _SysMemAvailKb = 0;
  double _SysCpuPct = 0.0;
  uint64_t _CpuPrevTotal = 0;
  uint64_t _CpuPrevIdle = 0;

  // Edge-triggered anomaly state (protected by _WatchMutex)
  uint64_t _PrevRecoverAbandoned = 0;
  uint64_t _PrevRecoverFailed = 0;
  uint64_t _PrevOverheadMaxHits = 0;
  uint64_t _PrevAqmDrops = 0;
  uint64_t _PrevRtoRetx = 0;
  uint64_t _PrevAuthFailures = 0;
  uint64_t _PrevSysRxPkts = 0;
  uint64_t _PrevSysRxDropped = 0;

  // Bounded in-memory ring buffer
  mutable std::mutex _RingMutex;
  std::vector<TunnelStatsRow> _Ring;
  std::size_t _RingWriteIdx = 0;
  std::size_t _RingCount = 0;

  // Async background CSV writer state
  mutable std::mutex _QueueMutex;
  std::condition_variable _QueueCv;
  std::condition_variable _DrainCv;
  std::deque<TunnelStatsRow> _PendingRows;
  bool _WriterBusy = false;
  bool _WriterStop = false;
  bool _FlushRequested = false;
  FreeSpaceProbeFn _FreeSpaceProbe;
  std::thread _WriterThread;

  // Writer-thread-owned file state
  std::FILE* _CsvFile = nullptr;
  std::string _ActiveCsvPath;
  std::string _ActiveDateStr;
  uint32_t _RotationSeq = 0;
  uint64_t _ActiveFileBytes = 0;
  uint64_t _RowsSinceQuotaScan = 0;
  int64_t _LastDiskWarnUnixSec = 0;

  // Lock-free health counters
  std::atomic<uint64_t> _SamplesCollected{0};
  std::atomic<uint64_t> _CsvRowsWritten{0};
  std::atomic<uint64_t> _CsvRotations{0};
  std::atomic<uint64_t> _CsvFilesPruned{0};
  std::atomic<uint64_t> _DiskCircuitBreaks{0};
  std::atomic<uint64_t> _DiskWriteErrors{0};
  std::atomic<uint64_t> _QueueDroppedRows{0};
  std::atomic<bool> _CircuitOpen{false};
  std::atomic<bool> _SamplingActive{false};
};

} // namespace gh
