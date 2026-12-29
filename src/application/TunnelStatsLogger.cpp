#include "TunnelStatsLogger.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <psapi.h>
#include <windows.h>
#endif

#include <boost/asio/steady_timer.hpp>
#include <boost/log/trivial.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointUdpDynMux.hpp"

namespace gh {

namespace {

namespace fs = std::filesystem;

constexpr uint32_t kMinIntervalMs = 100;
constexpr std::size_t kMinRingEntries = 16;
constexpr std::size_t kMaxRingEntries = 86400;
constexpr int64_t kDiskWarnCooldownSec = 600;
constexpr uint64_t kQuotaScanCadenceRows = 32;
constexpr int64_t kSecondsPerDay = 86400;
constexpr uint64_t kUsPerMs = 1000ULL;

constexpr std::string_view kCsvHeader =
    "ts,fwd_pkts,fwd_bytes,bwd_pkts,bwd_bytes,"
    "dec_src,dec_missing,dec_small,dec_ctrl,dec_dup,recover_attempts,recover_success,recover_shards,"
    "recover_failed,recover_abandoned,reorder_early,decode_timeouts,loss_rate,burst_len,"
    "enc_src,enc_small,enc_repair,enc_ctrl,deadband_supp,overhead,overhead_max_hits,batch_full,"
    "batch_timeout,feedback_timeouts,fec_rtt_us,peer_loss,ping_lost_streak,"
    "transport_tx_pkts,transport_rx_pkts,transport_tx_bytes,transport_rx_bytes,ready_conns,reconnects,"
    "auth_failures,tarpit_activations,aqm_drops,ooo_deliveries,sack_hole_patches,rto_retx,"
    "transport_rtt_us,pacing_mbps,"
    "sys_rx_pkts,sys_rx_dropped,sys_tx_pkts,sys_tx_dropped,vm_rss_kb,mem_avail_kb,cpu_pct\n";

[[nodiscard]] auto SanitizeFileToken(std::string_view raw) -> std::string {
  std::string out;
  out.reserve(raw.size());
  for (const char ch : raw) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
      out.push_back(ch);
    } else {
      out.push_back('_');
    }
  }
  if (out.empty()) {
    return "tunnel-stats";
  }
  return out;
}

[[nodiscard]] auto FormatDateYyyyMmDd(int64_t unixSec) -> std::string {
  const auto tt = static_cast<std::time_t>(unixSec);
  std::tm tmVal{};
#ifdef _WIN32
  gmtime_s(&tmVal, &tt);
#else
  gmtime_r(&tt, &tmVal);
#endif
  std::array<char, 16> buf{};
  if (std::strftime(buf.data(), buf.size(), "%Y%m%d", &tmVal) == 0U) {
    return "19700101";
  }
  return std::string(buf.data());
}

[[nodiscard]] auto ParseCsvFileDateAndSeq(std::string_view filename, std::string_view prefix, int64_t& outDayEpochSec,
                                          uint32_t& outSeq) -> bool {
  const std::string expectedStart = std::string(prefix) + "-";
  if (!filename.starts_with(expectedStart) || !filename.ends_with(".csv")) {
    return false;
  }
  const std::string_view rest = filename.substr(expectedStart.size(), filename.size() - expectedStart.size() - 4U);
  if (rest.size() < 8U) {
    return false;
  }
  const std::string_view datePart = rest.substr(0, 8U);
  for (const char ch : datePart) {
    if (ch < '0' || ch > '9') {
      return false;
    }
  }
  uint32_t seq = 0;
  if (rest.size() > 8U) {
    if (rest[8] != '.' || rest.size() == 9U) {
      return false;
    }
    for (const char ch : rest.substr(9U)) {
      if (ch < '0' || ch > '9') {
        return false;
      }
      seq = (seq * 10U) + static_cast<uint32_t>(ch - '0');
    }
  }

  std::tm tmVal{};
  tmVal.tm_year = std::stoi(std::string(datePart.substr(0, 4U))) - 1900;
  tmVal.tm_mon = std::stoi(std::string(datePart.substr(4U, 2U))) - 1;
  tmVal.tm_mday = std::stoi(std::string(datePart.substr(6U, 2U)));
#ifdef _WIN32
  const std::time_t parsed = _mkgmtime(&tmVal);
#else
  const std::time_t parsed = timegm(&tmVal);
#endif
  if (parsed < 0) {
    return false;
  }
  outDayEpochSec = static_cast<int64_t>(parsed);
  outSeq = seq;
  return true;
}

void AccumulateFecCounters(FecMetricsSnapshot& dst, const FecMetricsSnapshot& src) noexcept {
  dst.EncSourcePackets += src.EncSourcePackets;
  dst.EncRepairPackets += src.EncRepairPackets;
  dst.EncSmallPackets += src.EncSmallPackets;
  dst.EncControlPackets += src.EncControlPackets;
  dst.BatchFlushesFull += src.BatchFlushesFull;
  dst.BatchFlushesTimeout += src.BatchFlushesTimeout;
  dst.DeadbandSuppressions += src.DeadbandSuppressions;
  dst.OverheadMaxHits += src.OverheadMaxHits;
  dst.FeedbackStaleTimeouts += src.FeedbackStaleTimeouts;
  dst.DecSourcePackets += src.DecSourcePackets;
  dst.DecSmallPackets += src.DecSmallPackets;
  dst.DecControlPackets += src.DecControlPackets;
  dst.DecDuplicates += src.DecDuplicates;
  dst.DecMissingWire += src.DecMissingWire;
  dst.ReorderEarlyArrivals += src.ReorderEarlyArrivals;
  dst.RecoverAttempts += src.RecoverAttempts;
  dst.RecoverSuccessBatches += src.RecoverSuccessBatches;
  dst.RecoverRestoredPackets += src.RecoverRestoredPackets;
  dst.RecoverFailed += src.RecoverFailed;
  dst.RecoverAbandoned += src.RecoverAbandoned;
  dst.DecodeTimeoutCleanups += src.DecodeTimeoutCleanups;
}

void AccumulateTcpPoolCounters(TcpPoolStatsSnapshot& dst, const TcpPoolStatsSnapshot& src) noexcept {
  dst.TxPackets += src.TxPackets;
  dst.RxPackets += src.RxPackets;
  dst.TxBytes += src.TxBytes;
  dst.RxBytes += src.RxBytes;
  dst.TxRecords += src.TxRecords;
  dst.RxRecords += src.RxRecords;
  dst.AqmDropsTcp += src.AqmDropsTcp;
  dst.AqmDropsUdp += src.AqmDropsUdp;
  dst.Reconnects += src.Reconnects;
}

void AccumulateFakeTcpCounters(FakeTcpStatsSnapshot& dst, const FakeTcpStatsSnapshot& src) noexcept {
  dst.TxPackets += src.TxPackets;
  dst.RxPackets += src.RxPackets;
  dst.TxBytes += src.TxBytes;
  dst.RxBytes += src.RxBytes;
  dst.OooDirectDeliveries += src.OooDirectDeliveries;
  dst.HolePatchRetransmits += src.HolePatchRetransmits;
  dst.RtoRetransmits += src.RtoRetransmits;
  dst.SackAcksSent += src.SackAcksSent;
  dst.AqmDrops += src.AqmDrops;
  dst.Reconnects += src.Reconnects;
}

[[nodiscard]] auto FormatCsvRow(const TunnelStatsRow& row) -> std::string {
  return std::format("{},{},{},{},{},"
                     "{},{},{},{},{},{},{},{},{},{},{},{},{:.4f},{:.2f},"
                     "{},{},{},{},{},{:.4f},{},{},{},{},{},{:.4f},{},"
                     "{},{},{},{},{},{},{},{},{},{},{},{},{},{:.2f},"
                     "{},{},{},{},{},{},{:.1f}\n",
                     row.UnixTimestampSec, row.ForwardPackets, row.ForwardBytes, row.BackwardPackets, row.BackwardBytes,
                     row.DecSrc, row.DecMissing, row.DecSmall, row.DecCtrl, row.DecDup, row.RecoverAttempts,
                     row.RecoverSuccess, row.RecoverShards, row.RecoverFailed, row.RecoverAbandoned, row.ReorderEarly,
                     row.DecodeTimeouts, row.WireLossRate, row.WireBurstLen, row.EncSrc, row.EncSmall, row.EncRepair,
                     row.EncCtrl, row.DeadbandSupp, row.Overhead, row.OverheadMaxHits, row.BatchFull, row.BatchTimeout,
                     row.FeedbackTimeouts, row.FecRttUs, row.PeerLossRate, row.PingLostStreak, row.TransportTxPkts,
                     row.TransportRxPkts, row.TransportTxBytes, row.TransportRxBytes, row.ReadyConns, row.Reconnects,
                     row.AuthFailures, row.TarpitActivations, row.AqmDrops, row.OooDeliveries, row.SackHolePatches,
                     row.RtoRetx, row.TransportRttUs, row.PacingMbps, row.SysRxPkts, row.SysRxDropped, row.SysTxPkts,
                     row.SysTxDropped, row.VmRssKb, row.MemAvailKb, row.CpuPct);
}

#ifdef __linux__
[[nodiscard]] auto ReadSysfsU64(const std::string& path) -> uint64_t {
  std::ifstream file(path);
  if (!file.is_open()) {
    return 0;
  }
  uint64_t val = 0;
  file >> val;
  return val;
}
#endif

} // namespace

TunnelStatsLogger::TunnelStatsLogger(boost::asio::any_io_executor executor, TunnelStatsConfig config)
    : _Executor(std::move(executor)), _Cfg(std::move(config)) {
  _Cfg.IntervalMs = std::max(_Cfg.IntervalMs, kMinIntervalMs);
  _Cfg.SystemSampleIntervalMs = std::max(_Cfg.SystemSampleIntervalMs, kMinIntervalMs);
  _Cfg.AsyncQueueCapacity = std::max<std::size_t>(_Cfg.AsyncQueueCapacity, 8U);

  const std::string baseToken = SanitizeFileToken(
      !_Cfg.FilePrefix.empty() ? _Cfg.FilePrefix : (_Cfg.SysInterface.empty() ? "tunnel-stats" : _Cfg.SysInterface));
  if (_Cfg.WorkerId.has_value() && _Cfg.WorkerCount > 1U) {
    _EffectivePrefix = std::format("{}-w{}", baseToken, *_Cfg.WorkerId);
  } else {
    _EffectivePrefix = baseToken;
  }
  _WorkerName = std::format("TunnelStatsLogger[{}]", _EffectivePrefix);

  const std::size_t ringCap = std::clamp<std::size_t>(_Cfg.RingBufferEntries, kMinRingEntries, kMaxRingEntries);
  _Ring.resize(ringCap);

  if (_Cfg.Enabled && _Cfg.CsvEnabled) {
    _WriterThread = std::thread([this]() { WriterThreadMain(); });
  }
}

TunnelStatsLogger::~TunnelStatsLogger() {
  if (_WriterThread.joinable()) {
    {
      std::scoped_lock lock(_QueueMutex);
      _WriterStop = true;
    }
    _QueueCv.notify_all();
    _WriterThread.join();
  }
  CloseActiveCsvFile();
}

void TunnelStatsLogger::SetFreeSpaceProbe(FreeSpaceProbeFn probe) {
  std::scoped_lock lock(_QueueMutex);
  _FreeSpaceProbe = std::move(probe);
}

void TunnelStatsLogger::WatchFecSession(std::weak_ptr<FecSession> session) {
  auto locked = session.lock();
  if (!locked) {
    return;
  }
  std::scoped_lock lock(_WatchMutex);
  for (const auto& entry : _FecSessions) {
    if (entry.Weak.lock() == locked) {
      return;
    }
  }
  _FecSessions.push_back(WatchedFecEntry{.Weak = std::move(session), .Last = locked->Snapshot()});
}

void TunnelStatsLogger::WatchEndpointNode(std::weak_ptr<EndpointNode> node) {
  auto locked = node.lock();
  if (!locked) {
    return;
  }
  std::scoped_lock lock(_WatchMutex);
  for (const auto& entry : _EndpointNodes) {
    if (entry.Weak.lock() == locked) {
      return;
    }
  }
  _EndpointNodes.push_back(WatchedNodeEntry{.Weak = std::move(node), .Last = locked->GetTrafficStats()});
}

void TunnelStatsLogger::WatchEndpoint(std::weak_ptr<Endpoint> endpoint) {
  auto locked = endpoint.lock();
  if (!locked) {
    return;
  }
  std::scoped_lock lock(_WatchMutex);
  if (auto tcpCh = std::dynamic_pointer_cast<TcpPool::Channel>(locked)) {
    for (const auto& entry : _TcpChannels) {
      if (entry.Weak.lock() == tcpCh) {
        return;
      }
    }
    _TcpChannels.push_back(WatchedTcpChannelEntry{.Weak = tcpCh, .Last = tcpCh->GetStatsSnapshot()});
    return;
  }
  if (auto fakeCh = std::dynamic_pointer_cast<FakeTcp::Channel>(locked)) {
    for (const auto& entry : _FakeChannels) {
      if (entry.Weak.lock() == fakeCh) {
        return;
      }
    }
    _FakeChannels.push_back(WatchedFakeChannelEntry{.Weak = fakeCh, .Last = fakeCh->GetStatsSnapshot()});
    return;
  }
  if (auto udpCh = std::dynamic_pointer_cast<UdpDynMux::Channel>(locked)) {
    for (const auto& weak : _UdpDynChannels) {
      if (weak.lock() == udpCh) {
        return;
      }
    }
    _UdpDynChannels.push_back(udpCh);
  }
}

void TunnelStatsLogger::WatchTcpPool(std::weak_ptr<TcpPool> tcpPool) {
  auto locked = tcpPool.lock();
  if (!locked) {
    return;
  }
  std::scoped_lock lock(_WatchMutex);
  for (const auto& weak : _TcpPools) {
    if (weak.lock() == locked) {
      return;
    }
  }
  _TcpPools.push_back(std::move(tcpPool));
}

void TunnelStatsLogger::WatchFakeTcp(std::weak_ptr<FakeTcp> fakeTcp) {
  auto locked = fakeTcp.lock();
  if (!locked) {
    return;
  }
  std::scoped_lock lock(_WatchMutex);
  for (const auto& weak : _FakeTcps) {
    if (weak.lock() == locked) {
      return;
    }
  }
  _FakeTcps.push_back(std::move(fakeTcp));
}

void TunnelStatsLogger::WatchMuxTransport(std::weak_ptr<MuxTransport> transport) {
  auto locked = transport.lock();
  if (!locked) {
    return;
  }
  if (auto tcpTransport = std::dynamic_pointer_cast<TcpPoolMuxTransport>(locked)) {
    WatchTcpPool(tcpTransport->GetTcpPool());
  } else if (auto fakeTransport = std::dynamic_pointer_cast<FakeTcpMuxTransport>(locked)) {
    WatchFakeTcp(fakeTransport->GetFakeTcp());
  }
}

void TunnelStatsLogger::SampleSystemCounters(std::chrono::steady_clock::time_point now) {
  if (_LastSysSample.time_since_epoch().count() != 0) {
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastSysSample).count();
    if (elapsedMs < static_cast<int64_t>(_Cfg.SystemSampleIntervalMs)) {
      return;
    }
  }
  _LastSysSample = now;

#ifdef __linux__
  if (!_Cfg.SysInterface.empty()) {
    const std::string base = "/sys/class/net/" + _Cfg.SysInterface + "/statistics/";
    _SysRxPkts = ReadSysfsU64(base + "rx_packets");
    _SysRxDropped = ReadSysfsU64(base + "rx_dropped");
    _SysTxPkts = ReadSysfsU64(base + "tx_packets");
    _SysTxDropped = ReadSysfsU64(base + "tx_dropped");
    if (_SysFirst) {
      // Interface counters persist across daemon restarts; establish baseline on first sample
      // to avoid false-positive drop-storm alerts from historical drops.
      _PrevSysRxPkts = _SysRxPkts;
      _PrevSysRxDropped = _SysRxDropped;
    }
  }

  {
    std::ifstream statusFile("/proc/self/status");
    std::string line;
    while (std::getline(statusFile, line)) {
      if (line.starts_with("VmRSS:")) {
        std::istringstream iss(line.substr(6));
        iss >> _SysVmRssKb;
        break;
      }
    }
  }

  {
    std::ifstream memFile("/proc/meminfo");
    std::string line;
    while (std::getline(memFile, line)) {
      if (line.starts_with("MemAvailable:")) {
        std::istringstream iss(line.substr(13));
        iss >> _SysMemAvailKb;
        break;
      }
    }
  }

  {
    std::ifstream statFile("/proc/stat");
    std::string line;
    if (std::getline(statFile, line)) {
      std::istringstream iss(line);
      std::string cpuLabel;
      uint64_t user = 0;
      uint64_t nice = 0;
      uint64_t sys = 0;
      uint64_t idle = 0;
      iss >> cpuLabel >> user >> nice >> sys >> idle;
      const uint64_t total = user + nice + sys + idle;
      if (!_SysFirst && total > _CpuPrevTotal) {
        const uint64_t dt = total - _CpuPrevTotal;
        const uint64_t di = (idle >= _CpuPrevIdle) ? (idle - _CpuPrevIdle) : 0U;
        _SysCpuPct =
            (dt > 0U && di <= dt) ? (100.0 * (1.0 - (static_cast<double>(di) / static_cast<double>(dt)))) : 0.0;
      }
      _CpuPrevTotal = total;
      _CpuPrevIdle = idle;
    }
  }
  _SysFirst = false;
#elif defined(_WIN32)
  PROCESS_MEMORY_COUNTERS pmc{};
  if (::GetProcessMemoryInfo(::GetCurrentProcess(), &pmc, sizeof(pmc)) != 0) {
    _SysVmRssKb = static_cast<uint64_t>(pmc.WorkingSetSize / 1024ULL);
  }
  MEMORYSTATUSEX memStatus{};
  memStatus.dwLength = sizeof(memStatus);
  if (::GlobalMemoryStatusEx(&memStatus) != 0) {
    _SysMemAvailKb = static_cast<uint64_t>(memStatus.ullAvailPhys / 1024ULL);
  }
  _SysFirst = false;
#else
  _SysFirst = false;
#endif
}

void TunnelStatsLogger::CheckEvents(const TunnelStatsRow& row) {
  if (!_Cfg.EventLog) {
    return;
  }
  if (row.RecoverAbandoned > _PrevRecoverAbandoned) {
    BOOST_LOG_TRIVIAL(warning) << std::format(
        "{}: recover_abandoned={} (+{}), wire_loss={:.4f}, overhead={:.4f}", _WorkerName, row.RecoverAbandoned,
        row.RecoverAbandoned - _PrevRecoverAbandoned, row.WireLossRate, row.Overhead);
  }
  _PrevRecoverAbandoned = row.RecoverAbandoned;

  if (row.RecoverFailed > _PrevRecoverFailed) {
    BOOST_LOG_TRIVIAL(warning) << std::format("{}: recover_failed={} (+{})", _WorkerName, row.RecoverFailed,
                                              row.RecoverFailed - _PrevRecoverFailed);
  }
  _PrevRecoverFailed = row.RecoverFailed;

  if (row.OverheadMaxHits > _PrevOverheadMaxHits) {
    BOOST_LOG_TRIVIAL(warning) << std::format("{}: overhead saturated max_overhead, hits={}", _WorkerName,
                                              row.OverheadMaxHits);
  }
  _PrevOverheadMaxHits = row.OverheadMaxHits;

  if (row.AqmDrops > _PrevAqmDrops) {
    BOOST_LOG_TRIVIAL(warning) << std::format("{}: transport aqm_drops={} (+{})", _WorkerName, row.AqmDrops,
                                              row.AqmDrops - _PrevAqmDrops);
  }
  _PrevAqmDrops = row.AqmDrops;

  if (row.AuthFailures > _PrevAuthFailures) {
    BOOST_LOG_TRIVIAL(warning) << std::format("{}: transport auth_failures={} (+{})", _WorkerName, row.AuthFailures,
                                              row.AuthFailures - _PrevAuthFailures);
  }
  _PrevAuthFailures = row.AuthFailures;

  _PrevRtoRetx = row.RtoRetx;

  if (row.SysRxPkts > _PrevSysRxPkts && row.SysRxDropped > _PrevSysRxDropped) {
    const uint64_t pktDelta = row.SysRxPkts - _PrevSysRxPkts;
    const uint64_t dropDelta = row.SysRxDropped - _PrevSysRxDropped;
    if (pktDelta > 0U && (dropDelta * 100ULL) > pktDelta) {
      BOOST_LOG_TRIVIAL(warning) << std::format("{}: interface rx_dropped {}/{} ({}%)", _WorkerName, dropDelta,
                                                pktDelta, (dropDelta * 100ULL) / pktDelta);
    }
  }
  _PrevSysRxPkts = row.SysRxPkts;
  _PrevSysRxDropped = row.SysRxDropped;
}

auto TunnelStatsLogger::SampleNow(std::optional<int64_t> overrideUnixSec) -> TunnelStatsRow {
  TunnelStatsRow row{};
  if (overrideUnixSec.has_value()) {
    row.UnixTimestampSec = *overrideUnixSec;
  } else {
    row.UnixTimestampSec =
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
  }

  if (!_Cfg.Enabled) {
    return row;
  }

  {
    std::scoped_lock lock(_WatchMutex);
    SampleSystemCounters(std::chrono::steady_clock::now());

    // 1. EndpointNode inner traffic
    Interface::TrafficStats aggTraffic = _RetiredTraffic;
    for (auto iter = _EndpointNodes.begin(); iter != _EndpointNodes.end();) {
      if (auto ptr = iter->Weak.lock()) {
        iter->Last = ptr->GetTrafficStats();
        aggTraffic += iter->Last;
        ++iter;
      } else {
        _RetiredTraffic += iter->Last;
        aggTraffic += iter->Last;
        iter = _EndpointNodes.erase(iter);
      }
    }
    row.ForwardPackets = aggTraffic.ForwardPackets;
    row.ForwardBytes = aggTraffic.ForwardBytes;
    row.BackwardPackets = aggTraffic.BackwardPackets;
    row.BackwardBytes = aggTraffic.BackwardBytes;

    // 2. RS(256) FecSession snapshots
    FecMetricsSnapshot aggFec = _RetiredFec;
    float maxLoss = 0.0F;
    float maxBurst = 1.0F;
    float maxOverhead = 0.0F;
    float maxPeerLoss = 0.0F;
    uint64_t maxFecRttUs = 0;
    uint32_t maxPingStreak = 0;
    for (auto iter = _FecSessions.begin(); iter != _FecSessions.end();) {
      if (auto ptr = iter->Weak.lock()) {
        iter->Last = ptr->Snapshot();
        AccumulateFecCounters(aggFec, iter->Last);
        maxLoss = std::max(maxLoss, iter->Last.MeasuredWireLossRate);
        maxBurst = std::max(maxBurst, iter->Last.MeasuredBurstLen);
        maxOverhead = std::max(maxOverhead, iter->Last.AppliedOverhead);
        maxPeerLoss = std::max(maxPeerLoss, iter->Last.PeerLossRate);
        maxFecRttUs = std::max(maxFecRttUs, iter->Last.RttEwmaUs);
        maxPingStreak = std::max(maxPingStreak, iter->Last.ConsecutivePingLost);
        ++iter;
      } else {
        AccumulateFecCounters(_RetiredFec, iter->Last);
        AccumulateFecCounters(aggFec, iter->Last);
        iter = _FecSessions.erase(iter);
      }
    }
    row.DecSrc = aggFec.DecSourcePackets;
    row.DecMissing = aggFec.DecMissingWire;
    row.DecSmall = aggFec.DecSmallPackets;
    row.DecCtrl = aggFec.DecControlPackets;
    row.DecDup = aggFec.DecDuplicates;
    row.RecoverAttempts = aggFec.RecoverAttempts;
    row.RecoverSuccess = aggFec.RecoverSuccessBatches;
    row.RecoverShards = aggFec.RecoverRestoredPackets;
    row.RecoverFailed = aggFec.RecoverFailed;
    row.RecoverAbandoned = aggFec.RecoverAbandoned;
    row.ReorderEarly = aggFec.ReorderEarlyArrivals;
    row.DecodeTimeouts = aggFec.DecodeTimeoutCleanups;
    row.WireLossRate = maxLoss;
    row.WireBurstLen = maxBurst;
    row.EncSrc = aggFec.EncSourcePackets;
    row.EncSmall = aggFec.EncSmallPackets;
    row.EncRepair = aggFec.EncRepairPackets;
    row.EncCtrl = aggFec.EncControlPackets;
    row.DeadbandSupp = aggFec.DeadbandSuppressions;
    row.Overhead = maxOverhead;
    row.OverheadMaxHits = aggFec.OverheadMaxHits;
    row.BatchFull = aggFec.BatchFlushesFull;
    row.BatchTimeout = aggFec.BatchFlushesTimeout;
    row.FeedbackTimeouts = aggFec.FeedbackStaleTimeouts;
    row.FecRttUs = maxFecRttUs;
    row.PeerLossRate = maxPeerLoss;
    row.PingLostStreak = maxPingStreak;

    // 3. Outer transport snapshots (TcpPool + FakeTcp + UdpDynMux)
    const bool hasWholeTcpPool = std::ranges::any_of(_TcpPools, [](const auto& w) { return !w.expired(); });
    const bool hasWholeFakeTcp = std::ranges::any_of(_FakeTcps, [](const auto& w) { return !w.expired(); });

    uint64_t bestRttUs = 0;

    for (auto iter = _TcpPools.begin(); iter != _TcpPools.end();) {
      if (auto pool = iter->lock()) {
        const auto snap = pool->GetAggregateStatsSnapshot();
        row.TransportTxPkts += snap.TxPackets;
        row.TransportRxPkts += snap.RxPackets;
        row.TransportTxBytes += snap.TxBytes;
        row.TransportRxBytes += snap.RxBytes;
        row.ReadyConns += static_cast<uint32_t>(snap.ReadyConns);
        row.Reconnects += snap.Reconnects;
        row.AuthFailures += snap.AuthFailures;
        row.TarpitActivations += snap.TarpitActivations;
        row.AqmDrops += snap.AqmDropsTcp + snap.AqmDropsUdp;
        if (snap.MinRttUs > 0U) {
          bestRttUs = (bestRttUs == 0U) ? snap.MinRttUs : std::min(bestRttUs, snap.MinRttUs);
        }
        ++iter;
      } else {
        iter = _TcpPools.erase(iter);
      }
    }

    if (!hasWholeTcpPool) {
      TcpPoolStatsSnapshot chSum = _RetiredTcpCh;
      uint64_t maxAuthFail = 0;
      uint64_t maxTarpit = 0;
      for (auto iter = _TcpChannels.begin(); iter != _TcpChannels.end();) {
        if (auto ch = iter->Weak.lock()) {
          iter->Last = ch->GetStatsSnapshot();
          AccumulateTcpPoolCounters(chSum, iter->Last);
          chSum.ReadyConns += iter->Last.ReadyConns;
          maxAuthFail = std::max(maxAuthFail, iter->Last.AuthFailures);
          maxTarpit = std::max(maxTarpit, iter->Last.TarpitActivations);
          if (iter->Last.MinRttUs > 0U) {
            bestRttUs = (bestRttUs == 0U) ? iter->Last.MinRttUs : std::min(bestRttUs, iter->Last.MinRttUs);
          }
          ++iter;
        } else {
          AccumulateTcpPoolCounters(_RetiredTcpCh, iter->Last);
          AccumulateTcpPoolCounters(chSum, iter->Last);
          iter = _TcpChannels.erase(iter);
        }
      }
      row.TransportTxPkts += chSum.TxPackets;
      row.TransportRxPkts += chSum.RxPackets;
      row.TransportTxBytes += chSum.TxBytes;
      row.TransportRxBytes += chSum.RxBytes;
      row.ReadyConns += static_cast<uint32_t>(chSum.ReadyConns);
      row.Reconnects += chSum.Reconnects;
      row.AuthFailures += maxAuthFail;
      row.TarpitActivations += maxTarpit;
      row.AqmDrops += chSum.AqmDropsTcp + chSum.AqmDropsUdp;
    }

    for (auto iter = _FakeTcps.begin(); iter != _FakeTcps.end();) {
      if (auto ftcp = iter->lock()) {
        const auto snap = ftcp->GetAggregateStatsSnapshot();
        row.TransportTxPkts += snap.TxPackets;
        row.TransportRxPkts += snap.RxPackets;
        row.TransportTxBytes += snap.TxBytes;
        row.TransportRxBytes += snap.RxBytes;
        row.ReadyConns += static_cast<uint32_t>(snap.ReadyConns);
        row.Reconnects += snap.Reconnects;
        row.AuthFailures += snap.AuthFailures;
        row.TarpitActivations += snap.TarpitActivations;
        row.AqmDrops += snap.AqmDrops;
        row.OooDeliveries += snap.OooDirectDeliveries;
        row.SackHolePatches += snap.HolePatchRetransmits;
        row.RtoRetx += snap.RtoRetransmits;
        row.PacingMbps = std::max(row.PacingMbps, snap.CurPacingMbps);
        if (snap.SrttMs > 0U) {
          const uint64_t srttUs = snap.SrttMs * kUsPerMs;
          bestRttUs = (bestRttUs == 0U) ? srttUs : std::min(bestRttUs, srttUs);
        }
        ++iter;
      } else {
        iter = _FakeTcps.erase(iter);
      }
    }

    if (!hasWholeFakeTcp) {
      FakeTcpStatsSnapshot chSum = _RetiredFakeCh;
      uint64_t maxAuthFail = 0;
      uint64_t maxTarpit = 0;
      for (auto iter = _FakeChannels.begin(); iter != _FakeChannels.end();) {
        if (auto ch = iter->Weak.lock()) {
          iter->Last = ch->GetStatsSnapshot();
          AccumulateFakeTcpCounters(chSum, iter->Last);
          chSum.ReadyConns += iter->Last.ReadyConns;
          maxAuthFail = std::max(maxAuthFail, iter->Last.AuthFailures);
          maxTarpit = std::max(maxTarpit, iter->Last.TarpitActivations);
          row.PacingMbps = std::max(row.PacingMbps, iter->Last.CurPacingMbps);
          if (iter->Last.SrttMs > 0U) {
            const uint64_t srttUs = iter->Last.SrttMs * kUsPerMs;
            bestRttUs = (bestRttUs == 0U) ? srttUs : std::min(bestRttUs, srttUs);
          }
          ++iter;
        } else {
          AccumulateFakeTcpCounters(_RetiredFakeCh, iter->Last);
          AccumulateFakeTcpCounters(chSum, iter->Last);
          iter = _FakeChannels.erase(iter);
        }
      }
      row.TransportTxPkts += chSum.TxPackets;
      row.TransportRxPkts += chSum.RxPackets;
      row.TransportTxBytes += chSum.TxBytes;
      row.TransportRxBytes += chSum.RxBytes;
      row.ReadyConns += static_cast<uint32_t>(chSum.ReadyConns);
      row.Reconnects += chSum.Reconnects;
      row.AuthFailures += maxAuthFail;
      row.TarpitActivations += maxTarpit;
      row.AqmDrops += chSum.AqmDrops;
      row.OooDeliveries += chSum.OooDirectDeliveries;
      row.SackHolePatches += chSum.HolePatchRetransmits;
      row.RtoRetx += chSum.RtoRetransmits;
    }

    for (auto iter = _UdpDynChannels.begin(); iter != _UdpDynChannels.end();) {
      if (auto udpCh = iter->lock()) {
        if (udpCh->GetChannelState() == UdpDynMux::Channel::State::kRunning) {
          ++row.ReadyConns;
        }
        const auto rttMs = udpCh->GetRoundTripTime().count();
        if (rttMs > 0) {
          const auto rttUs = static_cast<uint64_t>(rttMs) * kUsPerMs;
          bestRttUs = (bestRttUs == 0U) ? rttUs : std::min(bestRttUs, rttUs);
        }
        ++iter;
      } else {
        iter = _UdpDynChannels.erase(iter);
      }
    }

    row.TransportRttUs = bestRttUs;
    row.SysRxPkts = _SysRxPkts;
    row.SysRxDropped = _SysRxDropped;
    row.SysTxPkts = _SysTxPkts;
    row.SysTxDropped = _SysTxDropped;
    row.VmRssKb = _SysVmRssKb;
    row.MemAvailKb = _SysMemAvailKb;
    row.CpuPct = _SysCpuPct;

    CheckEvents(row);
  }

  {
    std::scoped_lock ringLock(_RingMutex);
    _Ring[_RingWriteIdx] = row;
    _RingWriteIdx = (_RingWriteIdx + 1U) % _Ring.size();
    if (_RingCount < _Ring.size()) {
      ++_RingCount;
    }
  }

  _SamplesCollected.fetch_add(1, std::memory_order_relaxed);

  if (_Cfg.CsvEnabled) {
    EnqueueCsvRow(row);
  }
  return row;
}

void TunnelStatsLogger::EnqueueCsvRow(const TunnelStatsRow& row) {
  {
    std::scoped_lock lock(_QueueMutex);
    if (_WriterStop) {
      return;
    }
    if (_PendingRows.size() >= _Cfg.AsyncQueueCapacity) {
      _QueueDroppedRows.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    _PendingRows.push_back(row);
  }
  _QueueCv.notify_one();
}

void TunnelStatsLogger::Flush() {
  if (!_WriterThread.joinable()) {
    return;
  }
  std::unique_lock lock(_QueueMutex);
  _FlushRequested = true;
  _QueueCv.notify_one();
  _DrainCv.wait(lock, [this]() { return (_PendingRows.empty() && !_WriterBusy && !_FlushRequested) || _WriterStop; });
}

auto TunnelStatsLogger::GetLatestRow() const -> std::optional<TunnelStatsRow> {
  std::scoped_lock lock(_RingMutex);
  if (_RingCount == 0U) {
    return std::nullopt;
  }
  const std::size_t lastIdx = (_RingWriteIdx + _Ring.size() - 1U) % _Ring.size();
  return _Ring[lastIdx];
}

auto TunnelStatsLogger::GetRecentRows(std::size_t maxCount) const -> std::vector<TunnelStatsRow> {
  std::scoped_lock lock(_RingMutex);
  const std::size_t take = std::min(maxCount, _RingCount);
  std::vector<TunnelStatsRow> out;
  out.reserve(take);
  const std::size_t startIdx = (_RingWriteIdx + _Ring.size() - take) % _Ring.size();
  for (std::size_t idx = 0; idx < take; ++idx) {
    out.push_back(_Ring[(startIdx + idx) % _Ring.size()]);
  }
  return out;
}

auto TunnelStatsLogger::GetHealthSnapshot() const -> TunnelStatsHealthSnapshot {
  std::string activePath;
  {
    std::scoped_lock lock(_QueueMutex);
    activePath = _ActiveCsvPath;
  }
  return TunnelStatsHealthSnapshot{
      .SamplesCollected = _SamplesCollected.load(std::memory_order_relaxed),
      .CsvRowsWritten = _CsvRowsWritten.load(std::memory_order_relaxed),
      .CsvRotations = _CsvRotations.load(std::memory_order_relaxed),
      .CsvFilesPruned = _CsvFilesPruned.load(std::memory_order_relaxed),
      .DiskCircuitBreaks = _DiskCircuitBreaks.load(std::memory_order_relaxed),
      .DiskWriteErrors = _DiskWriteErrors.load(std::memory_order_relaxed),
      .QueueDroppedRows = _QueueDroppedRows.load(std::memory_order_relaxed),
      .CircuitBreakerOpen = _CircuitOpen.load(std::memory_order_relaxed),
      .ActiveCsvPath = std::move(activePath),
  };
}

auto TunnelStatsLogger::RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> { co_await RunSamplingLoop(stop); }

auto TunnelStatsLogger::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }

auto TunnelStatsLogger::DoWork() -> Omni::Fiber::Coroutine<void> { co_await RunSamplingLoop(_Service.value()._Stop); }

auto TunnelStatsLogger::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  Flush();
  co_return ErrorCode{};
}

auto TunnelStatsLogger::RunSamplingLoop(Cancel& stop) -> Omni::Fiber::Coroutine<void> {
  bool expected = false;
  if (!_SamplingActive.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
    BOOST_LOG_TRIVIAL(warning) << "TunnelStatsLogger: sampling loop already active, skipping duplicate runner";
    co_return;
  }
  struct SamplingActiveGuard {
    std::atomic<bool>& Flag;
    ~SamplingActiveGuard() { Flag.store(false, std::memory_order_release); }
  } activeGuard{_SamplingActive};

  if (!_Cfg.Enabled) {
    co_await stop.GetFiberCancelEvent();
    co_return;
  }
  boost::asio::steady_timer timer(_Executor);
  while (!stop.IsTriggered()) {
    timer.expires_after(std::chrono::milliseconds(_Cfg.IntervalMs));
    auto [waitEc] = co_await timer.async_wait(stop.AsioSlot()());
    if (waitEc || stop.IsTriggered()) {
      break;
    }
    (void)SampleNow();
  }
  Flush();
}

void TunnelStatsLogger::WriterThreadMain() {
  while (true) {
    std::optional<TunnelStatsRow> nextRow;
    bool doFlush = false;
    {
      std::unique_lock lock(_QueueMutex);
      _QueueCv.wait(lock, [this]() { return !_PendingRows.empty() || _FlushRequested || _WriterStop; });
      if (!_PendingRows.empty()) {
        nextRow = _PendingRows.front();
        _PendingRows.pop_front();
        _WriterBusy = true;
      } else if (_FlushRequested) {
        doFlush = true;
        _WriterBusy = true;
      } else if (_WriterStop) {
        break;
      }
    }

    if (nextRow.has_value()) {
      WriteRowOnBackgroundThread(*nextRow);
      std::scoped_lock lock(_QueueMutex);
      _WriterBusy = false;
      if (_PendingRows.empty() && !_FlushRequested) {
        _DrainCv.notify_all();
      }
      continue;
    }

    if (doFlush) {
      if (_CsvFile != nullptr) {
        (void)std::fflush(_CsvFile);
      }
      std::scoped_lock lock(_QueueMutex);
      _FlushRequested = false;
      _WriterBusy = false;
      _DrainCv.notify_all();
    }
  }

  if (_CsvFile != nullptr) {
    (void)std::fflush(_CsvFile);
    CloseActiveCsvFile();
  }
  std::scoped_lock lock(_QueueMutex);
  _FlushRequested = false;
  _WriterBusy = false;
  _DrainCv.notify_all();
}

void TunnelStatsLogger::CloseActiveCsvFile() noexcept {
  if (_CsvFile != nullptr) {
    (void)std::fclose(_CsvFile);
    _CsvFile = nullptr;
  }
  _ActiveFileBytes = 0;
}

void TunnelStatsLogger::LogRateLimitedDiskWarning(int64_t nowUnixSec, const std::string& msg) {
  if (_LastDiskWarnUnixSec == 0 || (nowUnixSec - _LastDiskWarnUnixSec) >= kDiskWarnCooldownSec) {
    _LastDiskWarnUnixSec = nowUnixSec;
    BOOST_LOG_TRIVIAL(warning) << _WorkerName << ": " << msg;
  }
}

auto TunnelStatsLogger::CheckDiskSpaceCircuitBreaker(int64_t nowUnixSec) -> bool {
  if (_Cfg.MinFreeDiskBytes == 0U) {
    return true;
  }
  FreeSpaceProbeFn probeCopy;
  {
    std::scoped_lock lock(_QueueMutex);
    probeCopy = _FreeSpaceProbe;
  }

  const fs::path dirPath(_Cfg.CsvDir);
  std::optional<uint64_t> availBytes;
  if (probeCopy) {
    availBytes = probeCopy(dirPath);
  } else {
    std::error_code fsEc;
    if (!fs::exists(dirPath, fsEc)) {
      fs::create_directories(dirPath, fsEc);
    }
    const auto sp = fs::space(dirPath, fsEc);
    if (!fsEc && sp.available != static_cast<std::uintmax_t>(-1)) {
      availBytes = static_cast<uint64_t>(sp.available);
    }
  }

  if (availBytes.has_value() && *availBytes < _Cfg.MinFreeDiskBytes) {
    _DiskCircuitBreaks.fetch_add(1, std::memory_order_relaxed);
    CloseActiveCsvFile();
    if (!_CircuitOpen.exchange(true, std::memory_order_relaxed)) {
      LogRateLimitedDiskWarning(
          nowUnixSec, std::format("CSV circuit breaker OPEN (available={} B < min_free={} B), pausing disk writes",
                                  *availBytes, _Cfg.MinFreeDiskBytes));
    }
    return false;
  }

  if (_CircuitOpen.exchange(false, std::memory_order_relaxed)) {
    BOOST_LOG_TRIVIAL(info) << _WorkerName << ": CSV circuit breaker CLOSED (free disk space recovered)";
  }
  return true;
}

void TunnelStatsLogger::EnforceQuotaAndRetention(int64_t nowUnixSec, uint64_t reserveBytes) {
  std::error_code fsEc;
  const fs::path dirPath(_Cfg.CsvDir);
  if (!fs::exists(dirPath, fsEc)) {
    return;
  }

  struct ManagedCsvFile {
    fs::path Path;
    int64_t DayEpochSec = 0;
    uint32_t Seq = 0;
    uint64_t SizeBytes = 0;
  };

  std::vector<ManagedCsvFile> files;
  fs::path activePathCopy;
  {
    std::scoped_lock lock(_QueueMutex);
    if (_CsvFile != nullptr && !_ActiveCsvPath.empty()) {
      activePathCopy = fs::path(_ActiveCsvPath);
    }
  }

  for (const auto& entry : fs::directory_iterator(dirPath, fsEc)) {
    if (fsEc) {
      break;
    }
    std::error_code entryEc;
    if (!entry.is_regular_file(entryEc)) {
      continue;
    }
    const std::string fname = entry.path().filename().string();
    int64_t dayEpoch = 0;
    uint32_t seq = 0;
    if (!ParseCsvFileDateAndSeq(fname, _EffectivePrefix, dayEpoch, seq)) {
      continue;
    }
    const uint64_t sz = static_cast<uint64_t>(entry.file_size(entryEc));
    files.push_back(
        ManagedCsvFile{.Path = entry.path(), .DayEpochSec = dayEpoch, .Seq = seq, .SizeBytes = entryEc ? 0U : sz});
  }

  // 1. Age-based pruning (KeepDays)
  if (_Cfg.KeepDays > 0U) {
    const int64_t maxAgeSec = static_cast<int64_t>(_Cfg.KeepDays) * kSecondsPerDay;
    for (auto iter = files.begin(); iter != files.end();) {
      const bool isActive = (!activePathCopy.empty() && iter->Path == activePathCopy);
      if (!isActive && nowUnixSec > iter->DayEpochSec && (nowUnixSec - iter->DayEpochSec) >= maxAgeSec) {
        std::error_code rmEc;
        if (fs::remove(iter->Path, rmEc) && !rmEc) {
          _CsvFilesPruned.fetch_add(1, std::memory_order_relaxed);
        }
        iter = files.erase(iter);
      } else {
        ++iter;
      }
    }
  }

  // 2. Hard total directory byte quota (MaxTotalBytes)
  if (_Cfg.MaxTotalBytes > 0U) {
    std::ranges::sort(files, [](const ManagedCsvFile& lhs, const ManagedCsvFile& rhs) {
      if (lhs.DayEpochSec != rhs.DayEpochSec) {
        return lhs.DayEpochSec < rhs.DayEpochSec;
      }
      return lhs.Seq < rhs.Seq;
    });

    uint64_t totalBytes = 0;
    for (const auto& item : files) {
      totalBytes += item.SizeBytes;
    }

    for (const auto& item : files) {
      if (totalBytes + reserveBytes <= _Cfg.MaxTotalBytes) {
        break;
      }
      if (!activePathCopy.empty() && item.Path == activePathCopy) {
        continue;
      }
      std::error_code rmEc;
      if (fs::remove(item.Path, rmEc) && !rmEc) {
        totalBytes = (totalBytes >= item.SizeBytes) ? (totalBytes - item.SizeBytes) : 0U;
        _CsvFilesPruned.fetch_add(1, std::memory_order_relaxed);
      }
    }
  }
}

auto TunnelStatsLogger::OpenOrRotateCsvFile(const std::string& dateStr, int64_t nowUnixSec, std::size_t incomingBytes)
    -> bool {
  const bool dateChanged = (_CsvFile == nullptr || dateStr != _ActiveDateStr);
  const bool sizeExceeded = (_CsvFile != nullptr && _Cfg.MaxFileBytes > 0U && _ActiveFileBytes > 0U &&
                             (_ActiveFileBytes + incomingBytes > _Cfg.MaxFileBytes));

  if (!dateChanged && !sizeExceeded) {
    return true;
  }

  const bool wasOpen = (_CsvFile != nullptr);
  CloseActiveCsvFile();

  std::error_code dirEc;
  const fs::path dirPath(_Cfg.CsvDir);
  fs::create_directories(dirPath, dirEc);
  if (dirEc && !fs::exists(dirPath, dirEc)) {
    _DiskWriteErrors.fetch_add(1, std::memory_order_relaxed);
    LogRateLimitedDiskWarning(nowUnixSec,
                              std::format("failed to create csv_dir '{}': {}", _Cfg.CsvDir, dirEc.message()));
    return false;
  }

  if (dateStr != _ActiveDateStr) {
    _ActiveDateStr = dateStr;
    _RotationSeq = 0;
    // If restarting on the same day, continue after any existing rotated chunks or within last file
    std::error_code scanEc;
    uint32_t highestSeq = 0;
    bool foundSameDate = false;
    for (const auto& entry : fs::directory_iterator(dirPath, scanEc)) {
      if (scanEc || !entry.is_regular_file(scanEc)) {
        continue;
      }
      int64_t parsedDay = 0;
      uint32_t parsedSeq = 0;
      const std::string fname = entry.path().filename().string();
      if (ParseCsvFileDateAndSeq(fname, _EffectivePrefix, parsedDay, parsedSeq) &&
          fname.starts_with(std::format("{}-{}", _EffectivePrefix, dateStr))) {
        foundSameDate = true;
        highestSeq = std::max(highestSeq, parsedSeq);
      }
    }
    if (foundSameDate) {
      _RotationSeq = highestSeq;
      const std::string candidateName =
          (_RotationSeq == 0U) ? std::format("{}-{}.csv", _EffectivePrefix, _ActiveDateStr)
                               : std::format("{}-{}.{}.csv", _EffectivePrefix, _ActiveDateStr, _RotationSeq);
      const fs::path candidatePath = dirPath / candidateName;
      std::error_code szEc;
      const auto existingSz =
          fs::exists(candidatePath, szEc) ? static_cast<uint64_t>(fs::file_size(candidatePath, szEc)) : 0U;
      if (_Cfg.MaxFileBytes > 0U && existingSz > 0U && (existingSz + incomingBytes > _Cfg.MaxFileBytes)) {
        ++_RotationSeq;
        _CsvRotations.fetch_add(1, std::memory_order_relaxed);
      }
    } else if (wasOpen) {
      _CsvRotations.fetch_add(1, std::memory_order_relaxed);
    }
  } else if (sizeExceeded) {
    ++_RotationSeq;
    _CsvRotations.fetch_add(1, std::memory_order_relaxed);
  }

  EnforceQuotaAndRetention(nowUnixSec, incomingBytes + kCsvHeader.size());

  const std::string fileName = (_RotationSeq == 0U)
                                   ? std::format("{}-{}.csv", _EffectivePrefix, _ActiveDateStr)
                                   : std::format("{}-{}.{}.csv", _EffectivePrefix, _ActiveDateStr, _RotationSeq);
  const fs::path fullPath = dirPath / fileName;
  const std::string fullPathStr = fullPath.string();

  _CsvFile = std::fopen(fullPathStr.c_str(), "ab");
  if (_CsvFile == nullptr) {
    _DiskWriteErrors.fetch_add(1, std::memory_order_relaxed);
    LogRateLimitedDiskWarning(nowUnixSec, std::format("failed to open CSV file '{}'", fullPathStr));
    return false;
  }

  {
    std::scoped_lock lock(_QueueMutex);
    _ActiveCsvPath = fullPathStr;
  }

  std::fseek(_CsvFile, 0, SEEK_END);
  const long pos = std::ftell(_CsvFile);
  _ActiveFileBytes = (pos > 0) ? static_cast<uint64_t>(pos) : 0U;

  if (_ActiveFileBytes == 0U) {
    if (_Cfg.MaxFileBytes > 0U && (kCsvHeader.size() + incomingBytes > _Cfg.MaxFileBytes)) {
      // Allow at least header + 1 row even when MaxFileBytes is configured tiny in unit tests
    }
    const std::size_t written = std::fwrite(kCsvHeader.data(), 1, kCsvHeader.size(), _CsvFile);
    if (written != kCsvHeader.size() || std::fflush(_CsvFile) != 0) {
      _DiskWriteErrors.fetch_add(1, std::memory_order_relaxed);
      CloseActiveCsvFile();
      LogRateLimitedDiskWarning(nowUnixSec, "failed writing CSV header (disk full?)");
      return false;
    }
    _ActiveFileBytes += written;
  }
  return true;
}

void TunnelStatsLogger::WriteRowOnBackgroundThread(const TunnelStatsRow& row) {
  if (!CheckDiskSpaceCircuitBreaker(row.UnixTimestampSec)) {
    return;
  }

  const std::string line = FormatCsvRow(row);
  const std::string dateStr = FormatDateYyyyMmDd(row.UnixTimestampSec);

  // If MaxTotalBytes is tighter than ActiveFileBytes + line.size() on a single active file, rotate first so quota can
  // evict old chunks
  if (_CsvFile != nullptr && _Cfg.MaxTotalBytes > 0U && (_ActiveFileBytes + line.size() > _Cfg.MaxTotalBytes)) {
    CloseActiveCsvFile();
    ++_RotationSeq;
    _CsvRotations.fetch_add(1, std::memory_order_relaxed);
  }

  if (!OpenOrRotateCsvFile(dateStr, row.UnixTimestampSec, line.size())) {
    return;
  }

  const std::size_t written = std::fwrite(line.data(), 1, line.size(), _CsvFile);
  if (written != line.size() || std::fflush(_CsvFile) != 0) {
    _DiskWriteErrors.fetch_add(1, std::memory_order_relaxed);
    CloseActiveCsvFile();
    LogRateLimitedDiskWarning(row.UnixTimestampSec, "CSV row write/flush failed (disk full?)");
    return;
  }

  _ActiveFileBytes += written;
  _CsvRowsWritten.fetch_add(1, std::memory_order_relaxed);
  ++_RowsSinceQuotaScan;
  if (_RowsSinceQuotaScan >= kQuotaScanCadenceRows) {
    _RowsSinceQuotaScan = 0;
    EnforceQuotaAndRetention(row.UnixTimestampSec, 0);
  }
}

} // namespace gh
