#include "LuaLibCommon.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>

#include <lua.hpp>

#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointFakeTcp.hpp"
#include "EndpointNode.hpp"
#include "EndpointTcpPool.hpp"
#include "ErrorCode.hpp"
#include "FecCodec.hpp"
#include "FecNodes.hpp"
#include "TunnelStatsLogger.hpp"
#include "VpnServer.hpp"

namespace gh {

namespace {

constexpr uint64_t kBytesPerMiB = 1024ULL * 1024ULL;

auto ReadOptBoolField(lua_State* lua, int tableIdx, const char* key, bool defaultVal) -> bool {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  const bool val = (lua_toboolean(lua, -1) != 0);
  lua_pop(lua, 1);
  return val;
}

auto ReadOptU32Field(lua_State* lua, int tableIdx, const char* key, uint32_t defaultVal) -> uint32_t {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  const auto val = static_cast<uint32_t>(SafeCheckInteger(lua, -1));
  lua_pop(lua, 1);
  return val;
}

auto ReadOptU64Field(lua_State* lua, int tableIdx, const char* key, uint64_t defaultVal) -> uint64_t {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  const auto val = static_cast<uint64_t>(SafeCheckInteger(lua, -1));
  lua_pop(lua, 1);
  return val;
}

auto ReadOptStringField(lua_State* lua, int tableIdx, const char* key, const std::string& defaultVal) -> std::string {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  std::size_t len = 0;
  const char* str = SafeCheckLString(lua, -1, &len);
  std::string out(str, len);
  lua_pop(lua, 1);
  return out;
}

auto ParseStatsConfig(lua_State* lua, int index) -> TunnelStatsConfig {
  TunnelStatsConfig cfg{};
  if (lua_gettop(lua) >= index && !lua_isnil(lua, index)) {
    SafeCheckType(lua, index, LUA_TTABLE);
    cfg.Enabled = ReadOptBoolField(lua, index, "enabled", cfg.Enabled);
    cfg.IntervalMs = ReadOptU32Field(lua, index, "interval_ms", cfg.IntervalMs);
    cfg.SystemSampleIntervalMs = ReadOptU32Field(lua, index, "sys_interval_ms", cfg.SystemSampleIntervalMs);
    cfg.CsvEnabled = ReadOptBoolField(lua, index, "csv", cfg.CsvEnabled);
    cfg.CsvDir = ReadOptStringField(lua, index, "csv_dir", cfg.CsvDir);
    cfg.SysInterface = ReadOptStringField(lua, index, "sys_interface", cfg.SysInterface);
    cfg.FilePrefix = ReadOptStringField(lua, index, "prefix", cfg.FilePrefix);
    cfg.EventLog = ReadOptBoolField(lua, index, "event_log", cfg.EventLog);
    cfg.RingBufferEntries = ReadOptU32Field(lua, index, "ring_entries",
                                            ReadOptU32Field(lua, index, "ring_buffer_sec", cfg.RingBufferEntries));
    cfg.KeepDays = ReadOptU32Field(lua, index, "keep_days", ReadOptU32Field(lua, index, "csv_keep_days", cfg.KeepDays));

    lua_getfield(lua, index, "max_file_mb");
    if (!lua_isnil(lua, -1)) {
      cfg.MaxFileBytes = static_cast<uint64_t>(SafeCheckNumber(lua, -1) * static_cast<double>(kBytesPerMiB));
    }
    lua_pop(lua, 1);
    cfg.MaxFileBytes = ReadOptU64Field(lua, index, "max_file_bytes", cfg.MaxFileBytes);

    lua_getfield(lua, index, "max_total_mb");
    if (!lua_isnil(lua, -1)) {
      cfg.MaxTotalBytes = static_cast<uint64_t>(SafeCheckNumber(lua, -1) * static_cast<double>(kBytesPerMiB));
    }
    lua_pop(lua, 1);
    cfg.MaxTotalBytes = ReadOptU64Field(lua, index, "max_total_bytes", cfg.MaxTotalBytes);

    lua_getfield(lua, index, "min_free_mb");
    if (!lua_isnil(lua, -1)) {
      cfg.MinFreeDiskBytes = static_cast<uint64_t>(SafeCheckNumber(lua, -1) * static_cast<double>(kBytesPerMiB));
    }
    lua_pop(lua, 1);
    cfg.MinFreeDiskBytes = ReadOptU64Field(lua, index, "min_free_bytes", cfg.MinFreeDiskBytes);

    lua_getfield(lua, index, "worker_id");
    if (!lua_isnil(lua, -1)) {
      cfg.WorkerId = static_cast<uint32_t>(SafeCheckInteger(lua, -1));
    }
    lua_pop(lua, 1);
    cfg.WorkerCount = ReadOptU32Field(lua, index, "worker_count", cfg.WorkerCount);
  }

  // Auto-detect hole.worker_id / hole.worker_count when running in multi-queue worker mode
  if (!cfg.WorkerId.has_value()) {
    lua_getglobal(lua, "hole");
    if (lua_istable(lua, -1)) {
      lua_getfield(lua, -1, "worker_count");
      if (lua_isinteger(lua, -1)) {
        cfg.WorkerCount = static_cast<uint32_t>(lua_tointeger(lua, -1));
      }
      lua_pop(lua, 1);
      lua_getfield(lua, -1, "worker_id");
      if (lua_isinteger(lua, -1)) {
        cfg.WorkerId = static_cast<uint32_t>(lua_tointeger(lua, -1));
      }
      lua_pop(lua, 1);
    }
    lua_pop(lua, 1);
  }
  return cfg;
}

auto StatsLoggerNew(lua_State* lua) -> int {
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));
  auto cfg = ParseStatsConfig(lua, 1);
  LuaTunnelStatsLogger::MakeShared(lua, interface.GetExecutor(), std::move(cfg));
  luaL_getmetatable(lua, LuaTunnelStatsLogger::GetTypeTag());
  lua_setmetatable(lua, -2);
  return 1;
}

auto IsStatsLogger(lua_State* lua) -> int {
  lua_pushboolean(lua, LuaTunnelStatsLogger::TryGet(lua, 1) != nullptr ? 1 : 0);
  return 1;
}

void StatsLoggerStart(lua_State* lua) {
  auto& stats = *LuaTunnelStatsLogger::Get(lua, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));
  interface.ScheduleResult([stats](this auto /*self*/, lua_State* /*L*/,
                                   int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    const ErrorCode err = co_await stats->Start();
    if (err) {
      co_return std::unexpected("stats_logger start error: " + err.message());
    }
    co_return 0;
  });
}

void StatsLoggerStop(lua_State* lua) {
  auto& stats = *LuaTunnelStatsLogger::Get(lua, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));
  interface.Schedule([stats](this auto /*self*/, lua_State* /*L*/, int /*nres*/) -> Omni::Fiber::Coroutine<int> {
    (void)co_await stats->Stop();
    co_return 0;
  });
}

auto StatsLoggerWatch(lua_State* lua) -> int {
  auto& stats = *LuaTunnelStatsLogger::Get(lua, 1);
  if (auto* fecSess = LuaFecSession::TryGet(lua, 2)) {
    stats->WatchFecSession(*fecSess);
  } else if (auto* fecEnc = LuaFecEncodeNode::TryGet(lua, 2)) {
    stats->WatchFecSession((*fecEnc)->GetSession());
  } else if (auto* fecDec = LuaFecDecodeNode::TryGet(lua, 2)) {
    stats->WatchFecSession((*fecDec)->GetSession());
  } else if (auto* epNode = LuaEndpointNode::TryGet(lua, 2)) {
    stats->WatchEndpointNode(*epNode);
  } else if (auto* tcpPool = LuaTcpPool::TryGet(lua, 2)) {
    stats->WatchTcpPool(*tcpPool);
  } else if (auto* fakeTcp = LuaFakeTcp::TryGet(lua, 2)) {
    stats->WatchFakeTcp(*fakeTcp);
  } else if (auto* vpnSrv = LuaVpnServer::TryGet(lua, 2)) {
    (*vpnSrv)->SetStatsLogger(stats);
  } else {
    stats->WatchEndpoint(CheckLuaEndpoint(lua, 2));
  }
  lua_pushvalue(lua, 1);
  return 1;
}

auto StatsLoggerSampleNow(lua_State* lua) -> int {
  auto& stats = *LuaTunnelStatsLogger::Get(lua, 1);
  std::optional<int64_t> overrideTs;
  if (lua_gettop(lua) >= 2 && !lua_isnil(lua, 2)) {
    overrideTs = static_cast<int64_t>(SafeCheckInteger(lua, 2));
  }
  (void)stats->SampleNow(overrideTs);
  return 0;
}

auto StatsLoggerFlush(lua_State* lua) -> int {
  auto& stats = *LuaTunnelStatsLogger::Get(lua, 1);
  stats->Flush();
  return 0;
}

auto StatsLoggerSnapshot(lua_State* lua) -> int {
  auto& stats = *LuaTunnelStatsLogger::Get(lua, 1);
  const auto health = stats->GetHealthSnapshot();
  const auto latest = stats->GetLatestRow();

  lua_createtable(lua, 0, 24);
  auto setInt = [&](const char* key, uint64_t val) {
    lua_pushinteger(lua, static_cast<lua_Integer>(val));
    lua_setfield(lua, -2, key);
  };
  auto setNum = [&](const char* key, double val) {
    lua_pushnumber(lua, val);
    lua_setfield(lua, -2, key);
  };

  setInt("samples_collected", health.SamplesCollected);
  setInt("csv_rows_written", health.CsvRowsWritten);
  setInt("csv_rotations", health.CsvRotations);
  setInt("csv_files_pruned", health.CsvFilesPruned);
  setInt("disk_circuit_breaks", health.DiskCircuitBreaks);
  setInt("disk_write_errors", health.DiskWriteErrors);
  setInt("queue_dropped_rows", health.QueueDroppedRows);
  lua_pushboolean(lua, health.CircuitBreakerOpen ? 1 : 0);
  lua_setfield(lua, -2, "circuit_breaker_open");
  lua_pushlstring(lua, health.ActiveCsvPath.data(), health.ActiveCsvPath.size());
  lua_setfield(lua, -2, "active_csv_path");

  if (latest.has_value()) {
    setInt("ts", static_cast<uint64_t>(latest->UnixTimestampSec));
    setInt("fwd_pkts", latest->ForwardPackets);
    setInt("bwd_pkts", latest->BackwardPackets);
    setInt("enc_src", latest->EncSrc);
    setInt("enc_repair", latest->EncRepair);
    setInt("dec_src", latest->DecSrc);
    setInt("dec_missing", latest->DecMissing);
    setInt("recover_shards", latest->RecoverShards);
    setInt("recover_abandoned", latest->RecoverAbandoned);
    setNum("loss_rate", latest->WireLossRate);
    setNum("overhead", latest->Overhead);
    setInt("transport_tx_pkts", latest->TransportTxPkts);
    setInt("transport_rx_pkts", latest->TransportRxPkts);
    setInt("ready_conns", latest->ReadyConns);
    setInt("aqm_drops", latest->AqmDrops);
    setInt("ooo_deliveries", latest->OooDeliveries);
    setInt("sack_hole_patches", latest->SackHolePatches);
    setInt("vm_rss_kb", latest->VmRssKb);
  }
  return 1;
}

const auto kStatsLoggerMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaTunnelStatsLogger::Gc>},
    {.name = "start", .func = SafeYield<StatsLoggerStart>},
    {.name = "stop", .func = SafeYield<StatsLoggerStop>},
    {.name = "watch", .func = SafeCall<StatsLoggerWatch>},
    {.name = "sample_now", .func = SafeCall<StatsLoggerSampleNow>},
    {.name = "flush", .func = SafeCall<StatsLoggerFlush>},
    {.name = "snapshot", .func = SafeCall<StatsLoggerSnapshot>},
    {.name = "stats", .func = SafeCall<StatsLoggerSnapshot>},
    {.name = nullptr, .func = nullptr},
});

} // namespace

void RegisterTunnelStats(lua_State* L, LuaInterface& interface) {
  lua_pushlightuserdata(L, &interface);
  lua_pushcclosure(L, SafeCall<StatsLoggerNew>, 1);
  lua_setfield(L, -2, "stats_logger");

  // Alias matching legacy fork scripts
  lua_pushlightuserdata(L, &interface);
  lua_pushcclosure(L, SafeCall<StatsLoggerNew>, 1);
  lua_setfield(L, -2, "fec_stats");

  lua_pushcfunction(L, SafeCall<IsStatsLogger>);
  lua_setfield(L, -2, "is_stats_logger");

  luaL_newmetatable(L, LuaTunnelStatsLogger::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  lua_pushlightuserdata(L, &interface);
  luaL_setfuncs(L, kStatsLoggerMetatable.data(), 1);
  lua_pop(L, 1);
}

} // namespace gh
