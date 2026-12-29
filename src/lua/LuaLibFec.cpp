#include "LuaLibCommon.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <lua.hpp>

#include "AdaptiveOverhead.hpp"
#include "FecCodec.hpp"
#include "FecConfig.hpp"
#include "FecNodes.hpp"
#include "LossSimulator.hpp"
#include "PipelineNode.hpp"

namespace gh {

namespace {

auto ReadOptUint32(lua_State* lua, int tableIdx, const char* key, uint32_t defaultVal) -> uint32_t {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  const auto val = static_cast<uint32_t>(SafeCheckInteger(lua, -1));
  lua_pop(lua, 1);
  return val;
}

auto ReadOptFloat(lua_State* lua, int tableIdx, const char* key, float defaultVal) -> float {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  const auto val = static_cast<float>(SafeCheckNumber(lua, -1));
  lua_pop(lua, 1);
  return val;
}

auto ReadOptBool(lua_State* lua, int tableIdx, const char* key, bool defaultVal) -> bool {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  const bool val = (lua_toboolean(lua, -1) != 0);
  lua_pop(lua, 1);
  return val;
}

auto ParseAlgoOption(lua_State* lua, int tableIdx, uint8_t defaultAlgo) -> uint8_t {
  lua_getfield(lua, tableIdx, "algo");
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultAlgo;
  }
  uint8_t result = defaultAlgo;
  if (lua_isinteger(lua, -1)) {
    result = static_cast<uint8_t>(lua_tointeger(lua, -1));
  } else if (lua_isstring(lua, -1)) {
    const std::string_view name = lua_tostring(lua, -1);
    if (name == "static") {
      result = static_cast<uint8_t>(OverheadAlgo::kStatic);
    } else if (name == "ewma_static") {
      result = static_cast<uint8_t>(OverheadAlgo::kEwmaStatic);
    } else if (name == "ewma_dynamic") {
      result = static_cast<uint8_t>(OverheadAlgo::kEwmaDynamic);
    } else if (name == "pi") {
      result = static_cast<uint8_t>(OverheadAlgo::kPi);
    } else if (name == "mimd") {
      result = static_cast<uint8_t>(OverheadAlgo::kMimd);
    } else if (name == "quantile") {
      result = static_cast<uint8_t>(OverheadAlgo::kQuantile);
    } else if (name == "burst_aware") {
      result = static_cast<uint8_t>(OverheadAlgo::kBurstAware);
    } else if (name == "gradient") {
      result = static_cast<uint8_t>(OverheadAlgo::kGradient);
    } else {
      lua_pop(lua, 1);
      throw std::runtime_error("fec_session: unknown algo name");
    }
  } else {
    lua_pop(lua, 1);
    throw std::runtime_error("fec_session: algo must be integer or string");
  }
  lua_pop(lua, 1);
  return result;
}

auto ParseLossPatternOption(lua_State* lua, int tableIdx) -> uint8_t {
  lua_getfield(lua, tableIdx, "pattern");
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return 0;
  }
  uint8_t result = 0;
  if (lua_isinteger(lua, -1)) {
    result = static_cast<uint8_t>(lua_tointeger(lua, -1));
  } else if (lua_isstring(lua, -1)) {
    const std::string_view name = lua_tostring(lua, -1);
    if (name == "disabled") {
      result = static_cast<uint8_t>(LossModel::kDisabled);
    } else if (name == "bernoulli") {
      result = static_cast<uint8_t>(LossModel::kBernoulli);
    } else if (name == "gilbert") {
      result = static_cast<uint8_t>(LossModel::kGilbert);
    } else if (name == "gilbert_elliott") {
      result = static_cast<uint8_t>(LossModel::kGilbertElliott);
    } else if (name == "sinusoidal") {
      result = static_cast<uint8_t>(LossModel::kSinusoidal);
    } else if (name == "step") {
      result = static_cast<uint8_t>(LossModel::kStep);
    } else if (name == "congestion_wave") {
      result = static_cast<uint8_t>(LossModel::kCongestionWave);
    } else {
      lua_pop(lua, 1);
      throw std::runtime_error("filter_loss: unknown pattern name");
    }
  } else {
    lua_pop(lua, 1);
    throw std::runtime_error("filter_loss: pattern must be integer or string");
  }
  lua_pop(lua, 1);
  return result;
}

auto ParseFecConfigTable(lua_State* lua, int index) -> FecConfig {
  FecConfig cfg{};
  if (lua_gettop(lua) < index || lua_isnil(lua, index)) {
    return cfg;
  }
  SafeCheckType(lua, index, LUA_TTABLE);
  cfg.TimeoutMs = std::max(ReadOptUint32(lua, index, "timeout_ms", cfg.TimeoutMs), 1U);
  cfg.Overhead = ReadOptFloat(lua, index, "overhead", cfg.Overhead);
  cfg.MaxOverhead = ReadOptFloat(lua, index, "max_overhead", cfg.MaxOverhead);
  cfg.RepeatRatio = ReadOptFloat(lua, index, "repeat_ratio", cfg.RepeatRatio);
  cfg.RepeatRatioMin = ReadOptFloat(lua, index, "repeat_ratio_min", cfg.RepeatRatioMin);
  cfg.RepeatRatioMax = ReadOptFloat(lua, index, "repeat_ratio_max", cfg.RepeatRatioMax);
  cfg.SymbolSize = ReadOptUint32(lua, index, "symbol_size", cfg.SymbolSize);
  cfg.Mtu = ReadOptUint32(lua, index, "mtu", cfg.Mtu);
  cfg.MaxBatch = std::clamp(ReadOptUint32(lua, index, "max_batch", cfg.MaxBatch), 1U, 254U);
  cfg.InterleaveDepth =
      static_cast<uint8_t>(std::clamp(ReadOptUint32(lua, index, "interleave_depth", cfg.InterleaveDepth), 1U, 8U));
  cfg.ReorderHoldMs = ReadOptUint32(lua, index, "reorder_hold_ms", cfg.ReorderHoldMs);
  cfg.PingIntervalMs = ReadOptUint32(lua, index, "ping_interval_ms", cfg.PingIntervalMs);
  cfg.FeedbackTimeoutMs = ReadOptUint32(lua, index, "feedback_timeout_ms", cfg.FeedbackTimeoutMs);
  cfg.FeedbackStaleMs = ReadOptUint32(lua, index, "feedback_stale_ms", cfg.FeedbackStaleMs);
  cfg.PingLossThreshold = ReadOptUint32(lua, index, "ping_loss_threshold", cfg.PingLossThreshold);
  cfg.DecodeTimeoutMs = ReadOptUint32(lua, index, "decode_timeout_ms", cfg.DecodeTimeoutMs);
  cfg.Algo = ParseAlgoOption(lua, index, cfg.Algo);
  cfg.LossWindowGroups = ReadOptUint32(lua, index, "loss_window_groups", cfg.LossWindowGroups);
  cfg.LossAlpha = ReadOptFloat(lua, index, "loss_alpha", cfg.LossAlpha);
  cfg.SafetyMargin = ReadOptFloat(lua, index, "safety_margin", cfg.SafetyMargin);
  cfg.LossDeadband = ReadOptFloat(lua, index, "loss_deadband", cfg.LossDeadband);
  return cfg;
}

void PushFecMetricsTable(lua_State* lua, const FecMetricsSnapshot& snap) {
  lua_createtable(lua, 0, 28);

  auto setInt = [lua](const char* key, uint64_t val) {
    lua_pushinteger(lua, static_cast<lua_Integer>(val));
    lua_setfield(lua, -2, key);
  };
  auto setNum = [lua](const char* key, double val) {
    lua_pushnumber(lua, static_cast<lua_Number>(val));
    lua_setfield(lua, -2, key);
  };

  setInt("enc_source_packets", snap.EncSourcePackets);
  setInt("enc_repair_packets", snap.EncRepairPackets);
  setInt("enc_small_packets", snap.EncSmallPackets);
  setInt("enc_control_packets", snap.EncControlPackets);
  setInt("batch_flushes_full", snap.BatchFlushesFull);
  setInt("batch_flushes_timeout", snap.BatchFlushesTimeout);
  setInt("deadband_suppressions", snap.DeadbandSuppressions);
  setInt("overhead_max_hits", snap.OverheadMaxHits);
  setInt("feedback_stale_timeouts", snap.FeedbackStaleTimeouts);

  setInt("dec_source_packets", snap.DecSourcePackets);
  setInt("dec_small_packets", snap.DecSmallPackets);
  setInt("dec_control_packets", snap.DecControlPackets);
  setInt("dec_duplicates", snap.DecDuplicates);
  setInt("dec_missing_wire", snap.DecMissingWire);
  setInt("reorder_early_arrivals", snap.ReorderEarlyArrivals);

  setInt("recover_attempts", snap.RecoverAttempts);
  setInt("recover_success_batches", snap.RecoverSuccessBatches);
  setInt("recover_restored_packets", snap.RecoverRestoredPackets);
  setInt("recover_failed", snap.RecoverFailed);
  setInt("recover_abandoned", snap.RecoverAbandoned);
  setInt("decode_timeout_cleanups", snap.DecodeTimeoutCleanups);

  setNum("applied_overhead", snap.AppliedOverhead);
  setNum("measured_wire_loss_rate", snap.MeasuredWireLossRate);
  setNum("measured_burst_len", snap.MeasuredBurstLen);
  setNum("peer_loss_rate", snap.PeerLossRate);
  setNum("peer_burst_len", snap.PeerBurstLen);
  setInt("rtt_ewma_us", snap.RttEwmaUs);
  setInt("consecutive_ping_lost", snap.ConsecutivePingLost);
}

// --- FecSession ---

auto FecSessionNew(lua_State* lua) -> int {
  auto cfg = ParseFecConfigTable(lua, 1);
  LuaFecSession::MakeShared(lua, std::move(cfg));
  luaL_getmetatable(lua, LuaFecSession::GetTypeTag());
  lua_setmetatable(lua, -2);
  return 1;
}

auto IsFecSession(lua_State* lua) -> int {
  lua_pushboolean(lua, LuaFecSession::TryGet(lua, 1) != nullptr ? 1 : 0);
  return 1;
}

auto FecSessionStats(lua_State* lua) -> int {
  auto& session = *LuaFecSession::Get(lua, 1);
  PushFecMetricsTable(lua, session->Snapshot());
  return 1;
}

const auto kFecSessionMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaFecSession::Gc>},
    {.name = "stats", .func = SafeCall<FecSessionStats>},
    {.name = nullptr, .func = nullptr},
});

// --- FecEncodeNode ---

auto FecEncodeNodeNew(lua_State* lua) -> int {
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));
  std::string name = SafeCheckString(lua, 1);
  auto& session = *LuaFecSession::Get(lua, 2);
  std::shared_ptr<PipelineSink<Packet>> output;
  if (lua_gettop(lua) >= 3 && !lua_isnil(lua, 3)) {
    output = CheckLuaPipelineNode(lua, 3);
  }
  LuaFecEncodeNode::MakeShared(lua, std::move(name), session, interface.GetExecutor(), std::move(output));
  luaL_getmetatable(lua, LuaFecEncodeNode::GetTypeTag());
  lua_setmetatable(lua, -2);
  return 1;
}

auto FecEncodeNodeSetOutput(lua_State* lua) -> int {
  auto& node = *LuaFecEncodeNode::Get(lua, 1);
  std::shared_ptr<PipelineSink<Packet>> output;
  if (lua_gettop(lua) >= 2 && !lua_isnil(lua, 2)) {
    output = CheckLuaPipelineNode(lua, 2);
  }
  node->SetOutput(std::move(output));
  return 0;
}

auto FecEncodeNodeSetBatchOutput(lua_State* lua) -> int {
  auto& node = *LuaFecEncodeNode::Get(lua, 1);
  std::shared_ptr<PipelineSink<std::span<Packet>>> output;
  if (lua_gettop(lua) >= 2 && !lua_isnil(lua, 2)) {
    output = CheckLuaPipelineBatchNode(lua, 2);
  }
  node->SetBatchOutput(std::move(output));
  return 0;
}

auto FecEncodeNodeStats(lua_State* lua) -> int {
  auto& node = *LuaFecEncodeNode::Get(lua, 1);
  PushFecMetricsTable(lua, node->GetMetricsSnapshot());
  return 1;
}

auto FecEncodeNodeName(lua_State* lua) -> int {
  auto& node = *LuaFecEncodeNode::Get(lua, 1);
  auto name = node->GetName();
  lua_pushlstring(lua, name.data(), name.size());
  return 1;
}

const auto kFecEncodeNodeMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaFecEncodeNode::Gc>},
    {.name = "set_output", .func = SafeCall<FecEncodeNodeSetOutput>},
    {.name = "set_batch_output", .func = SafeCall<FecEncodeNodeSetBatchOutput>},
    {.name = "stats", .func = SafeCall<FecEncodeNodeStats>},
    {.name = "name", .func = SafeCall<FecEncodeNodeName>},
    {.name = nullptr, .func = nullptr},
});

// --- FecDecodeNode ---

auto FecDecodeNodeNew(lua_State* lua) -> int {
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));
  std::string name = SafeCheckString(lua, 1);
  auto& session = *LuaFecSession::Get(lua, 2);
  std::shared_ptr<PipelineSink<Packet>> output;
  if (lua_gettop(lua) >= 3 && !lua_isnil(lua, 3)) {
    output = CheckLuaPipelineNode(lua, 3);
  }
  LuaFecDecodeNode::MakeShared(lua, std::move(name), session, interface.GetExecutor(), std::move(output));
  luaL_getmetatable(lua, LuaFecDecodeNode::GetTypeTag());
  lua_setmetatable(lua, -2);
  return 1;
}

auto FecDecodeNodeSetOutput(lua_State* lua) -> int {
  auto& node = *LuaFecDecodeNode::Get(lua, 1);
  std::shared_ptr<PipelineSink<Packet>> output;
  if (lua_gettop(lua) >= 2 && !lua_isnil(lua, 2)) {
    output = CheckLuaPipelineNode(lua, 2);
  }
  node->SetOutput(std::move(output));
  return 0;
}

auto FecDecodeNodeSetBatchOutput(lua_State* lua) -> int {
  auto& node = *LuaFecDecodeNode::Get(lua, 1);
  std::shared_ptr<PipelineSink<std::span<Packet>>> output;
  if (lua_gettop(lua) >= 2 && !lua_isnil(lua, 2)) {
    output = CheckLuaPipelineBatchNode(lua, 2);
  }
  node->SetBatchOutput(std::move(output));
  return 0;
}

auto FecDecodeNodeStats(lua_State* lua) -> int {
  auto& node = *LuaFecDecodeNode::Get(lua, 1);
  PushFecMetricsTable(lua, node->GetMetricsSnapshot());
  return 1;
}

auto FecDecodeNodeName(lua_State* lua) -> int {
  auto& node = *LuaFecDecodeNode::Get(lua, 1);
  auto name = node->GetName();
  lua_pushlstring(lua, name.data(), name.size());
  return 1;
}

const auto kFecDecodeNodeMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaFecDecodeNode::Gc>},
    {.name = "set_output", .func = SafeCall<FecDecodeNodeSetOutput>},
    {.name = "set_batch_output", .func = SafeCall<FecDecodeNodeSetBatchOutput>},
    {.name = "stats", .func = SafeCall<FecDecodeNodeStats>},
    {.name = "name", .func = SafeCall<FecDecodeNodeName>},
    {.name = nullptr, .func = nullptr},
});

// --- FilterLossSimulator ---

auto FilterLossNew(lua_State* lua) -> int {
  SafeCheckType(lua, 1, LUA_TTABLE);
  LossSimulatorConfig cfg{};
  cfg.Pattern = ParseLossPatternOption(lua, 1);
  cfg.Rate = ReadOptFloat(lua, 1, "rate", 0.0F);
  cfg.Rate2 = ReadOptFloat(lua, 1, "rate2", 0.0F);
  cfg.BurstOrPeriod = ReadOptUint32(lua, 1, "burst", 1U);
  cfg.Seed = ReadOptUint32(lua, 1, "seed", 0U);
  cfg.DropFecControlFrames = ReadOptBool(lua, 1, "drop_control_frames", false);

  LuaFilter::MakeShared<FilterLossSimulator>(lua, cfg);
  luaL_getmetatable(lua, LuaFilter::GetTypeTag());
  lua_setmetatable(lua, -2);
  return 1;
}

} // namespace

auto ParseLuaFecConfig(lua_State* L, int index) -> FecConfig { return ParseFecConfigTable(L, index); }

void RegisterFec(lua_State* lua, LuaInterface& interface) {
  lua_pushcfunction(lua, SafeCall<FecSessionNew>);
  lua_setfield(lua, -2, "fec_session");

  lua_pushcfunction(lua, SafeCall<IsFecSession>);
  lua_setfield(lua, -2, "is_fec_session");

  lua_pushlightuserdata(lua, &interface);
  lua_pushcclosure(lua, SafeCall<FecEncodeNodeNew>, 1);
  lua_setfield(lua, -2, "fec_encode_node");

  lua_pushlightuserdata(lua, &interface);
  lua_pushcclosure(lua, SafeCall<FecDecodeNodeNew>, 1);
  lua_setfield(lua, -2, "fec_decode_node");

  lua_pushcfunction(lua, SafeCall<FilterLossNew>);
  lua_setfield(lua, -2, "filter_loss");

  luaL_newmetatable(lua, LuaFecSession::GetTypeTag());
  lua_pushvalue(lua, -1);
  lua_setfield(lua, -2, "__index");
  luaL_setfuncs(lua, kFecSessionMetatable.data(), 0);
  lua_pop(lua, 1);

  luaL_newmetatable(lua, LuaFecEncodeNode::GetTypeTag());
  lua_pushvalue(lua, -1);
  lua_setfield(lua, -2, "__index");
  luaL_setfuncs(lua, kFecEncodeNodeMetatable.data(), 0);
  lua_pop(lua, 1);

  luaL_newmetatable(lua, LuaFecDecodeNode::GetTypeTag());
  lua_pushvalue(lua, -1);
  lua_setfield(lua, -2, "__index");
  luaL_setfuncs(lua, kFecDecodeNodeMetatable.data(), 0);
  lua_pop(lua, 1);
}

} // namespace gh
