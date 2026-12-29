#include "LuaLibCommon.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <lua.hpp>

#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointFakeTcp.hpp"
#include "ErrorCode.hpp"
#include "MultiConnScheduler.hpp"
#include "Resolver.hpp"
#include "ResolverCombinedEndpoint.hpp"
#include "ResolverHelper.hpp"
#include "TransportAuth.hpp"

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

auto ReadOptNumber(lua_State* lua, int tableIdx, const char* key, double defaultVal) -> double {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  const double val = SafeCheckNumber(lua, -1);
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

auto ReadOptString(lua_State* lua, int tableIdx, const char* key, const std::string& defaultVal) -> std::string {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  const char* str = SafeCheckString(lua, -1);
  std::string out(str != nullptr ? str : "");
  lua_pop(lua, 1);
  return out;
}

auto ParseFakeTcpConfig(lua_State* lua, int idx) -> FakeTcpConfig {
  FakeTcpConfig cfg{};
  if (lua_gettop(lua) < idx || lua_isnil(lua, idx)) {
    return cfg;
  }
  SafeCheckType(lua, idx, LUA_TTABLE);
  cfg.LocalIp = ReadOptString(lua, idx, "local_ip", cfg.LocalIp);
  cfg.LocalPort = static_cast<uint16_t>(ReadOptUint32(lua, idx, "local_port", cfg.LocalPort));
  cfg.TarpitMinMs = ReadOptUint32(lua, idx, "tarpit_min_ms", cfg.TarpitMinMs);
  cfg.TarpitMaxMs = ReadOptUint32(lua, idx, "tarpit_max_ms", cfg.TarpitMaxMs);
  cfg.MaxTarpitConns =
      static_cast<std::size_t>(ReadOptUint32(lua, idx, "max_tarpit_conns", static_cast<uint32_t>(cfg.MaxTarpitConns)));
  cfg.ReplayWindowSec = ReadOptUint32(lua, idx, "replay_window_sec", cfg.ReplayWindowSec);
  cfg.MaxServerConns =
      static_cast<std::size_t>(ReadOptUint32(lua, idx, "max_server_conns", static_cast<uint32_t>(cfg.MaxServerConns)));
  cfg.HandshakeTimeoutMs = ReadOptUint32(lua, idx, "handshake_timeout_ms", cfg.HandshakeTimeoutMs);
  cfg.VerifyChecksum = ReadOptBool(lua, idx, "verify_checksum", cfg.VerifyChecksum);
  lua_getfield(lua, idx, "cipher");
  if (!lua_isnil(lua, -1)) {
    cfg.Cipher = ParseTransportCipher(SafeCheckString(lua, -1));
  }
  lua_pop(lua, 1);
  cfg.ObfuscateLength = ReadOptBool(lua, idx, "obfuscate_length", cfg.ObfuscateLength);
  return cfg;
}

auto ParseFakeTcpChannelConfig(lua_State* lua, int idx) -> FakeTcpChannelConfig {
  FakeTcpChannelConfig cfg{};
  if (lua_gettop(lua) < idx || lua_isnil(lua, idx)) {
    return cfg;
  }
  SafeCheckType(lua, idx, LUA_TTABLE);
  cfg.Conns = static_cast<std::size_t>(ReadOptUint32(lua, idx, "conns", static_cast<uint32_t>(cfg.Conns)));
  lua_getfield(lua, idx, "affinity");
  if (!lua_isnil(lua, -1)) {
    cfg.Affinity = ParseFlowAffinity(SafeCheckString(lua, -1));
  }
  lua_pop(lua, 1);
  cfg.MaxTxMbps = ReadOptNumber(lua, idx, "max_tx_mbps", cfg.MaxTxMbps);
  cfg.MinTxMbps = ReadOptNumber(lua, idx, "min_tx_mbps", cfg.MinTxMbps);
  cfg.RttInflateMs = ReadOptUint32(lua, idx, "rtt_inflate_ms", cfg.RttInflateMs);
  cfg.InflightCapBytes = ReadOptUint32(lua, idx, "inflight_cap_bytes", cfg.InflightCapBytes);
  cfg.KeepaliveMs = ReadOptUint32(lua, idx, "keepalive_ms", cfg.KeepaliveMs);
  cfg.TimeoutMs = ReadOptUint32(lua, idx, "timeout_ms", cfg.TimeoutMs);
  return cfg;
}

void FakeTcpStart(lua_State* lua) {
  auto& ftcp = *LuaFakeTcp::Get(lua, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));

  interface.ScheduleResult([ftcp](this auto /*self*/, lua_State* /*lua*/,
                                  int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    const ErrorCode err = co_await ftcp->Start();
    if (err) {
      co_return std::unexpected("fake_tcp start error: " + err.message());
    }
    co_return 0;
  });
}

void FakeTcpStop(lua_State* lua) {
  auto& ftcp = *LuaFakeTcp::Get(lua, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));

  interface.Schedule([ftcp](this auto /*self*/, lua_State* /*lua*/, int /*nres*/) -> Omni::Fiber::Coroutine<int> {
    co_await ftcp->Stop();
    co_return 0;
  });
}

// ftcp:create_channel(psk [, host_or_endpoint [, port_or_opts [, opts]]])
void FakeTcpCreateChannel(lua_State* lua) {
  const int top = lua_gettop(lua);
  if (top < 2 || top > 5) {
    throw std::runtime_error("fake_tcp:create_channel: invalid number of arguments");
  }

  auto& ftcp = *LuaFakeTcp::Get(lua, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));

  std::size_t pskLen = 0;
  const char* pskPtr = SafeCheckLString(lua, 2, &pskLen);
  if (pskLen < kMinTransportPskSize || pskPtr == nullptr) {
    throw std::runtime_error("fake_tcp:create_channel: psk must be at least 16 bytes");
  }
  const auto pskSpan = std::span<const char>(pskPtr, pskLen);
  std::vector<uint8_t> psk(pskSpan.begin(), pskSpan.end());

  std::shared_ptr<ResolverEndpoint> resolver;
  FakeTcpChannelConfig chCfg{};

  if (top > 5) {
    throw std::runtime_error("fake_tcp:create_channel: too many arguments");
  }
  if (top == 3 && lua_istable(lua, 3)) {
    chCfg = ParseFakeTcpChannelConfig(lua, 3);
  } else if (top >= 3 && lua_isnil(lua, 3)) {
    if (top == 4 && !lua_isnil(lua, 4)) {
      chCfg = ParseFakeTcpChannelConfig(lua, 4);
    } else if (top == 5) {
      if (!lua_isnil(lua, 4)) {
        throw std::runtime_error("fake_tcp:create_channel: port must be nil when host is nil");
      }
      if (!lua_isnil(lua, 5)) {
        chCfg = ParseFakeTcpChannelConfig(lua, 5);
      }
    }
  } else if (top >= 3) {
    if (top == 3 || (top == 4 && (lua_istable(lua, 4) || lua_isnil(lua, 4)))) {
      const char* endpointStr = SafeCheckString(lua, 3);
      resolver = FindResolverEndpoint(endpointStr, ftcp->GetResolveFor());
      if (top == 4 && !lua_isnil(lua, 4)) {
        chCfg = ParseFakeTcpChannelConfig(lua, 4);
      }
    } else {
      const char* host = SafeCheckString(lua, 3);
      SafeCheckAny(lua, 4);
      const char* port = lua_tostring(lua, 4);
      if (port == nullptr) {
        throw std::runtime_error("fake_tcp:create_channel: port must be number or string");
      }
      resolver = std::make_shared<ResolverCombinedEndpoint>(FindResolverIp(host, ftcp->GetResolveFor()),
                                                            FindResolverPort(port, ftcp->GetResolveFor()));
      if (top == 5 && !lua_isnil(lua, 5)) {
        chCfg = ParseFakeTcpChannelConfig(lua, 5);
      }
    }
  }

  auto* outChannel = LuaEndpoint::New(lua);
  luaL_getmetatable(lua, LuaEndpoint::GetTypeTag());
  lua_setmetatable(lua, -2);

  interface.Schedule([ftcp, psk = std::move(psk), resolver = std::move(resolver), chCfg,
                      outChannel](this auto /*self*/, lua_State* /*lua*/, int /*nres*/) -> Omni::Fiber::Coroutine<int> {
    *outChannel = co_await ftcp->CreateChannel(psk, resolver, chCfg);
    co_return 1;
  });
}

auto FakeTcpStats(lua_State* lua) -> int {
  auto& ftcp = *LuaFakeTcp::Get(lua, 1);
  lua_createtable(lua, 0, 2);
  lua_pushinteger(lua, static_cast<lua_Integer>(ftcp->AuthFailures()));
  lua_setfield(lua, -2, "auth_failures");
  lua_pushinteger(lua, static_cast<lua_Integer>(ftcp->TarpitActivations()));
  lua_setfield(lua, -2, "tarpit_activations");
  return 1;
}

// hole.fake_tcp([carrier_endpoint,] [opts])
auto FakeTcpNew(lua_State* lua) -> int {
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));
  const int top = lua_gettop(lua);
  if (top == 0) {
    LuaFakeTcp::MakeShared(lua, interface.GetExecutor());
  } else if (top == 1 && lua_istable(lua, 1)) {
    LuaFakeTcp::MakeShared(lua, interface.GetExecutor(), ParseFakeTcpConfig(lua, 1));
  } else if (top >= 1 && top <= 2) {
    std::shared_ptr<Endpoint> carrier;
    if (!lua_isnil(lua, 1)) {
      carrier = CheckLuaEndpoint(lua, 1);
    }
    const auto cfg = (top == 2 && !lua_isnil(lua, 2)) ? ParseFakeTcpConfig(lua, 2) : FakeTcpConfig{};
    LuaFakeTcp::MakeShared(lua, interface.GetExecutor(), std::move(carrier), cfg);
  } else {
    throw std::runtime_error("fake_tcp: invalid arguments");
  }

  luaL_getmetatable(lua, LuaFakeTcp::GetTypeTag());
  lua_setmetatable(lua, -2);
  return 1;
}

const auto kFakeTcpMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaFakeTcp::Gc>},
    {.name = "start", .func = SafeYield<FakeTcpStart>},
    {.name = "stop", .func = SafeYield<FakeTcpStop>},
    {.name = "create_channel", .func = SafeYield<FakeTcpCreateChannel>},
    {.name = "stats", .func = SafeCall<FakeTcpStats>},
    {.name = nullptr, .func = nullptr},
});

} // namespace

void RegisterFakeTcp(lua_State* lua, LuaInterface& interface) {
  lua_pushlightuserdata(lua, &interface);
  lua_pushcclosure(lua, SafeCall<FakeTcpNew>, 1);
  lua_setfield(lua, -2, "fake_tcp");

  luaL_newmetatable(lua, LuaFakeTcp::GetTypeTag());
  lua_pushvalue(lua, -1);
  lua_setfield(lua, -2, "__index");
  lua_pushlightuserdata(lua, &interface);
  luaL_setfuncs(lua, kFakeTcpMetatable.data(), 1);
  lua_pop(lua, 1);
}

} // namespace gh
