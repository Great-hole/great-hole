#include "LuaLibCommon.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <lua.hpp>

#include "Coroutine.hpp"
#include "EndpointTcpPool.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "ErrorCode.hpp"
#include "MultiConnScheduler.hpp"
#include "Resolver.hpp"
#include "ResolverCombinedEndpoint.hpp"
#include "ResolverHelper.hpp"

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

auto ReadOptInt(lua_State* lua, int tableIdx, const char* key, int defaultVal) -> int {
  lua_getfield(lua, tableIdx, key);
  if (lua_isnil(lua, -1)) {
    lua_pop(lua, 1);
    return defaultVal;
  }
  const auto val = static_cast<int>(SafeCheckInteger(lua, -1));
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

auto ParsePoolConfig(lua_State* lua, int idx) -> TcpPoolConfig {
  TcpPoolConfig cfg{};
  if (lua_gettop(lua) < idx || lua_isnil(lua, idx)) {
    return cfg;
  }
  SafeCheckType(lua, idx, LUA_TTABLE);
  cfg.Bbr = ReadOptBool(lua, idx, "bbr", cfg.Bbr);
  lua_getfield(lua, idx, "cipher");
  if (!lua_isnil(lua, -1)) {
    cfg.Cipher = ParseTransportCipher(SafeCheckString(lua, -1));
  }
  lua_pop(lua, 1);
  cfg.ObfuscateLength = ReadOptBool(lua, idx, "obfuscate_length", cfg.ObfuscateLength);
  cfg.TarpitMinMs = ReadOptUint32(lua, idx, "tarpit_min_ms", cfg.TarpitMinMs);
  cfg.TarpitMaxMs = ReadOptUint32(lua, idx, "tarpit_max_ms", cfg.TarpitMaxMs);
  cfg.MaxTarpitConns =
      static_cast<std::size_t>(ReadOptUint32(lua, idx, "max_tarpit_conns", static_cast<uint32_t>(cfg.MaxTarpitConns)));
  cfg.ReplayWindowSec = ReadOptUint32(lua, idx, "replay_window_sec", cfg.ReplayWindowSec);
  cfg.MaxServerConns =
      static_cast<std::size_t>(ReadOptUint32(lua, idx, "max_server_conns", static_cast<uint32_t>(cfg.MaxServerConns)));
  cfg.HandshakeTimeoutMs = ReadOptUint32(lua, idx, "handshake_timeout_ms", cfg.HandshakeTimeoutMs);
  return cfg;
}

auto ParseChannelConfig(lua_State* lua, int idx) -> TcpPoolChannelConfig {
  TcpPoolChannelConfig cfg{};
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
  cfg.PrioMaxUnsent = ReadOptInt(lua, idx, "prio_max_unsent", cfg.PrioMaxUnsent);
  cfg.TcpMaxUnsent = ReadOptInt(lua, idx, "tcp_max_unsent", cfg.TcpMaxUnsent);
  cfg.UdpMaxUnsent = ReadOptInt(lua, idx, "udp_max_unsent", cfg.UdpMaxUnsent);
  cfg.UdpSpillover = ReadOptInt(lua, idx, "udp_spillover", cfg.UdpSpillover);
  cfg.KeepaliveMs = ReadOptUint32(lua, idx, "keepalive_ms", cfg.KeepaliveMs);
  cfg.TimeoutMs = ReadOptUint32(lua, idx, "timeout_ms", cfg.TimeoutMs);
  cfg.StallMinMs = ReadOptUint32(lua, idx, "stall_min_ms", cfg.StallMinMs);
  cfg.RotateSec = ReadOptUint32(lua, idx, "rotate_sec", cfg.RotateSec);
  cfg.RecvBuf = ReadOptInt(lua, idx, "recv_buf", cfg.RecvBuf);
  cfg.SendBuf = ReadOptInt(lua, idx, "send_buf", cfg.SendBuf);
  return cfg;
}

void TcpPoolStart(lua_State* lua) {
  auto& pool = *LuaTcpPool::Get(lua, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));

  interface.ScheduleResult([pool](this auto /*self*/, lua_State* /*lua*/,
                                  int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    const ErrorCode err = co_await pool->Start();
    if (err) {
      co_return std::unexpected("tcp_pool start error: " + err.message());
    }
    co_return 0;
  });
}

void TcpPoolStop(lua_State* lua) {
  auto& pool = *LuaTcpPool::Get(lua, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));

  interface.Schedule([pool](this auto /*self*/, lua_State* /*lua*/, int /*nres*/) -> Omni::Fiber::Coroutine<int> {
    co_await pool->Stop();
    co_return 0;
  });
}

// pool:create_channel(psk [, host_or_endpoint [, port_or_opts [, opts]]])
void TcpPoolCreateChannel(lua_State* lua) {
  const int top = lua_gettop(lua);
  if (top < 2 || top > 5) {
    throw std::runtime_error("tcp_pool:create_channel: invalid number of arguments");
  }

  auto& pool = *LuaTcpPool::Get(lua, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));

  std::size_t pskLen = 0;
  const char* pskPtr = SafeCheckLString(lua, 2, &pskLen);
  if (pskLen < 16U || pskPtr == nullptr) {
    throw std::runtime_error("tcp_pool:create_channel: psk must be at least 16 bytes");
  }
  const auto pskSpan = std::span<const char>(pskPtr, pskLen);
  std::vector<uint8_t> psk(pskSpan.begin(), pskSpan.end());

  std::shared_ptr<ResolverEndpoint> resolver;
  TcpPoolChannelConfig chCfg{};

  if (top > 5) {
    throw std::runtime_error("tcp_pool:create_channel: too many arguments");
  }
  if (top == 3 && lua_istable(lua, 3)) {
    chCfg = ParseChannelConfig(lua, 3);
  } else if (top >= 3 && lua_isnil(lua, 3)) {
    if (top == 4 && !lua_isnil(lua, 4)) {
      chCfg = ParseChannelConfig(lua, 4);
    } else if (top == 5) {
      if (!lua_isnil(lua, 4)) {
        throw std::runtime_error("tcp_pool:create_channel: port must be nil when host is nil");
      }
      if (!lua_isnil(lua, 5)) {
        chCfg = ParseChannelConfig(lua, 5);
      }
    }
  } else if (top >= 3) {
    if (top == 3 || (top == 4 && (lua_istable(lua, 4) || lua_isnil(lua, 4)))) {
      const char* endpointStr = SafeCheckString(lua, 3);
      resolver = FindResolverEndpoint(endpointStr, pool->GetResolveFor());
      if (top == 4 && !lua_isnil(lua, 4)) {
        chCfg = ParseChannelConfig(lua, 4);
      }
    } else {
      const char* host = SafeCheckString(lua, 3);
      SafeCheckAny(lua, 4);
      const char* port = lua_tostring(lua, 4);
      if (port == nullptr) {
        throw std::runtime_error("tcp_pool:create_channel: port must be number or string");
      }
      resolver = std::make_shared<ResolverCombinedEndpoint>(FindResolverIp(host, pool->GetResolveFor()),
                                                            FindResolverPort(port, pool->GetResolveFor()));
      if (top == 5 && !lua_isnil(lua, 5)) {
        chCfg = ParseChannelConfig(lua, 5);
      }
    }
  }

  auto* outChannel = LuaEndpoint::New(lua);
  luaL_getmetatable(lua, LuaEndpoint::GetTypeTag());
  lua_setmetatable(lua, -2);

  interface.Schedule([pool, psk = std::move(psk), resolver = std::move(resolver), chCfg,
                      outChannel](this auto /*self*/, lua_State* /*lua*/, int /*nres*/) -> Omni::Fiber::Coroutine<int> {
    *outChannel = co_await pool->CreateChannel(std::move(psk), std::move(resolver), chCfg);
    co_return 1;
  });
}

auto TcpPoolStats(lua_State* lua) -> int {
  auto& pool = *LuaTcpPool::Get(lua, 1);
  lua_createtable(lua, 0, 2);
  lua_pushinteger(lua, static_cast<lua_Integer>(pool->AuthFailures()));
  lua_setfield(lua, -2, "auth_failures");
  lua_pushinteger(lua, static_cast<lua_Integer>(pool->TarpitActivations()));
  lua_setfield(lua, -2, "tarpit_activations");
  return 1;
}

auto TcpPoolNew(lua_State* lua) -> int {
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));
  const int top = lua_gettop(lua);
  if (top == 0) {
    LuaTcpPool::MakeShared(lua, interface.GetExecutor());
  } else if (top == 1 && lua_istable(lua, 1)) {
    LuaTcpPool::MakeShared(lua, interface.GetExecutor(), ParsePoolConfig(lua, 1));
  } else if (top >= 1 && top <= 2 && lua_isnil(lua, 1)) {
    const auto cfg = (top == 2 && !lua_isnil(lua, 2)) ? ParsePoolConfig(lua, 2) : TcpPoolConfig{};
    LuaTcpPool::MakeShared(lua, interface.GetExecutor(), cfg);
  } else if (top >= 1 && top <= 2) {
    const auto port = static_cast<uint16_t>(SafeCheckInteger(lua, 1));
    const auto bindEp = boost::asio::ip::tcp::endpoint(boost::asio::ip::tcp::v6(), port);
    const auto cfg = (top == 2 && !lua_isnil(lua, 2)) ? ParsePoolConfig(lua, 2) : TcpPoolConfig{};
    LuaTcpPool::MakeShared(lua, interface.GetExecutor(), bindEp, cfg);
  } else {
    throw std::runtime_error("tcp_pool: invalid arguments");
  }

  luaL_getmetatable(lua, LuaTcpPool::GetTypeTag());
  lua_setmetatable(lua, -2);
  return 1;
}

const auto kTcpPoolMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaTcpPool::Gc>},
    {.name = "start", .func = SafeYield<TcpPoolStart>},
    {.name = "stop", .func = SafeYield<TcpPoolStop>},
    {.name = "create_channel", .func = SafeYield<TcpPoolCreateChannel>},
    {.name = "stats", .func = SafeCall<TcpPoolStats>},
    {.name = nullptr, .func = nullptr},
});

} // namespace

void RegisterTcpPool(lua_State* lua, LuaInterface& interface) {
  lua_pushlightuserdata(lua, &interface);
  lua_pushcclosure(lua, SafeCall<TcpPoolNew>, 1);
  lua_setfield(lua, -2, "tcp_pool");

  luaL_newmetatable(lua, LuaTcpPool::GetTypeTag());
  lua_pushvalue(lua, -1);
  lua_setfield(lua, -2, "__index");
  lua_pushlightuserdata(lua, &interface);
  luaL_setfuncs(lua, kTcpPoolMetatable.data(), 1);
  lua_pop(lua, 1);
}

} // namespace gh
