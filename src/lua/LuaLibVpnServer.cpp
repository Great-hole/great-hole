#include "LuaLibCommon.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include "ErrorCode.hpp"
#include "FecCodec.hpp"
#include "MuxTransport.hpp"
#include "TransportAuth.hpp"
#include "VpnServer.hpp" // IWYU pragma: keep

namespace gh {

static auto VpnServerNew(lua_State* L) -> int {
  auto& tun = *LuaTunSplitIp::Get(L, 1);

  std::shared_ptr<MuxTransport> transport;
  if (auto* udp = LuaUdpDynMux::TryGet(L, 2)) {
    transport = std::make_shared<UdpDynMuxMuxTransport>(*udp);
  } else if (auto* tcpPool = LuaTcpPool::TryGet(L, 2)) {
    transport = std::make_shared<TcpPoolMuxTransport>(*tcpPool);
  } else if (auto* fakeTcp = LuaFakeTcp::TryGet(L, 2)) {
    transport = std::make_shared<FakeTcpMuxTransport>(*fakeTcp);
  } else {
    throw std::runtime_error("vpn_server: expected UdpDynMux, TcpPool, or FakeTcp as argument #2");
  }

  std::shared_ptr<Filter> filter;
  if (lua_gettop(L) >= 3 && !lua_isnil(L, 3)) {
    filter = *LuaFilter::Get(L, 3);
  }

  std::optional<FecConfig> fecConfig;
  if (lua_gettop(L) >= 4 && !lua_isnil(L, 4)) {
    if (auto* fecSession = LuaFecSession::TryGet(L, 4)) {
      fecConfig = (*fecSession)->GetConfig();
    } else {
      fecConfig = ParseLuaFecConfig(L, 4);
    }
  }

  std::shared_ptr<TunnelStatsLogger> statsLogger;
  if (lua_gettop(L) >= 5 && !lua_isnil(L, 5)) {
    statsLogger = *LuaTunnelStatsLogger::Get(L, 5);
  }

  LuaVpnServer::MakeShared(L, tun, std::move(transport), std::move(filter), fecConfig, std::move(statsLogger));
  luaL_getmetatable(L, LuaVpnServer::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

static auto VpnServerSetStatsLogger(lua_State* L) -> int {
  auto& srv = *LuaVpnServer::Get(L, 1);
  if (lua_gettop(L) < 2 || lua_isnil(L, 2)) {
    srv->SetStatsLogger(nullptr);
  } else {
    srv->SetStatsLogger(*LuaTunnelStatsLogger::Get(L, 2));
  }
  return 0;
}

static void VpnServerRegisterPeer(lua_State* L) {
  auto& srv = *LuaVpnServer::Get(L, 1);
  size_t len = 0;
  auto pskStr = SafeCheckLString(L, 2, &len);
  if (len < kMinTransportPskSize || len > kMaxTransportPskSize) {
    throw std::runtime_error("vpn_server register_peer: psk must be 16..64 bytes");
  }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  const auto* pskBytes = reinterpret_cast<const uint8_t*>(pskStr);
  std::vector<uint8_t> psk(pskBytes, pskBytes + len);

  SafeCheckType(L, 3, LUA_TTABLE);
  std::vector<boost::asio::ip::address_v6> ips;
  auto tableLen = lua_rawlen(L, 3);
  for (unsigned int i = 1; i <= tableLen; ++i) {
    lua_rawgeti(L, 3, i);
    auto ipStr = SafeCheckString(L, -1);
    ips.push_back(GetAddress(ipStr));
    lua_pop(L, 1);
  }

  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));
  interface.Schedule([srv, psk = std::move(psk), ips = std::move(ips)](this auto self, lua_State* L,
                                                                       int nres) -> Omni::Fiber::Coroutine<int> {
    co_await srv->RegisterPeer(psk, ips);
    co_return 0;
  });
}

static void VpnServerUnregisterPeer(lua_State* L) {
  auto& srv = *LuaVpnServer::Get(L, 1);
  size_t len = 0;
  auto pskStr = SafeCheckLString(L, 2, &len);
  if (len < kMinTransportPskSize || len > kMaxTransportPskSize) {
    throw std::runtime_error("vpn_server unregister_peer: psk must be 16..64 bytes");
  }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  const auto* pskBytes = reinterpret_cast<const uint8_t*>(pskStr);
  std::vector<uint8_t> psk(pskBytes, pskBytes + len);

  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));
  interface.Schedule(
      [srv, psk = std::move(psk)](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
        co_await srv->UnregisterPeer(psk);
        co_return 0;
      });
}

static void VpnServerStart(lua_State* L) {
  auto& srv = *LuaVpnServer::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  interface.Schedule([srv](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
    ErrorCode err = co_await srv->Start();
    if (err) {
      throw std::system_error(err, "vpn_server start error");
    }
    co_return 0;
  });
}

static void VpnServerStop(lua_State* L) {
  auto& srv = *LuaVpnServer::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  interface.Schedule([srv](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
    co_await srv->Stop();
    co_return 0;
  });
}

static auto VpnServerAsUdpDynMuxChannelNotification(lua_State* L) -> int {
  auto vpn = *LuaVpnServer::Get(L, 1);
  LuaChannelNotification::New(L, vpn);
  luaL_getmetatable(L, LuaChannelNotification::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

static auto VpnServerSnapshot(lua_State* L) -> int {
  auto& srv = *LuaVpnServer::Get(L, 1);
  auto snapshot = srv->GetPipelineGraph();
  if (!snapshot.has_value()) {
    lua_pushnil(L);
    return 1;
  }
  PushGraphSnapshot(L, *snapshot);
  return 1;
}

static const struct luaL_Reg kVpnServerMetatable[] = {
    {"__gc", SafeCall<LuaVpnServer::Gc>},
    {"register_peer", SafeYield<VpnServerRegisterPeer>},
    {"unregister_peer", SafeYield<VpnServerUnregisterPeer>},
    {"as_udp_dyn_mux_channel_notification", SafeCall<VpnServerAsUdpDynMuxChannelNotification>},
    {"set_stats_logger", SafeCall<VpnServerSetStatsLogger>},
    {"snapshot", SafeCall<VpnServerSnapshot>},
    {"start", SafeYield<VpnServerStart>},
    {"stop", SafeYield<VpnServerStop>},
    {nullptr, nullptr}};

void RegisterVpnServer(lua_State* L, LuaInterface& interface) {
  lua_pushlightuserdata(L, &interface);
  lua_pushcclosure(L, SafeCall<VpnServerNew>, 1);
  lua_setfield(L, -2, "vpn_server");

  luaL_newmetatable(L, LuaVpnServer::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  lua_pushlightuserdata(L, &interface);
  luaL_setfuncs(L, kVpnServerMetatable, 1);
  lua_pop(L, 1);

  static const struct luaL_Reg kChannelNotificationMetatable[] = {{"__gc", SafeCall<LuaChannelNotification::Gc>},
                                                                  {nullptr, nullptr}};

  luaL_newmetatable(L, LuaChannelNotification::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  luaL_setfuncs(L, kChannelNotificationMetatable, 0);
  lua_pop(L, 1);

  RegisterTunnelStats(L, interface);
}

} // namespace gh
