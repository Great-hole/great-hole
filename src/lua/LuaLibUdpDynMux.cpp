#include <limits>
#include "LuaLibCommon.hpp"

#include <algorithm>
#include <memory>
#include <optional>
#include <stdexcept>
#include <utility>

#include <boost/asio.hpp>

#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "ResolverCombinedEndpoint.hpp"
#include "ResolverHelper.hpp"

namespace gh {

namespace {
struct LuaChannelTarget : public UdpDynMux::ChannelNotificationTarget {};
thread_local LuaChannelTarget s_LuaChannelTarget;
} // namespace

static void UdpDynMuxCreateChannel(lua_State* L) {
  auto top = lua_gettop(L);
  if (top < 2 || top > 4) {
    throw std::runtime_error("udp_dyn_mux_create_channel: invalid number of arguments");
  }

  size_t len = 0;
  auto s = SafeCheckLString(L, 2, &len);
  if (len != 16) {
    throw std::runtime_error("udp_dyn_mux_create_channel: psk must be exactly 16 bytes");
  }
  UdpDynMux::PskType psk;
  std::copy_n(reinterpret_cast<const uint8_t*>(s), 16, psk.begin());

  auto& udp = *LuaUdpDynMux::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  std::shared_ptr<ResolverEndpoint> resolver = nullptr;
  if (top == 3) {
    auto input = SafeCheckString(L, 3);
    resolver = FindResolverEndpoint(input, udp->GetResolveFor());
  } else if (top == 4) {
    auto host = SafeCheckString(L, 3);
    SafeCheckAny(L, 4);
    auto port = lua_tostring(L, 4);
    if (!port) {
      throw std::runtime_error("udp_dyn_mux_create_channel: port must be a number or a string");
    }
    resolver = std::make_shared<ResolverCombinedEndpoint>(FindResolverIp(host, udp->GetResolveFor()),
                                                          FindResolverPort(port, udp->GetResolveFor()));
  }

  interface.Schedule([udp, psk, resolver = std::move(resolver)](this auto self, lua_State* L,
                                                                int nres) -> Omni::Fiber::Coroutine<int> {
    auto channel = LuaEndpoint::New(L);
    luaL_getmetatable(L, LuaEndpoint::GetTypeTag());
    lua_setmetatable(L, -2);

    if (resolver) {
      *channel = co_await udp->CreateChannel(psk, s_LuaChannelTarget, resolver);
    } else {
      *channel = co_await udp->CreateChannel(psk, s_LuaChannelTarget);
    }
    co_return 1;
  });
}

static void UdpDynMuxStop(lua_State* L) {
  auto& u = *LuaUdpDynMux::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  interface.Schedule([u](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
    co_await u->Stop();
    co_return 0;
  });
}

static void UdpDynMuxStart(lua_State* L) {
  auto& u = *LuaUdpDynMux::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  interface.Schedule([u](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
    ErrorCode err = co_await u->Start();
    if (err) {
      throw std::system_error(err, "udp_dyn_mux start error");
    }
    co_return 0;
  });
}

static auto UdpDynMuxSetChannelNotification(lua_State* L) -> int {
  auto& u = *LuaUdpDynMux::Get(L, 1);
  auto& notification = **LuaChannelNotification::Get(L, 2);
  u->SetChannelNotification(notification);
  return 0;
}

static void UdpDynMuxRemoveChannel(lua_State* L) {
  auto& udp = *LuaUdpDynMux::Get(L, 1);
  auto& channelEp = *LuaEndpoint::Get(L, 2);
  auto channel = std::dynamic_pointer_cast<UdpDynMux::Channel>(channelEp);
  if (!channel) {
    throw std::runtime_error("udp_dyn_mux remove_channel: invalid channel type");
  }
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));
  interface.Schedule([udp, channel](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
    co_await udp->RemoveChannel(channel);
    co_return 0;
  });
}

static auto UdpDynMuxSetRxIdSharding(lua_State* L) -> int {
  auto& udp = *LuaUdpDynMux::Get(L, 1);
  const auto workerIdx = SafeCheckInteger(L, 2);
  const auto workerCnt = SafeCheckInteger(L, 3);
  if (workerIdx < 0 || workerCnt <= 0 || workerCnt > std::numeric_limits<uint16_t>::max() ||
      workerIdx >= workerCnt) {
    throw std::runtime_error("set_rx_id_sharding: require 0 <= worker_index < worker_count <= 65535");
  }
  udp->SetRxIdSharding(static_cast<uint32_t>(workerIdx), static_cast<uint32_t>(workerCnt));
  return 0;
}

static const struct luaL_Reg kUdpDynMuxMetatable[] = {
    {"__gc", SafeCall<LuaUdpDynMux::Gc>},
    {"create_channel", SafeYield<UdpDynMuxCreateChannel>},
    {"remove_channel", SafeYield<UdpDynMuxRemoveChannel>},
    {"set_channel_notification", SafeCall<UdpDynMuxSetChannelNotification>},
    {"set_rx_id_sharding", SafeCall<UdpDynMuxSetRxIdSharding>},
    {"start", SafeYield<UdpDynMuxStart>},
    {"stop", SafeYield<UdpDynMuxStop>},
    {nullptr, nullptr}};

static auto UdpDynMuxNew(lua_State* L) -> int {
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));
  std::optional<int> port;
  bool reusePort = false;

  const int top = lua_gettop(L);
  if (top == 1 && lua_istable(L, 1)) {
    lua_getfield(L, 1, "reuse_port");
    if (!lua_isnil(L, -1)) {
      reusePort = (lua_toboolean(L, -1) != 0);
    }
    lua_pop(L, 1);
  } else if (top >= 1 && top <= 2) {
    if (!lua_isnil(L, 1)) {
      port = static_cast<int>(SafeCheckInteger(L, 1));
    }
    if (top == 2 && !lua_isnil(L, 2)) {
      SafeCheckType(L, 2, LUA_TTABLE);
      lua_getfield(L, 2, "reuse_port");
      if (!lua_isnil(L, -1)) {
        reusePort = (lua_toboolean(L, -1) != 0);
      }
      lua_pop(L, 1);
    }
  } else if (top > 2) {
    throw std::runtime_error("udp_dyn_mux: too many arguments");
  }

  std::shared_ptr<UdpDynMux>* created = nullptr;
  if (port.has_value()) {
    auto bind = boost::asio::ip::udp::endpoint(boost::asio::ip::udp::v6(), *port);
    created = LuaUdpDynMux::MakeShared(L, interface.GetExecutor(), bind);
  } else {
    created = LuaUdpDynMux::MakeShared(L, interface.GetExecutor());
  }
  (*created)->SetReusePort(reusePort);

  luaL_getmetatable(L, LuaUdpDynMux::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

void RegisterUdpDynMux(lua_State* L, LuaInterface& interface) {
  lua_pushlightuserdata(L, &interface);
  lua_pushcclosure(L, SafeCall<UdpDynMuxNew>, 1);
  lua_setfield(L, -2, "udp_dyn_mux");

  luaL_newmetatable(L, LuaUdpDynMux::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  lua_pushlightuserdata(L, &interface);
  luaL_setfuncs(L, kUdpDynMuxMetatable, 1);
  lua_pop(L, 1);
}

} // namespace gh
