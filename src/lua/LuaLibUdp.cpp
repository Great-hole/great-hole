#include "LuaLibCommon.hpp"
#include <optional>

#include <memory>
#include <stdexcept>
#include <utility>

#include <boost/asio.hpp>

#include "EndpointUdp.hpp"
#include "ErrorCode.hpp"
#include "ResolverCombinedEndpoint.hpp"
#include "ResolverHelper.hpp"

namespace gh {

static void UdpCreateChannel(lua_State* L) {
  auto top = lua_gettop(L);
  if (top < 2 || top > 3) {
    throw std::runtime_error("udp_create_channel: invalid number of arguments");
  }

  auto& u = *LuaUdp::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  std::shared_ptr<ResolverEndpoint> resolver;
  if (top == 2) {
    auto input = SafeCheckString(L, 2);
    resolver = FindResolverEndpoint(input, u->GetResolveFor());
  } else {
    auto host = SafeCheckString(L, 2);
    SafeCheckAny(L, 3);
    auto port = lua_tostring(L, 3);
    if (!port) {
      throw std::runtime_error("udp_create_channel: port must be a number or a string");
    }
    resolver = std::make_shared<ResolverCombinedEndpoint>(FindResolverIp(host, u->GetResolveFor()),
                                                          FindResolverPort(port, u->GetResolveFor()));
  }

  auto channel = LuaEndpoint::New(L);
  luaL_getmetatable(L, LuaEndpoint::GetTypeTag());
  lua_setmetatable(L, -2);

  interface.Schedule([u, resolver = std::move(resolver), channel](this auto self, lua_State* L,
                                                                  int nres) -> Omni::Fiber::Coroutine<int> {
    *channel = co_await u->CreateChannel(resolver);
    co_return 1;
  });
}

static void UdpStop(lua_State* L) {
  auto& u = *LuaUdp::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  interface.Schedule([u](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
    co_await u->Stop();
    co_return 0;
  });
}

static void UdpStart(lua_State* L) {
  auto& u = *LuaUdp::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  interface.Schedule([u](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
    ErrorCode err = co_await u->Start();
    if (err) {
      throw std::system_error(err, "udp start error");
    }
    co_return 0;
  });
}

static const struct luaL_Reg kUdpMetatable[] = {{"__gc", SafeCall<LuaUdp::Gc>},
                                                {"create_channel", SafeYield<UdpCreateChannel>},
                                                {"start", SafeYield<UdpStart>},
                                                {"stop", SafeYield<UdpStop>},
                                                {nullptr, nullptr}};

static auto UdpNew(lua_State* L) -> int {
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));
  const int top = lua_gettop(L);
  bool reusePort = false;
  std::optional<int> port;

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
    throw std::runtime_error("udp: invalid arguments");
  }

  std::shared_ptr<Udp>* created = nullptr;
  if (port.has_value()) {
    auto bind = boost::asio::ip::udp::endpoint(boost::asio::ip::udp::v6(), *port);
    created = LuaUdp::MakeShared(L, interface.GetExecutor(), bind);
  } else {
    created = LuaUdp::MakeShared(L, interface.GetExecutor());
  }
  (*created)->SetReusePort(reusePort);

  luaL_getmetatable(L, LuaUdp::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

void RegisterUdp(lua_State* L, LuaInterface& interface) {
  lua_pushlightuserdata(L, &interface);
  lua_pushcclosure(L, SafeCall<UdpNew>, 1);
  lua_setfield(L, -2, "udp");

  luaL_newmetatable(L, LuaUdp::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  lua_pushlightuserdata(L, &interface);
  luaL_setfuncs(L, kUdpMetatable, 1);
  lua_pop(L, 1);
}

} // namespace gh
