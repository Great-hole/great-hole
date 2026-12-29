#include "LuaLibCommon.hpp"

#include <limits>
#include <memory>
#include <stdexcept>

#include "EndpointTun.hpp"
#include "ErrorCode.hpp"

namespace gh {

static void TunStart(lua_State* L) {
  auto& tun = *LuaTun::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  interface.ScheduleResult([tun](this auto self, lua_State* /*L*/,
                                 int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    ErrorCode err = co_await tun->Start();
    if (err) {
      co_return std::unexpected("tun start error: " + err.message());
    }
    co_return 0;
  });
}

static void TunStop(lua_State* L) {
  auto& tun = *LuaTun::Get(L, 1);
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  interface.Schedule([tun](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
    co_await tun->Stop();
    co_return 0;
  });
}

static const struct luaL_Reg kEndpointMetatable[] = {{"__gc", SafeCall<LuaEndpoint::Gc>}, {nullptr, nullptr}};

static const struct luaL_Reg kTunMetatable[] = {{"__gc", SafeCall<LuaTun::Gc>},
                                                {"start", SafeYield<TunStart>},
                                                {"stop", SafeYield<TunStop>},
                                                {nullptr, nullptr}};

static auto TunNew(lua_State* L) -> int {
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  const int top = lua_gettop(L);
  if (top < 1 || top > 2) {
    throw std::runtime_error("tun: expected (name [, options])");
  }

  const char* name = SafeCheckString(L, 1);
  Tun::Options options{};
  if (top == 2) {
    SafeCheckType(L, 2, LUA_TTABLE);
    lua_getfield(L, 2, "send_buffer_bytes");
    if (!lua_isnil(L, -1)) {
      const lua_Integer sendBufferBytes = SafeCheckInteger(L, -1);
      if (sendBufferBytes <= 0 || sendBufferBytes > std::numeric_limits<int>::max()) {
        lua_pop(L, 1);
        throw std::runtime_error("tun: send_buffer_bytes must be a positive 32-bit integer");
      }
      options.SendBufferBytes = static_cast<int>(sendBufferBytes);
    }
    lua_pop(L, 1);
    lua_getfield(L, 2, "multi_queue");
    if (!lua_isnil(L, -1)) {
      options.MultiQueue = (lua_toboolean(L, -1) != 0);
    }
    lua_pop(L, 1);
  }

  LuaTun::MakeShared(L, interface.GetExecutor(), name, options);
  luaL_getmetatable(L, LuaTun::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

auto IsEndpoint(lua_State* L) -> int {
  lua_pushboolean(L, LuaEndpoint::TryGet(L, 1) != nullptr || LuaTun::TryGet(L, 1) != nullptr);
  return 1;
}

auto CheckLuaEndpoint(lua_State* L, int index) -> std::shared_ptr<Endpoint> {
  if (auto* ep = LuaEndpoint::TryGet(L, index)) {
    return *ep;
  }
  if (auto* tun = LuaTun::TryGet(L, index)) {
    return *tun;
  }
  throw std::runtime_error("expected endpoint");
}

void RegisterEndpoint(lua_State* L, LuaInterface& interface) {
  lua_pushlightuserdata(L, &interface);
  lua_pushcclosure(L, SafeCall<TunNew>, 1);
  lua_setfield(L, -2, "tun");

  lua_pushcfunction(L, SafeCall<IsEndpoint>);
  lua_setfield(L, -2, "is_endpoint");

  luaL_newmetatable(L, LuaEndpoint::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  lua_pushlightuserdata(L, &interface);
  luaL_setfuncs(L, kEndpointMetatable, 1);
  lua_pop(L, 1);

  luaL_newmetatable(L, LuaTun::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  lua_pushlightuserdata(L, &interface);
  luaL_setfuncs(L, kTunMetatable, 1);
  lua_pop(L, 1);
}

} // namespace gh
