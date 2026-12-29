#include <limits>
#include "LuaLib.hpp"

#include <lua.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "LuaInterface.hpp"
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

#include "LuaLibCommon.hpp"
#include "MultiQueueWorker.hpp"
#include "StableFlowHash.hpp"

namespace gh {

static void HoleWaitForExit(lua_State* L) {
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  interface.Schedule([&interface](this auto self, lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> {
    co_await interface.GetStopApplication().GetFiberCancelEvent();
    co_return 0;
  });
}

static auto HoleDeriveWorkerPsk(lua_State* lua) -> int {
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(lua, lua_upvalueindex(1)));
  const int top = lua_gettop(lua);
  if (top < 1 || top > 3) {
    throw std::runtime_error("derive_worker_psk: expected (master_psk [, worker_id [, out_len]])");
  }
  std::size_t keyLen = 0;
  const char* keyPtr = SafeCheckLString(lua, 1, &keyLen);
  if (keyPtr == nullptr || keyLen == 0U) {
    throw std::runtime_error("derive_worker_psk: master_psk must not be empty");
  }
  uint32_t workerId = interface.GetWorkerId();
  if (top >= 2 && !lua_isnil(lua, 2)) {
    workerId = static_cast<uint32_t>(SafeCheckInteger(lua, 2));
  }
  std::size_t outLen = keyLen;
  if (top == 3 && !lua_isnil(lua, 3)) {
    outLen = static_cast<std::size_t>(SafeCheckInteger(lua, 3));
  }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  const auto masterSpan = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(keyPtr), keyLen);
  const auto derived = DeriveWorkerSubkey(masterSpan, workerId, outLen);
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  lua_pushlstring(lua, reinterpret_cast<const char*>(derived.data()), derived.size());
  return 1;
}

static auto HoleStableHash(lua_State* lua) -> int {
  std::size_t len = 0;
  const char* ptr = SafeCheckLString(lua, 1, &len);
  uint64_t seed = kDefaultStableHashSeed;
  if (lua_gettop(lua) >= 2 && !lua_isnil(lua, 2)) {
    seed = static_cast<uint64_t>(SafeCheckInteger(lua, 2));
  }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  const auto hash = StableHash64(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ptr), len), seed);
  lua_pushinteger(lua, static_cast<lua_Integer>(hash));
  return 1;
}

static auto HoleJumpHash(lua_State* lua) -> int {
  const auto key = static_cast<uint64_t>(SafeCheckInteger(lua, 1));
  const auto rawBuckets = SafeCheckInteger(lua, 2);
  if (rawBuckets <= 0 || rawBuckets > std::numeric_limits<uint32_t>::max()) {
    throw std::runtime_error("jump_hash: buckets must be in [1, 4294967295]");
  }
  lua_pushinteger(lua, static_cast<lua_Integer>(JumpConsistentHash(key, static_cast<uint32_t>(rawBuckets))));
  return 1;
}

static auto HoleOpen(lua_State* L) -> int {
  auto& interface = *(LuaInterface*)lua_touserdata(L, lua_upvalueindex(1));

  luaL_checkversion(L);

  // Create the module table
  lua_newtable(L);

  // Register wait_for_exit
  lua_pushlightuserdata(L, &interface);
  lua_pushcclosure(L, SafeYield<HoleWaitForExit>, 1);
  lua_setfield(L, -2, "wait_for_exit");

  lua_pushinteger(L, static_cast<lua_Integer>(interface.GetWorkerId()));
  lua_setfield(L, -2, "worker_id");
  lua_pushinteger(L, static_cast<lua_Integer>(interface.GetWorkerCount()));
  lua_setfield(L, -2, "worker_count");
  lua_pushlightuserdata(L, &interface);
  lua_pushcclosure(L, SafeCall<HoleDeriveWorkerPsk>, 1);
  lua_setfield(L, -2, "derive_worker_psk");
  lua_pushcfunction(L, SafeCall<HoleStableHash>);
  lua_setfield(L, -2, "stable_hash");
  lua_pushcfunction(L, SafeCall<HoleJumpHash>);
  lua_setfield(L, -2, "jump_hash");

  // Register all other sub-units
  RegisterFec(L, interface);
  RegisterFilter(L, interface);
  RegisterPipelineGraph(L, interface);
  RegisterEndpoint(L, interface);
  RegisterUdp(L, interface);
  RegisterTcpPool(L, interface);
  RegisterFakeTcp(L, interface);
  RegisterUdpMux(L, interface);
  RegisterUdpDynMux(L, interface);
  RegisterTunSplitIp(L, interface);
  RegisterVpnServer(L, interface);

  return 1;
}

static const char kModuleName[] = "hole";

void LuaOpenHole(lua_State* L, LuaInterface& interface) {
  luaL_getsubtable(L, LUA_REGISTRYINDEX, "_LOADED");
  lua_getfield(L, -1, kModuleName); /* _LOADED[modname] */
  if (!lua_toboolean(L, -1)) {      /* package not already loaded? */
    lua_pop(L, 1);                  /* remove field */
    lua_pushlightuserdata(L, &interface);
    lua_pushcclosure(L, HoleOpen, 1);
    lua_call(L, 0, 1);                /* call 'openf' to open module */
    lua_pushvalue(L, -1);             /* make copy of module (call result) */
    lua_setfield(L, -3, kModuleName); /* _LOADED[modname] = module */
  }
  lua_remove(L, -2);             /* remove _LOADED table */
  lua_setglobal(L, kModuleName); /* _G[modname] = module */
}

} // namespace gh