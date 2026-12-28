#include "LuaLibCommon.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

#include <lua.hpp>

#include "FilterChaCha20Poly1305.hpp"
#include "FilterXor.hpp"
#include "TransportAuth.hpp"

namespace gh {

namespace {

const auto kFilterMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaFilter::Gc>},
    {.name = nullptr, .func = nullptr},
});

auto FilterXorNew(lua_State* lua) -> int {
  if (lua_gettop(lua) != 1) {
    throw std::runtime_error("filter_xor: not enough arguments");
  }

  std::size_t len = 0;
  const char* keyStr = lua_tolstring(lua, 1, &len);
  if (len < 32U || keyStr == nullptr) {
    throw std::runtime_error("filter_xor: malformed xor key");
  }

  const auto keySpan = std::span<const char>(keyStr, len);
  LuaFilter::MakeShared<FilterXor>(lua, std::vector<char>(keySpan.begin(), keySpan.end()));
  luaL_getmetatable(lua, LuaFilter::GetTypeTag());
  lua_setmetatable(lua, -2);
  return 1;
}

auto FilterChaCha20Poly1305New(lua_State* lua) -> int {
  const int top = lua_gettop(lua);
  if (top < 1 || top > 2) {
    throw std::runtime_error("filter_chacha20_poly1305: expected (key [, opts])");
  }

  std::size_t keyLen = 0;
  const char* keyPtr = luaL_checklstring(lua, 1, &keyLen);
  if (keyPtr == nullptr || keyLen < kMinTransportPskSize) {
    throw std::runtime_error("filter_chacha20_poly1305: key must be at least 16 bytes");
  }

  FilterChaCha20Poly1305::Options opts{};
  if (top == 2 && !lua_isnil(lua, 2)) {
    luaL_checktype(lua, 2, LUA_TTABLE);
    lua_getfield(lua, 2, "replay_protection");
    if (!lua_isnil(lua, -1)) {
      opts.ReplayProtection = (lua_toboolean(lua, -1) != 0);
    }
    lua_pop(lua, 1);
  }

  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  const std::span<const uint8_t> keyBytes(reinterpret_cast<const uint8_t*>(keyPtr), keyLen);
  LuaFilter::MakeShared<FilterChaCha20Poly1305>(lua, keyBytes, opts);
  luaL_getmetatable(lua, LuaFilter::GetTypeTag());
  lua_setmetatable(lua, -2);
  return 1;
}

} // namespace

void RegisterFilter(lua_State* lua, LuaInterface& /*interface*/) {
  lua_pushcfunction(lua, SafeCall<FilterXorNew>);
  lua_setfield(lua, -2, "filter_xor");

  lua_pushcfunction(lua, SafeCall<FilterChaCha20Poly1305New>);
  lua_setfield(lua, -2, "filter_chacha20_poly1305");

  luaL_newmetatable(lua, LuaFilter::GetTypeTag());
  lua_pushvalue(lua, -1);
  lua_setfield(lua, -2, "__index");
  luaL_setfuncs(lua, kFilterMetatable.data(), 0);
  lua_pop(lua, 1);
}

} // namespace gh
