#include "LuaEngine.hpp"

#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>

#include "LuaLib.hpp"

extern const char _binary_init_lua_start[];
extern const char _binary_init_lua_end[];

namespace gh {

auto LuaEngine::RunLoop(lua_State* co) -> Omni::Fiber::Coroutine<void> {
  int nres = 0;
  int status = lua_resume(co, _LuaState.get(), 0, &nres);
  while (true) {
    switch (status) {
    case LUA_YIELD: {
      int resumeArgs = 0;
      try {
        auto res = co_await _Interface.Resume(co, nres);
        if (res.has_value()) {
          lua_pushinteger(co, *res);
          lua_pushboolean(co, 1);
          resumeArgs = *res + 2;
        } else {
          lua_pushlstring(co, res.error().data(), res.error().size());
          lua_pushboolean(co, 0);
          resumeArgs = 2;
        }
      } catch (const std::exception& e) {
        lua_pushstring(co, e.what());
        lua_pushboolean(co, 0);
        resumeArgs = 2;
      } catch (...) {
        lua_pushliteral(co, "unknown C++ exception");
        lua_pushboolean(co, 0);
        resumeArgs = 2;
      }
      status = lua_resume(co, _LuaState.get(), resumeArgs, &nres);
      break;
    }
    case LUA_OK:
      co_return;
    default: {
      const char* err = lua_tostring(co, -1);
      std::string errMsg = err ? err : "Lua runtime error";
      std::cout << errMsg << std::endl;
      throw std::runtime_error(errMsg);
    }
    }
  }
}

auto LuaEngine::InitThread() -> Omni::Fiber::Coroutine<lua_State*> {
  lua_State* co = lua_newthread(_LuaState.get());
  luaL_openlibs(co);
  LuaOpenHole(co, _Interface);

  if (luaL_loadbuffer(co, _binary_init_lua_start, _binary_init_lua_end - _binary_init_lua_start, "internal-lua") !=
      LUA_OK) {
    const char* err = lua_tostring(co, -1);
    std::string errMsg = err ? err : "Failed to load internal lua";
    std::cout << errMsg << std::endl;
    lua_pop(co, 1);
    throw std::runtime_error(errMsg);
  }

  co_await RunLoop(co);
  co_return co;
}

auto LuaEngine::DoFile(const std::string& filename) -> Omni::Fiber::Coroutine<void> {
  lua_State* co = co_await InitThread();

  if (luaL_loadfile(co, filename.c_str()) != LUA_OK) {
    const char* err = lua_tostring(co, -1);
    std::string errMsg = err ? err : "Failed to load start lua";
    std::cout << errMsg << std::endl;
    lua_pop(co, 1);
    throw std::runtime_error(errMsg);
  }

  co_await RunLoop(co);
}

auto LuaEngine::DoString(std::string_view code, const std::string& chunkName) -> Omni::Fiber::Coroutine<void> {
  lua_State* co = co_await InitThread();

  if (luaL_loadbuffer(co, code.data(), code.size(), chunkName.c_str()) != LUA_OK) {
    const char* err = lua_tostring(co, -1);
    std::string errMsg = err ? err : "Failed to load lua string";
    std::cout << errMsg << std::endl;
    lua_pop(co, 1);
    throw std::runtime_error(errMsg);
  }

  co_await RunLoop(co);
}

} // namespace gh