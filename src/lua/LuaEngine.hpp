#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include <boost/asio/any_io_executor.hpp>
#include <lua.hpp>

#include "Coroutine.hpp"
#include "LuaInterface.hpp"

namespace gh {

class LuaEngine {
public:
  LuaEngine(boost::asio::any_io_executor executor, Cancel& stopApplication, uint32_t workerId = 1,
            uint32_t workerCount = 1)
      : _Interface(std::move(executor), stopApplication, workerId, workerCount),
        _LuaState(luaL_newstate(), [](lua_State* L) -> void { lua_close(L); }) {
    luaL_openlibs(_LuaState.get());
  }

  auto DoFile(const std::string& filename) -> Omni::Fiber::Coroutine<void>;
  auto DoString(std::string_view code, const std::string& chunkName = "chunk") -> Omni::Fiber::Coroutine<void>;

private:
  LuaInterface _Interface;
  std::unique_ptr<lua_State, void (*)(lua_State* L)> _LuaState;

  auto InitThread() -> Omni::Fiber::Coroutine<lua_State*>;
  auto RunLoop(lua_State* co) -> Omni::Fiber::Coroutine<void>;
};

} // namespace gh
