#pragma once

#include <cstdint>

#include <boost/asio.hpp>
#include <lua.hpp>

#include "Coroutine.hpp"

namespace gh {

class Cancel;

// Expose C++ interface to lua script
class LuaInterface {
public:
  LuaInterface(boost::asio::any_io_executor executor, Cancel& stopApplication, uint32_t workerId = 1,
               uint32_t workerCount = 1)
      : _Executor(std::move(executor)), _StopApplication(stopApplication), _WorkerId(workerId),
        _WorkerCount(workerCount) {}
  ~LuaInterface() {}

  auto GetExecutor() -> boost::asio::any_io_executor { return _Executor; }
  auto GetStopApplication() -> Cancel& { return _StopApplication; }
  [[nodiscard]] auto GetWorkerId() const noexcept -> uint32_t { return _WorkerId; }
  [[nodiscard]] auto GetWorkerCount() const noexcept -> uint32_t { return _WorkerCount; }

  void Schedule(std::move_only_function<Omni::Fiber::Coroutine<int>(lua_State*, int)>&&);
  auto Resume(lua_State*, int) -> Omni::Fiber::Coroutine<int>;

private:
  boost::asio::any_io_executor _Executor;
  Cancel& _StopApplication;
  uint32_t _WorkerId = 1;
  uint32_t _WorkerCount = 1;
  std::optional<std::move_only_function<Omni::Fiber::Coroutine<int>(lua_State*, int)>> _PendingYield;
};

} // namespace gh
