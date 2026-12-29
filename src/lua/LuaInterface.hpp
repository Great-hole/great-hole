#pragma once

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <utility>

#include <boost/asio.hpp>
#include <lua.hpp>

#include "Coroutine.hpp"

namespace gh {

class Cancel;

// Expose C++ interface to lua script
class LuaInterface {
public:
  using ScheduledTask = std::move_only_function<Omni::Fiber::Coroutine<int>(lua_State*, int)>;
  using ScheduledResultTask =
      std::move_only_function<Omni::Fiber::Coroutine<std::expected<int, std::string>>(lua_State*, int)>;

  LuaInterface(boost::asio::any_io_executor executor, Cancel& stopApplication, uint32_t workerId = 1,
               uint32_t workerCount = 1)
      : _Executor(std::move(executor)), _StopApplication(stopApplication), _WorkerId(workerId),
        _WorkerCount(workerCount) {}
  ~LuaInterface() {}

  auto GetExecutor() -> boost::asio::any_io_executor { return _Executor; }
  auto GetStopApplication() -> Cancel& { return _StopApplication; }
  [[nodiscard]] auto GetWorkerId() const noexcept -> uint32_t { return _WorkerId; }
  [[nodiscard]] auto GetWorkerCount() const noexcept -> uint32_t { return _WorkerCount; }

  void Schedule(ScheduledTask&&);
  void ScheduleResult(ScheduledResultTask&&);
  auto Resume(lua_State*, int) -> Omni::Fiber::Coroutine<std::expected<int, std::string>>;

private:
  boost::asio::any_io_executor _Executor;
  Cancel& _StopApplication;
  uint32_t _WorkerId = 1;
  uint32_t _WorkerCount = 1;
  std::optional<ScheduledResultTask> _PendingYield;
};

} // namespace gh
