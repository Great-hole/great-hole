#pragma once

#include <expected>
#include <functional>
#include <optional>
#include <string>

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

  explicit LuaInterface(boost::asio::any_io_executor& executor, Cancel& stopApplication)
      : _Executor(executor), _StopApplication(stopApplication) {}
  ~LuaInterface() {}

  auto GetExecutor() -> boost::asio::any_io_executor { return _Executor; }
  auto GetStopApplication() -> Cancel& { return _StopApplication; }

  void Schedule(ScheduledTask&&);
  void ScheduleResult(ScheduledResultTask&&);
  auto Resume(lua_State*, int) -> Omni::Fiber::Coroutine<std::expected<int, std::string>>;

private:
  boost::asio::any_io_executor _Executor;
  Cancel& _StopApplication;
  std::optional<ScheduledResultTask> _PendingYield;
};

} // namespace gh
