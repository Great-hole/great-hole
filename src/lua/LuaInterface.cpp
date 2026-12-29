#include "LuaInterface.hpp"

#include <cassert>
#include <exception>
#include <utility>

#include "Coroutine.hpp"

namespace gh {

void LuaInterface::Schedule(ScheduledTask&& task) {
  assert(!_PendingYield.has_value());
  _PendingYield.emplace([inner = std::move(task)](lua_State* L, int nres) mutable
                        -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    try {
      co_return co_await inner(L, nres);
    } catch (const std::exception& e) {
      co_return std::unexpected(std::string(e.what()));
    } catch (...) {
      co_return std::unexpected(std::string("unknown C++ exception"));
    }
  });
}

void LuaInterface::ScheduleResult(ScheduledResultTask&& task) {
  assert(!_PendingYield.has_value());
  _PendingYield.emplace(std::move(task));
}

auto LuaInterface::Resume(lua_State* L, int nres) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
  assert(_PendingYield.has_value());
  co_return co_await std::exchange(_PendingYield, std::nullopt).value()(L, nres);
}

} // namespace gh
