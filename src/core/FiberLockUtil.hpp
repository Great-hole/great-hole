#pragma once

#include <memory>
#include <utility>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Mutex.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"

namespace gh {

// Acquires mutex while remaining responsive to cancel; returns nullptr if cancelled before acquisition.
inline auto AcquireCancellableLock(Omni::Fiber::Mutex& mutex, Cancel& cancel)
    -> Omni::Fiber::Coroutine<std::unique_ptr<Omni::Fiber::LockGuard>> {
  std::unique_ptr<Omni::Fiber::LockGuard> guard;
  while (!guard) {
    if (cancel.IsTriggered()) {
      co_return nullptr;
    }
    auto [cancelFired, lockRes] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(mutex, [](std::unique_ptr<Omni::Fiber::LockGuard> g) { return g; }));
    if (cancelFired) {
      co_return nullptr;
    }
    if (lockRes.has_value()) {
      guard = std::move(lockRes.value());
    }
  }
  co_return guard;
}

} // namespace gh
