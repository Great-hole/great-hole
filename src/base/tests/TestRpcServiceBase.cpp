#include <memory>
#include <string>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Event.hpp"
#include "Manager.hpp"
#include "RemoteCall.hpp"
#include "RpcServiceBase.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"

using namespace gh;

namespace {

class EchoRpcService final : public RpcServiceBase {
public:
  auto GetName() const -> std::string override { return "EchoRpcService"; }

  auto Add(int a, int b) -> Omni::Fiber::Coroutine<std::expected<int, Omni::Fiber::RemoteCall::CallFailed>> {
    co_return co_await RunInService([this, a, b]() -> Omni::Fiber::Coroutine<int> {
      _LastSum = a + b;
      co_return _LastSum;
    });
  }

  auto Increment() -> Omni::Fiber::Coroutine<std::expected<void, Omni::Fiber::RemoteCall::CallFailed>> {
    co_return co_await RunInService([this]() -> Omni::Fiber::Coroutine<void> {
      ++_Counter;
      co_return;
    });
  }

  auto GetCounter() const -> int { return _Counter; }

  bool FailNextStart = false;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (FailNextStart) {
      co_return std::make_error_code(std::errc::operation_canceled);
    }
    co_return ErrorCode{};
  }

  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

private:
  int _LastSum = 0;
  int _Counter = 0;
};

class CustomLoopRpcService final : public RpcServiceBase {
public:
  auto GetName() const -> std::string override { return "CustomLoopRpcService"; }

  void TriggerCustomEvent() { _CustomEvent.Fire(); }
  auto WaitCustomEventHandled() -> Omni::Fiber::Coroutine<void> { co_await _CustomHandled; }
  auto GetCustomEventCount() const -> int { return _CustomEventCount; }

  auto Ping() -> Omni::Fiber::Coroutine<std::expected<int, Omni::Fiber::RemoteCall::CallFailed>> {
    co_return co_await RunInService([this]() -> Omni::Fiber::Coroutine<int> { co_return _CustomEventCount; });
  }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

  auto DoWork() -> Omni::Fiber::Coroutine<void> override {
    bool stopped = false;
    bool customHandled = false;
    while (!stopped) {
      if (!customHandled) {
        auto [stopResult, rpcResult, customResult] = co_await Omni::Fiber::Select(
            Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), [] -> void {}),
            Omni::Fiber::SelectPair(GetRpcAwaitor(), Omni::Fiber::RemoteCall::HandleRequest),
            Omni::Fiber::SelectPair(_CustomEvent, [] -> void {}));

        if (customResult.has_value()) {
          ++_CustomEventCount;
          customHandled = true;
          _CustomHandled.Fire();
        }
        if (stopResult.has_value() || (rpcResult.has_value() && !rpcResult.value())) {
          stopped = true;
        }
      } else {
        auto [stopResult, rpcResult] = co_await Omni::Fiber::Select(
            Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), [] -> void {}),
            Omni::Fiber::SelectPair(GetRpcAwaitor(), Omni::Fiber::RemoteCall::HandleRequest));

        if (stopResult.has_value() || (rpcResult.has_value() && !rpcResult.value())) {
          stopped = true;
        }
      }
    }
  }

  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

private:
  Omni::Fiber::Event<void> _CustomEvent;
  Omni::Fiber::Event<void> _CustomHandled;
  int _CustomEventCount = 0;
};

void RunEventLoop(boost::asio::io_context& io) {
  io.restart();
  io.run();
}

} // namespace

TEST(RpcServiceBaseTest, RunsValueAndVoidCallsAndSupportsRestart) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    EchoRpcService service;

    // Before Start, RunInService fails gracefully.
    auto beforeStart = co_await service.Add(1, 2);
    EXPECT_FALSE(beforeStart.has_value());

    EXPECT_FALSE(co_await service.Start());
    EXPECT_EQ(service.GetState(), ServiceBase::State::kRunning);

    auto sum1 = co_await service.Add(3, 4);
    EXPECT_TRUE(sum1.has_value());
    EXPECT_EQ(*sum1, 7);

    auto inc1 = co_await service.Increment();
    EXPECT_TRUE(inc1.has_value());
    EXPECT_EQ(service.GetCounter(), 1);

    EXPECT_FALSE(co_await service.Stop());
    EXPECT_EQ(service.GetState(), ServiceBase::State::kNone);

    // After Stop, RunInService fails gracefully.
    auto afterStop = co_await service.Add(5, 6);
    EXPECT_FALSE(afterStop.has_value());

    // Double Stop is safe.
    EXPECT_FALSE(co_await service.Stop());

    // Restart works cleanly.
    EXPECT_FALSE(co_await service.Start());
    auto sum2 = co_await service.Add(10, 20);
    EXPECT_TRUE(sum2.has_value());
    EXPECT_EQ(*sum2, 30);
    EXPECT_FALSE(co_await service.Stop());

    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(RpcServiceBaseTest, CleansUpRpcOnStartFailure) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    EchoRpcService service;
    service.FailNextStart = true;

    auto err = co_await service.Start();
    EXPECT_TRUE(err);

    auto result = co_await service.Add(1, 2);
    EXPECT_FALSE(result.has_value());

    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(RpcServiceBaseTest, SupportsCustomDoWorkWithGetRpcAwaitor) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    CustomLoopRpcService service;
    EXPECT_FALSE(co_await service.Start());

    service.TriggerCustomEvent();
    co_await service.WaitCustomEventHandled();
    auto ping = co_await service.Ping();
    EXPECT_TRUE(ping.has_value());
    EXPECT_EQ(*ping, 1);

    EXPECT_FALSE(co_await service.Stop());
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}
