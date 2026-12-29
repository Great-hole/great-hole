#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <typeindex>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointNode.hpp"
#include "ErrorCode.hpp"
#include "Event.hpp"
#include "Manager.hpp"
#include "Packet.hpp"
#include "PacketOperator.hpp"
#include "PacketOperatorNode.hpp"
#include "PipelineConstraint.hpp"
#include "PipelineGraph.hpp"
#include "PipelineNode.hpp"

namespace {

using namespace gh;
using Bytes = std::vector<uint8_t>;

auto MakePacket(const Bytes& data) -> Packet {
  Packet pkt(data.size());
  std::ranges::copy(data, pkt.Data().begin());
  return pkt;
}

auto SleepMs(boost::asio::io_context& ioCtx, int ms) -> Omni::Fiber::Coroutine<void> {
  boost::asio::steady_timer timer(ioCtx, std::chrono::milliseconds(ms));
  (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
}

class RecordingSink final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  explicit RecordingSink(std::string name, std::size_t requiredHeadroom = 0, ErrorCode returnErr = {})
      : _Name(std::move(name)), _RequiredHeadroom(requiredHeadroom), _ReturnErr(returnErr) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
      -> std::optional<ConstraintBox> override {
    if (_RequiredHeadroom == 0 || inputType != std::type_index(typeid(Packet))) {
      return std::nullopt;
    }
    return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = _RequiredHeadroom});
  }

  auto Push(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    ++PushCount;
    MinFrontSpace = std::min(MinFrontSpace, packet.FrontSpace());
    Received.emplace_back(packet.Data().begin(), packet.Data().end());
    if (OnPush) {
      OnPush(PushCount);
    }
    co_return _ReturnErr;
  }

  std::size_t PushCount = 0;
  std::size_t MinFrontSpace = std::numeric_limits<std::size_t>::max();
  std::vector<Bytes> Received;
  std::function<void(std::size_t)> OnPush;

private:
  std::string _Name;
  std::size_t _RequiredHeadroom = 0;
  ErrorCode _ReturnErr;
};

class ZeroHeadroomEndpoint final : public Endpoint {
public:
  explicit ZeroHeadroomEndpoint(std::string name) : _Name(std::move(name)) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Read(Packet& /*packet*/, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    co_await cancel.GetFiberCancelEvent();
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  auto Write(Packet& /*packet*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    co_return ErrorCode{};
  }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

private:
  std::string _Name;
};

// Operator that drops empty packets, duplicates packets starting with 0xFF, and passes others through.
class FanOutTestOperator final : public PacketOperator {
public:
  auto OnPacket(Packet packet, TimePoint /*now*/) -> Output override {
    Output out;
    if (packet.DataSize() == 0) {
      return out;
    }
    if (packet.Data()[0] == 0xFFU) {
      Bytes copy(packet.Data().begin(), packet.Data().end());
      out.Packets.push_back(std::move(packet));
      out.Packets.push_back(MakePacket(copy));
      return out;
    }
    out.Packets.push_back(std::move(packet));
    return out;
  }

  auto OnTimer(TimePoint /*now*/) -> Output override { return {}; }
};

// Operator that holds pushed packets for a configurable delay and flushes them in OnTimer().
class DelayedFlushOperator final : public PacketOperator {
public:
  explicit DelayedFlushOperator(std::chrono::milliseconds delay,
                                std::optional<std::chrono::milliseconds> initialDelay = std::nullopt)
      : _Delay(delay), _InitialDelay(initialDelay) {}

  auto OnPacket(Packet packet, TimePoint now) -> Output override {
    _Queued.push_back(std::move(packet));
    _FlushAt = now + _Delay;
    return {.Packets = {}, .NextDeadline = _FlushAt};
  }

  auto OnTimer(TimePoint now) -> Output override {
    ++TimerCalls;
    if (TimerCalls == 1 && _InitialDelay.has_value() && !_FlushAt.has_value()) {
      return {.Packets = {}, .NextDeadline = now + *_InitialDelay};
    }
    Output out;
    if (_FlushAt.has_value() && now >= *_FlushAt) {
      out.Packets = std::move(_Queued);
      _Queued.clear();
      _FlushAt = std::nullopt;
    } else if (_FlushAt.has_value()) {
      out.NextDeadline = _FlushAt;
    }
    return out;
  }

  std::size_t TimerCalls = 0;

private:
  std::chrono::milliseconds _Delay;
  std::optional<std::chrono::milliseconds> _InitialDelay;
  PacketList _Queued;
  std::optional<TimePoint> _FlushAt;
};

// Operator that emits externally queued packets when Wake() triggers OnTimer().
class WakeableOperator final : public PacketOperator {
public:
  void QueueExternal(Packet pkt) { _External.push_back(std::move(pkt)); }

  auto OnPacket(Packet packet, TimePoint /*now*/) -> Output override {
    Output out;
    out.Packets.push_back(std::move(packet));
    return out;
  }

  auto OnTimer(TimePoint /*now*/) -> Output override {
    ++TimerCalls;
    Output out;
    out.Packets = std::move(_External);
    _External.clear();
    return out;
  }

  void SetOutputHeadroom(std::size_t headroom) override { ObservedHeadroom = headroom; }

  std::size_t TimerCalls = 0;
  std::size_t ObservedHeadroom = 0;

private:
  PacketList _External;
};

TEST(PacketOperatorTest, PushPassthroughDropAndMultiEmit) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("op_push_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sink = std::make_shared<RecordingSink>("sink");
    auto op = std::make_shared<FanOutTestOperator>();
    auto node = std::make_shared<PacketOperatorNode>("fanout_op", op, ioCtx.get_executor(), sink);

    Cancel cancel;
    Packet empty(0);
    EXPECT_FALSE(co_await node->Push(empty, cancel));
    EXPECT_EQ(sink->Received.size(), 0U);

    Packet normal = MakePacket({0x01, 0x02, 0x03});
    EXPECT_FALSE(co_await node->Push(normal, cancel));
    EXPECT_EQ(sink->Received.size(), 1U);
    EXPECT_EQ(sink->Received[0], (Bytes{0x01, 0x02, 0x03}));

    Packet dup = MakePacket({0xFF, 0xAA});
    EXPECT_FALSE(co_await node->Push(dup, cancel));
    EXPECT_EQ(sink->Received.size(), 3U);
    EXPECT_EQ(sink->Received[1], (Bytes{0xFF, 0xAA}));
    EXPECT_EQ(sink->Received[2], (Bytes{0xFF, 0xAA}));

    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(PacketOperatorTest, DeadlineDrivenTimerAndZeroIdlePolling) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("op_timer_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sink = std::make_shared<RecordingSink>("sink");
    auto op = std::make_shared<DelayedFlushOperator>(std::chrono::milliseconds(20));
    auto node = std::make_shared<PacketOperatorNode>("delayed_op", op, ioCtx.get_executor(), sink);

    auto graph = std::make_shared<PipelineGraph>("op_timer_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(node));

    // Stay idle for 30ms: only the single startup OnTimer() call should have run (no polling).
    co_await SleepMs(ioCtx, 30);
    EXPECT_EQ(op->TimerCalls, 1U);
    EXPECT_TRUE(sink->Received.empty());

    Omni::Fiber::Event<void> flushed;
    sink->OnPush = [&](std::size_t count) {
      if (count == 1U) {
        flushed.Fire();
      }
    };

    Cancel cancel;
    Packet pkt = MakePacket({0x10, 0x20});
    EXPECT_FALSE(co_await node->Push(pkt, cancel));
    EXPECT_TRUE(sink->Received.empty());

    co_await flushed;
    EXPECT_EQ(sink->Received.size(), 1U);
    EXPECT_EQ(sink->Received[0], (Bytes{0x10, 0x20}));
    EXPECT_EQ(op->TimerCalls, 2U);

    // After flushing, operator returns std::nullopt and goes idle again.
    co_await SleepMs(ioCtx, 30);
    EXPECT_EQ(op->TimerCalls, 2U);

    EXPECT_FALSE(co_await graph->Stop());
    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(PacketOperatorTest, PushShortensArmedLongDeadline) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("op_shorten_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sink = std::make_shared<RecordingSink>("sink");
    auto op = std::make_shared<DelayedFlushOperator>(std::chrono::milliseconds(15), std::chrono::milliseconds(5000));
    auto node = std::make_shared<PacketOperatorNode>("shorten_op", op, ioCtx.get_executor(), sink);

    auto graph = std::make_shared<PipelineGraph>("op_shorten_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(node));

    // Give RunWorker a moment to arm the 5000ms timer.
    co_await SleepMs(ioCtx, 10);
    EXPECT_EQ(op->TimerCalls, 1U);

    Omni::Fiber::Event<void> flushed;
    sink->OnPush = [&](std::size_t count) {
      if (count == 1U) {
        flushed.Fire();
      }
    };

    const auto start = std::chrono::steady_clock::now();
    Cancel cancel;
    Packet pkt = MakePacket({0x42});
    EXPECT_FALSE(co_await node->Push(pkt, cancel));

    co_await flushed;
    const auto elapsedMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
    EXPECT_LT(elapsedMs, 500);
    EXPECT_EQ(sink->Received.size(), 1U);
    EXPECT_EQ(sink->Received[0], (Bytes{0x42}));

    EXPECT_FALSE(co_await graph->Stop());
    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(PacketOperatorTest, WakeTriggersOnTimerImmediatelyWhileIdle) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("op_wake_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sink = std::make_shared<RecordingSink>("sink");
    auto op = std::make_shared<WakeableOperator>();
    auto node = std::make_shared<PacketOperatorNode>("wake_op", op, ioCtx.get_executor(), sink);

    auto graph = std::make_shared<PipelineGraph>("op_wake_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(node));

    co_await SleepMs(ioCtx, 10);
    EXPECT_EQ(op->TimerCalls, 1U);

    Omni::Fiber::Event<void> delivered;
    sink->OnPush = [&](std::size_t count) {
      if (count == 1U) {
        delivered.Fire();
      }
    };

    op->QueueExternal(MakePacket({0xDE, 0xAD}));
    node->Wake();

    co_await delivered;
    EXPECT_EQ(sink->Received.size(), 1U);
    EXPECT_EQ(sink->Received[0], (Bytes{0xDE, 0xAD}));
    EXPECT_EQ(op->TimerCalls, 2U);

    EXPECT_FALSE(co_await graph->Stop());
    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(PacketOperatorTest, ConstraintNegotiationHeadroomAndWorkerSnapshot) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("op_constraint_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sinkA = std::make_shared<RecordingSink>("sink_a", 8);
    auto opA = std::make_shared<WakeableOperator>();
    auto nodeA = std::make_shared<PacketOperatorNode>("op_a", opA, ioCtx.get_executor(), sinkA);

    auto srcEp = std::make_shared<ZeroHeadroomEndpoint>("zero_hr_ep");
    EXPECT_FALSE(co_await srcEp->Start());
    // EndpointNode with 0 available headroom must still succeed because PacketOperatorNode
    // resets forward AvailableHeadroom and does not propagate headroom backward.
    auto srcNode = std::make_shared<EndpointNode>(srcEp, "src_node", 0);

    auto sinkB = std::make_shared<RecordingSink>("sink_b", 6);
    auto opB = std::make_shared<WakeableOperator>();
    auto nodeB = std::make_shared<PacketOperatorNode>("standalone_op_b", opB, ioCtx.get_executor(), sinkB);

    auto graph = std::make_shared<PipelineGraph>("op_constraint_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(nodeA));
    srcNode->SetReadTarget(nodeA);
    EXPECT_FALSE(co_await graph->AttachWorker(srcNode));
    EXPECT_FALSE(co_await graph->AttachWorker(nodeB));

    EXPECT_EQ(srcNode->GetReadHeadroom(), 0U);
    EXPECT_EQ(nodeA->GetOutHeadroom(), 8U);
    EXPECT_EQ(opA->ObservedHeadroom, 8U);
    EXPECT_EQ(nodeB->GetOutHeadroom(), 6U);
    EXPECT_EQ(opB->ObservedHeadroom, 6U);

    // Verify fallback headroom padding works even when the operator emits a 0-headroom Packet.
    Cancel cancel;
    Packet pkt = MakePacket({0x01, 0x02});
    EXPECT_FALSE(co_await nodeA->Push(pkt, cancel));
    EXPECT_EQ(sinkA->PushCount, 1U);
    EXPECT_GE(sinkA->MinFrontSpace, 8U);

    // Verify GetSnapshot() traverses standalone PacketOperatorNode worker edges.
    const auto snap = graph->GetSnapshot();
    EXPECT_EQ(snap.Workers.size(), 3U);
    const bool hasStandaloneEdge = std::ranges::any_of(
        snap.Edges, [](const auto& edge) { return edge.From == "standalone_op_b" && edge.To == "sink_b"; });
    EXPECT_TRUE(hasStandaloneEdge);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await srcEp->Stop());
    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(PacketOperatorTest, CriticalDownstreamErrorStopsWorkerCleanly) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("op_fatal_err_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto failingSink = std::make_shared<RecordingSink>("failing_sink", 0, std::make_error_code(std::errc::broken_pipe));
    auto op = std::make_shared<WakeableOperator>();
    op->QueueExternal(MakePacket({0x99}));
    auto node = std::make_shared<PacketOperatorNode>("fatal_op", op, ioCtx.get_executor(), failingSink);

    auto graph = std::make_shared<PipelineGraph>("op_fatal_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(node));

    co_await SleepMs(ioCtx, 20);
    EXPECT_EQ(failingSink->PushCount, 1U);
    EXPECT_EQ(op->TimerCalls, 1U);

    // Worker already exited cleanly on critical error; Stop() must join without hanging.
    EXPECT_FALSE(co_await graph->Stop());
    passed = true;
    co_return;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

} // namespace
