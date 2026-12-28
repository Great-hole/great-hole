#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <string>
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
#include "Fiber.hpp"
#include "FilterXor.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "Packet.hpp"
#include "Pipe.hpp"
#include "PipelineGraph.hpp"
#include "PipelineNode.hpp"
#include "PipelineRoutingNodes.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"

using namespace gh;

namespace {

auto MakePacket(uint8_t tag, std::size_t size = 8) -> Packet {
  Packet p(size);
  std::ranges::fill(p.Data(), tag);
  return p;
}

class MockQueueEndpoint : public Endpoint {
public:
  explicit MockQueueEndpoint(std::string name) : _Name(std::move(name)) {}
  ~MockQueueEndpoint() override {
    if (!_InPipe.IsClosed()) {
      _InPipe.GetConsumer().DiscardAndClose();
    }
  }

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto PushIncoming(Packet pkt) -> Omni::Fiber::Coroutine<void> {
    (void)co_await _InPipe.GetProducer().Put(std::move(pkt));
  }

  void CloseIncoming() { _InPipe.GetConsumer().DiscardAndClose(); }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto [cancelFired, pipeResult] =
        co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
                                     Omni::Fiber::SelectPair(_InPipe.GetConsumer(), [&packet](auto res) -> ErrorCode {
                                       if (!res.has_value()) {
                                         return Error(AppErrorCategory::kEndOfStream);
                                       }
                                       packet = std::move(res.value());
                                       return ErrorCode{};
                                     }));
    if (pipeResult.has_value()) {
      co_return pipeResult.value();
    }
    if (cancelFired) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    co_return ErrorCode{};
  }

  auto Write(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    std::vector<uint8_t> bytes(packet.Data().begin(), packet.Data().end());
    _Written.push_back(std::move(bytes));
    if (_Written.size() >= _ExpectedCount && _DoneEvent && !_DoneEvent->IsFired()) {
      _DoneEvent->Fire();
    }
    co_return ErrorCode{};
  }

  auto WaitWrittenCount(std::size_t count) -> Omni::Fiber::Coroutine<void> {
    if (_Written.size() >= count) {
      co_return;
    }
    _ExpectedCount = count;
    _DoneEvent = std::make_shared<Omni::Fiber::Event<void>>();
    co_await *_DoneEvent;
  }

  [[nodiscard]] auto GetWritten() const -> const std::vector<std::vector<uint8_t>>& { return _Written; }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (!_InPipe.IsClosed()) {
      _InPipe.GetConsumer().DiscardAndClose();
    }
    co_return ErrorCode{};
  }

private:
  std::string _Name;
  Omni::Fiber::Pipe<Packet> _InPipe;
  std::vector<std::vector<uint8_t>> _Written;
  std::size_t _ExpectedCount = 0;
  std::shared_ptr<Omni::Fiber::Event<void>> _DoneEvent;
};

class SerializedCheckSink final : public PipelineNode {
public:
  explicit SerializedCheckSink(std::string name) : _Name(std::move(name)) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Push(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    EXPECT_FALSE(_InPush) << "Concurrent Push() detected on SerializedCheckSink!";
    _InPush = true;
    ++_ActiveCalls;
    _MaxConcurrentCalls = std::max(_MaxConcurrentCalls, _ActiveCalls);

    if (_BlockEvent && !_BlockEvent->IsFired()) {
      _EnteredEvent->Fire();
      co_await *_BlockEvent;
    }

    _Tags.push_back(packet.Data()[0]);
    --_ActiveCalls;
    _InPush = false;
    co_return ErrorCode{};
  }

  void ArmBlock() {
    _EnteredEvent = std::make_shared<Omni::Fiber::Event<void>>();
    _BlockEvent = std::make_shared<Omni::Fiber::Event<void>>();
  }

  auto WaitEntered() -> Omni::Fiber::Coroutine<void> { co_await *_EnteredEvent; }
  void ReleaseBlock() { _BlockEvent->Fire(); }

  [[nodiscard]] auto GetMaxConcurrentCalls() const -> int { return _MaxConcurrentCalls; }
  [[nodiscard]] auto GetTags() const -> const std::vector<uint8_t>& { return _Tags; }

private:
  std::string _Name;
  bool _InPush = false;
  int _ActiveCalls = 0;
  int _MaxConcurrentCalls = 0;
  std::shared_ptr<Omni::Fiber::Event<void>> _EnteredEvent;
  std::shared_ptr<Omni::Fiber::Event<void>> _BlockEvent;
  std::vector<uint8_t> _Tags;
};

class RecordingSink final : public PipelineNode {
public:
  explicit RecordingSink(std::string name, ErrorCode returnError = {})
      : _Name(std::move(name)), _ReturnError(returnError) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Push(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    _Received.emplace_back(packet.Data().begin(), packet.Data().end());
    if (_Received.size() >= _ExpectedCount && _DoneEvent && !_DoneEvent->IsFired()) {
      _DoneEvent->Fire();
    }
    co_return _ReturnError;
  }

  auto WaitReceivedCount(std::size_t count) -> Omni::Fiber::Coroutine<void> {
    if (_Received.size() >= count) {
      co_return;
    }
    _ExpectedCount = count;
    _DoneEvent = std::make_shared<Omni::Fiber::Event<void>>();
    co_await *_DoneEvent;
  }

  [[nodiscard]] auto GetReceived() const -> const std::vector<std::vector<uint8_t>>& { return _Received; }

private:
  std::string _Name;
  ErrorCode _ReturnError;
  std::vector<std::vector<uint8_t>> _Received;
  std::size_t _ExpectedCount = 0;
  std::shared_ptr<Omni::Fiber::Event<void>> _DoneEvent;
};

} // namespace

TEST(PipelineGraphTest, TwoEndpointPassThroughAndFilterOrderAndStats) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto ep1 = std::make_shared<MockQueueEndpoint>("ep1");
    auto ep2 = std::make_shared<MockQueueEndpoint>("ep2");
    EXPECT_FALSE(co_await ep1->Start());
    EXPECT_FALSE(co_await ep2->Start());

    auto graph = std::make_shared<PipelineGraph>("TestGraph");
    EXPECT_FALSE(co_await graph->Start());

    auto node1 = std::make_shared<EndpointNode>(ep1);
    auto node2 = std::make_shared<EndpointNode>(ep2);

    std::vector<std::shared_ptr<Filter>> filters{std::make_shared<FilterXor>(std::vector<char>{0x5A})};
    auto filterFwd = std::make_shared<FilterNode>("fwd", filters, false, node2->GetOutputSink());
    auto filterRev = std::make_shared<FilterNode>("rev", filters, true, node1->GetOutputSink());

    EXPECT_FALSE(co_await graph->AttachEndpoint(node1, filterFwd));
    EXPECT_FALSE(co_await graph->AttachEndpoint(node2, filterRev));

    // Forward: ep1 -> FilterXor(0x5A) -> ep2
    co_await ep1->PushIncoming(MakePacket(0x11, 4));
    co_await ep2->WaitWrittenCount(1);
    EXPECT_EQ(ep2->GetWritten()[0][0], static_cast<uint8_t>(0x11 ^ 0x5A));

    // Backward: ep2 -> FilterXor(0x5A) -> ep1
    co_await ep2->PushIncoming(MakePacket(0x11 ^ 0x5A, 4));
    co_await ep1->WaitWrittenCount(1);
    EXPECT_EQ(ep1->GetWritten()[0][0], static_cast<uint8_t>(0x11));

    EXPECT_EQ(node1->GetTrafficStats().BackwardPackets, 1U);
    EXPECT_EQ(node2->GetTrafficStats().ForwardPackets, 1U);
    EXPECT_EQ(node2->GetTrafficStats().BackwardPackets, 1U);
    EXPECT_EQ(node1->GetTrafficStats().ForwardPackets, 1U);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep2->Stop());
    EXPECT_FALSE(co_await ep1->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, FanInDirectSerializesConcurrentSendersAndSupportsCancel) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    auto sink = std::make_shared<SerializedCheckSink>("os_out");
    sink->ArmBlock();

    auto fanIn = std::make_shared<FanInNode>("OsFanIn", sink);

    Cancel cancel1;
    Cancel cancel2;
    Cancel cancel3;

    ErrorCode err1;
    ErrorCode err2;
    ErrorCode err3;

    auto f1 = current.Spawn("sender1", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet p = MakePacket(1);
      err1 = co_await fanIn->Push(p, cancel1);
    });
    auto f2 = current.Spawn("sender2", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet p = MakePacket(2);
      err2 = co_await fanIn->Push(p, cancel2);
    });
    auto f3 = current.Spawn("sender3", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet p = MakePacket(3);
      err3 = co_await fanIn->Push(p, cancel3);
    });

    co_await sink->WaitEntered();
    // Cancel sender 2 while it is waiting for the fan-in lock.
    cancel2.Trigger();
    co_await current.Join(f2);
    EXPECT_EQ(err2, Error(AppErrorCategory::kOperationAborted));

    // Release sender 1 so sender 3 proceeds next.
    sink->ReleaseBlock();
    co_await current.Join(f1);
    co_await current.Join(f3);

    EXPECT_FALSE(err1);
    EXPECT_FALSE(err3);
    EXPECT_EQ(sink->GetMaxConcurrentCalls(), 1);
    EXPECT_EQ(sink->GetTags().size(), 2U);
    EXPECT_EQ(sink->GetTags()[0], 1U);
    EXPECT_EQ(sink->GetTags()[1], 3U);

    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, FanOutClonesToSecondariesAndIsolatesErrors) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto fanOut = std::make_shared<FanOutNode>("tee", true);
    auto primary = std::make_shared<RecordingSink>("primary");
    auto tapOk = std::make_shared<RecordingSink>("tap_ok");
    auto tapErr = std::make_shared<RecordingSink>("tap_err", std::make_error_code(std::errc::io_error));

    fanOut->AddTarget(primary, true);
    fanOut->AddTarget(tapOk, false);
    fanOut->AddTarget(tapErr, false);

    Cancel cancel;
    Packet pkt = MakePacket(0x42, 6);
    auto err = co_await fanOut->Push(pkt, cancel);
    EXPECT_FALSE(err);

    EXPECT_EQ(primary->GetReceived().size(), 1U);
    EXPECT_EQ(tapOk->GetReceived().size(), 1U);
    EXPECT_EQ(tapErr->GetReceived().size(), 1U);
    if (primary->GetReceived().size() == 1U && tapOk->GetReceived().size() == 1U &&
        tapErr->GetReceived().size() == 1U) {
      EXPECT_EQ(primary->GetReceived()[0][0], 0x42);
      EXPECT_EQ(tapOk->GetReceived()[0][0], 0x42);
      EXPECT_EQ(tapErr->GetReceived()[0][0], 0x42);
    }

    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, ReplaceEndpointHotSwapsAndEofIsolatesBranch) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto epOld = std::make_shared<MockQueueEndpoint>("ep_old");
    auto epNew = std::make_shared<MockQueueEndpoint>("ep_new");
    auto epSibling = std::make_shared<MockQueueEndpoint>("ep_sibling");
    auto sink = std::make_shared<RecordingSink>("sink");

    EXPECT_FALSE(co_await epOld->Start());
    EXPECT_FALSE(co_await epNew->Start());
    EXPECT_FALSE(co_await epSibling->Start());

    auto graph = std::make_shared<PipelineGraph>("SwapTest");
    EXPECT_FALSE(co_await graph->Start());

    auto nodeMain = std::make_shared<EndpointNode>(epOld, "main");
    auto nodeSibling = std::make_shared<EndpointNode>(epSibling, "sibling");

    bool siblingEof = false;
    nodeSibling->SetOnEof([&]() { siblingEof = true; });

    EXPECT_FALSE(co_await graph->AttachEndpoint(nodeMain, sink));
    EXPECT_FALSE(co_await graph->AttachEndpoint(nodeSibling, sink));

    co_await epOld->PushIncoming(MakePacket(0x01, 2));
    co_await sink->WaitReceivedCount(1);
    // Trigger EoF on sibling — main must continue unaffected.
    epSibling->CloseIncoming();

    EXPECT_FALSE(co_await graph->ReplaceEndpoint(nodeMain, epNew));
    co_await epNew->PushIncoming(MakePacket(0x02, 2));
    co_await sink->WaitReceivedCount(2);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_TRUE(siblingEof);

    EXPECT_EQ(sink->GetReceived().size(), 2U);
    if (sink->GetReceived().size() == 2U) {
      EXPECT_EQ(sink->GetReceived()[0][0], 0x01);
      EXPECT_EQ(sink->GetReceived()[1][0], 0x02);
    }

    EXPECT_FALSE(co_await epOld->Stop());
    EXPECT_FALSE(co_await epNew->Stop());
    EXPECT_FALSE(co_await epSibling->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, NoReferenceCycleOnEndpointNode) {
  std::weak_ptr<EndpointNode> weakEpNode;
  std::weak_ptr<PipelineNode> weakSink;
  {
    auto ep = std::make_shared<MockQueueEndpoint>("ep");
    auto epNode = std::make_shared<EndpointNode>(ep);
    auto sink = epNode->GetOutputSink();
    weakEpNode = epNode;
    weakSink = sink;
    EXPECT_FALSE(weakEpNode.expired());
    EXPECT_FALSE(weakSink.expired());
  }
  EXPECT_TRUE(weakEpNode.expired());
  EXPECT_TRUE(weakSink.expired());
}

TEST(PipelineGraphTest, TapNodeAndFanOutErrorPropagationAndMarkClone) {
  struct TestMark final : public PacketMark {
    int Tag = 7;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    std::vector<uint8_t> observed;
    auto sink = std::make_shared<RecordingSink>("sink");
    auto tap = std::make_shared<TapNode>("tap", [&](const Packet& p) { observed.push_back(p.Data()[0]); }, sink);

    Cancel cancel;
    Packet pkt = MakePacket(0x77, 4);
    EXPECT_FALSE(co_await tap->Push(pkt, cancel));
    EXPECT_EQ(observed.size(), 1U);
    EXPECT_EQ(observed[0], 0x77);
    EXPECT_EQ(sink->GetReceived().size(), 1U);

    // FanOut with isolateSecondaryErrors = false must propagate secondary error.
    auto fanOut = std::make_shared<FanOutNode>("tee_strict", false);
    bool secondarySawMark = false;
    auto tapMark = std::make_shared<TapNode>(
        "mark_check",
        [&](const Packet& p) {
          if (p.HasMark()) {
            secondarySawMark = (dynamic_cast<const TestMark&>(p.GetMark()).Tag == 7);
          }
        },
        std::make_shared<RecordingSink>("secondary_err", std::make_error_code(std::errc::io_error)));
    auto primary = std::make_shared<RecordingSink>("primary");

    fanOut->AddTarget(primary, true);
    fanOut->AddTarget(tapMark, false);

    Packet markedPkt = MakePacket(0x33, 4);
    markedPkt.SetMark(std::make_shared<TestMark>());
    auto err = co_await fanOut->Push(markedPkt, cancel);
    EXPECT_EQ(err, std::make_error_code(std::errc::io_error));
    EXPECT_TRUE(secondarySawMark);
    EXPECT_TRUE(primary->GetReceived().empty());

    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, PacketReservedFrontSupportsStackedZeroCopyHeaders) {
  EXPECT_GE(Packet::kReservedFront, 128U);
  Packet pkt(64);
  const uint8_t* originalPayloadEnd = pkt.Data().data() + pkt.DataSize();
  std::ranges::fill(pkt.Data(), 0x5AU);

  // Simulate stacked headers: FakeTcp IPv4+TCP (80B) + frame hdr (18B) + FEC hdr (16B) + DynMux (2B) = 116B.
  std::array<uint8_t, 116> stackedHeaders{};
  std::ranges::fill(stackedHeaders, 0xA5U);
  pkt.PushFront(stackedHeaders);

  EXPECT_EQ(pkt.DataSize(), 180U);
  EXPECT_EQ(pkt.Data().data() + pkt.DataSize(), originalPayloadEnd);
  EXPECT_EQ(pkt.Data()[0], 0xA5U);
  EXPECT_EQ(pkt.Data()[116], 0x5AU);
}

TEST(PipelineGraphTest, PushBatchThroughFilterTapFanInAndEndpointSink) {
  class SelectiveMinorErrorFilter final : public Filter {
  public:
    auto Pipe(Packet& pkt, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<std::error_code> override {
      if (!pkt.Data().empty() && pkt.Data()[0] == 0xFFU) {
        co_return Error(AppMinorErrorCategory::kInvalidPacketSession);
      }
      if (!pkt.Data().empty()) {
        pkt.Data()[0] ^= 0x10U;
      }
      co_return ErrorCode{};
    }
  };

  class BatchCountingEndpoint final : public Endpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "batch_ep"; }
    auto Read(Packet& /*pkt*/, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await cancel.GetFiberCancelEvent();
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto Write(Packet& pkt, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      ++SingleWriteCalls;
      ReceivedFirstBytes.push_back(pkt.Data()[0]);
      co_return ErrorCode{};
    }
    auto WriteBatch(std::span<Packet> packets, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      ++BatchWriteCalls;
      for (const auto& pkt : packets) {
        ReceivedFirstBytes.push_back(pkt.Data()[0]);
      }
      co_return ErrorCode{};
    }

    std::size_t SingleWriteCalls = 0;
    std::size_t BatchWriteCalls = 0;
    std::vector<uint8_t> ReceivedFirstBytes;

  protected:
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  };

  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto outEp = std::make_shared<BatchCountingEndpoint>();
    EXPECT_FALSE(co_await outEp->Start());

    auto outNode = std::make_shared<EndpointNode>(outEp, "out_node");
    auto fanIn = std::make_shared<FanInNode>("fan_in", outNode->GetOutputSink());
    std::vector<uint8_t> tapped;
    auto tap = std::make_shared<TapNode>("tap", [&](const Packet& pkt) { tapped.push_back(pkt.Data()[0]); }, fanIn);
    std::vector<std::shared_ptr<Filter>> filters{std::make_shared<SelectiveMinorErrorFilter>()};
    auto filterNode = std::make_shared<FilterNode>("filter", std::move(filters), false, tap);

    std::vector<Packet> burst;
    burst.push_back(MakePacket(0x01U, 10));
    burst.push_back(MakePacket(0x02U, 20));
    burst.push_back(MakePacket(0xFFU, 30)); // non-critical minor error -> dropped in FilterNode::PushBatch
    burst.push_back(MakePacket(0x03U, 40));

    Cancel cancel;
    EXPECT_FALSE(co_await filterNode->PushBatch(burst, cancel));

    const std::vector<uint8_t> expected{0x11U, 0x12U, 0x13U};
    EXPECT_EQ(tapped, expected);
    EXPECT_EQ(outEp->ReceivedFirstBytes, expected);
    EXPECT_EQ(outEp->SingleWriteCalls, 0U);
    EXPECT_EQ(outEp->BatchWriteCalls, 2U); // [0..2) before 0xFF drop, and [3..4) after 0xFF drop
    EXPECT_EQ(outNode->GetTrafficStats().ForwardPackets, 3U);
    EXPECT_EQ(outNode->GetTrafficStats().ForwardBytes, 70U);

    EXPECT_FALSE(co_await outEp->Stop());
    passed = true;
    co_return;
  });

  ioContext.restart();
  ioContext.run();
  EXPECT_TRUE(passed);
}
