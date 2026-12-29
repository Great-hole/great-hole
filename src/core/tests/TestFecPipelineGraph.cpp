#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <span>
#include <string>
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
#include "FecCodec.hpp"
#include "FecConfig.hpp"
#include "FecNodes.hpp"
#include "Filter.hpp"
#include "FilterXor.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "LossSimulator.hpp"
#include "Manager.hpp"
#include "OmniYield.hpp"
#include "Packet.hpp"
#include "Pipe.hpp"
#include "PipelineGraph.hpp"
#include "PipelineNode.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "TimeTravel.hpp"

namespace {

using namespace gh;
using Bytes = std::vector<uint8_t>;

class AsioWarpListener final : public Omni::TimeTravel::IWarpListener {
public:
  explicit AsioWarpListener(boost::asio::io_context& ioCtx) : _Io(ioCtx) {}

  void OnPreWarp() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_prepare);
#endif
  }

  void OnPostWarpParent() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_parent);
#endif
  }

  void OnPostWarpChild() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_child);
#endif
    boost::asio::post(_Io, [] {});
    auto dummyTimer = std::make_shared<boost::asio::steady_timer>(_Io);
    dummyTimer->expires_at(std::chrono::steady_clock::time_point::min());
    dummyTimer->async_wait([dummyTimer](const std::error_code&) {});
  }

private:
  boost::asio::io_context& _Io;
};

class MockAppEndpoint final : public Endpoint {
public:
  explicit MockAppEndpoint(std::string name) : _Name(std::move(name)) {}
  ~MockAppEndpoint() override {
    if (!_InPipe.IsClosed()) {
      _InPipe.GetConsumer().DiscardAndClose();
    }
  }

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto PushIncoming(Packet pkt) -> Omni::Fiber::Coroutine<void> {
    (void)co_await _InPipe.GetProducer().Put(std::move(pkt));
  }

  void CloseIncoming() {
    if (!_InPipe.IsClosed()) {
      _InPipe.GetConsumer().DiscardAndClose();
    }
  }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto [cancelFired, pipeRes] =
        co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
                                     Omni::Fiber::SelectPair(_InPipe.GetConsumer(), [&packet](auto res) -> ErrorCode {
                                       if (!res.has_value()) {
                                         return Error(AppErrorCategory::kEndOfStream);
                                       }
                                       packet = std::move(res.value());
                                       return ErrorCode{};
                                     }));
    if (pipeRes.has_value()) {
      co_return pipeRes.value();
    }
    if (cancelFired) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    co_return ErrorCode{};
  }

  auto Write(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    _Written.emplace_back(packet.Data().begin(), packet.Data().end());
    co_return ErrorCode{};
  }

  [[nodiscard]] auto GetWritten() const -> const std::vector<Bytes>& { return _Written; }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
    CloseIncoming();
    co_return ErrorCode{};
  }

private:
  std::string _Name;
  Omni::Fiber::Pipe<Packet> _InPipe;
  std::vector<Bytes> _Written;
};

class MockWireEndpoint final : public Endpoint {
public:
  MockWireEndpoint(std::string name, std::shared_ptr<Omni::Fiber::Pipe<Packet>> rxPipe,
                   std::shared_ptr<Omni::Fiber::Pipe<Packet>> txPipe)
      : _Name(std::move(name)), _Rx(std::move(rxPipe)), _Tx(std::move(txPipe)) {}

  ~MockWireEndpoint() override = default;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto [cancelFired, pipeRes] =
        co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
                                     Omni::Fiber::SelectPair(_Rx->GetConsumer(), [&packet](auto res) -> ErrorCode {
                                       if (!res.has_value()) {
                                         return Error(AppErrorCategory::kEndOfStream);
                                       }
                                       packet = std::move(res.value());
                                       return ErrorCode{};
                                     }));
    if (pipeRes.has_value()) {
      co_return pipeRes.value();
    }
    if (cancelFired) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    co_return ErrorCode{};
  }

  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    Packet clone(packet.DataSize());
    std::ranges::copy(packet.Data(), clone.Data().begin());
    auto putRes = co_await _Tx->GetProducer().Put(std::move(clone));
    if (!putRes.has_value()) {
      co_return Error(AppErrorCategory::kEndOfStream);
    }
    co_return ErrorCode{};
  }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (!_Rx->IsClosed()) {
      _Rx->GetConsumer().DiscardAndClose();
    }
    co_return ErrorCode{};
  }

private:
  std::string _Name;
  std::shared_ptr<Omni::Fiber::Pipe<Packet>> _Rx;
  std::shared_ptr<Omni::Fiber::Pipe<Packet>> _Tx;
};

auto YieldToAsio(boost::asio::io_context& ioCtx) -> Omni::Fiber::Coroutine<void> {
  boost::asio::steady_timer yieldTimer(ioCtx);
  yieldTimer.expires_at(std::chrono::steady_clock::time_point::min());
  (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
}

auto MakePayload(std::size_t length, uint32_t seed) -> Bytes {
  Bytes out(length);
  for (std::size_t idx = 0; idx < length; ++idx) {
    out[idx] = static_cast<uint8_t>((idx * 17U) + (seed * 53U));
  }
  return out;
}

auto MakePacket(const Bytes& payload) -> Packet {
  Packet pkt(payload.size());
  std::ranges::copy(payload, pkt.Data().begin());
  return pkt;
}

TEST(FecPipelineGraphTest, BidirectionalRecoveryUnderBurstLossWithXorAndGraphSnapshot) {
  boost::asio::io_context ioCtx;
  AsioWarpListener warpListener(ioCtx);
  Omni::TimeTravel::Client timeClient;
  timeClient.RegisterListener(warpListener);

  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;
  manager.SpawnRoot("fec_graph_bidir", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto wireAToB = std::make_shared<Omni::Fiber::Pipe<Packet>>();
    auto wireBToA = std::make_shared<Omni::Fiber::Pipe<Packet>>();

    auto innerEpA = std::make_shared<MockAppEndpoint>("innerA");
    auto outerEpA = std::make_shared<MockWireEndpoint>("outerA", wireBToA, wireAToB);
    auto innerEpB = std::make_shared<MockAppEndpoint>("innerB");
    auto outerEpB = std::make_shared<MockWireEndpoint>("outerB", wireAToB, wireBToA);

    FecConfig cfg{};
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 10;
    cfg.InterleaveDepth = 2;
    cfg.Overhead = 0.60F;
    cfg.MaxOverhead = 0.70F;
    cfg.TimeoutMs = 10;
    cfg.PingIntervalMs = 20;
    cfg.Algo = static_cast<uint8_t>(OverheadAlgo::kBurstAware);

    auto sessionA = std::make_shared<FecSession>(cfg);
    auto sessionB = std::make_shared<FecSession>(cfg);

    auto innerNodeA = std::make_shared<EndpointNode>(innerEpA, "inner_node_a");
    auto outerNodeA = std::make_shared<EndpointNode>(outerEpA, "outer_node_a");
    auto innerNodeB = std::make_shared<EndpointNode>(innerEpB, "inner_node_b");
    auto outerNodeB = std::make_shared<EndpointNode>(outerEpB, "outer_node_b");

    std::vector<char> xorKey(32, '\x5A');
    auto xorFilter = std::make_shared<FilterXor>(xorKey);

    auto lossFilterAB = std::make_shared<FilterLossSimulator>(LossSimulatorConfig{
        .Pattern = static_cast<uint8_t>(LossModel::kBernoulli),
        .Rate = 0.10F,
        .Seed = 20261228U,
        .DropFecControlFrames = false,
    });

    auto outXorA = std::make_shared<FilterNode>("out_xor_a", xorFilter, outerNodeA->GetOutputSink());
    auto outFilterA = std::make_shared<FilterNode>("out_loss_a", lossFilterAB, outXorA);
    auto fecEncA = std::make_shared<FecEncodeNode>("fec_enc_a", sessionA, ioCtx.get_executor(), outFilterA);
    auto fecDecA =
        std::make_shared<FecDecodeNode>("fec_dec_a", sessionA, ioCtx.get_executor(), innerNodeA->GetOutputSink());
    auto inFilterA =
        std::make_shared<FilterNode>("in_filter_a", xorFilter, fecDecA);

    auto outFilterB = std::make_shared<FilterNode>("out_filter_b", xorFilter, outerNodeB->GetOutputSink());
    auto fecEncB = std::make_shared<FecEncodeNode>("fec_enc_b", sessionB, ioCtx.get_executor(), outFilterB);
    auto fecDecB =
        std::make_shared<FecDecodeNode>("fec_dec_b", sessionB, ioCtx.get_executor(), innerNodeB->GetOutputSink());
    auto inFilterB =
        std::make_shared<FilterNode>("in_filter_b", xorFilter, fecDecB);

    auto graph = std::make_shared<PipelineGraph>("fec_test_graph");
    EXPECT_FALSE(co_await graph->Start());

    EXPECT_FALSE(co_await graph->AttachWorker(fecEncA));
    EXPECT_FALSE(co_await graph->AttachWorker(fecDecA));
    EXPECT_FALSE(co_await graph->AttachWorker(fecEncB));
    EXPECT_FALSE(co_await graph->AttachWorker(fecDecB));

    EXPECT_FALSE(co_await graph->AttachEndpoint(innerNodeA, std::static_pointer_cast<PipelineSink<Packet>>(fecEncA)));
    EXPECT_FALSE(co_await graph->AttachEndpoint(outerNodeA, inFilterA));
    EXPECT_FALSE(co_await graph->AttachEndpoint(innerNodeB, std::static_pointer_cast<PipelineSink<Packet>>(fecEncB)));
    EXPECT_FALSE(co_await graph->AttachEndpoint(outerNodeB, inFilterB));

    const auto snap = graph->GetSnapshot();
    EXPECT_EQ(snap.Workers.size(), 8U);
    EXPECT_GE(snap.Edges.size(), 10U);

    constexpr uint32_t kTotalPackets = 80;
    std::vector<Bytes> expectedAB;
    expectedAB.reserve(kTotalPackets);
    for (uint32_t idx = 0; idx < kTotalPackets; ++idx) {
      expectedAB.push_back(MakePayload(400, 1000U + idx));
      co_await innerEpA->PushIncoming(MakePacket(expectedAB.back()));
    }

    std::vector<Bytes> expectedBA;
    expectedBA.reserve(20);
    for (uint32_t idx = 0; idx < 20; ++idx) {
      expectedBA.push_back(MakePayload((idx % 2U == 0U) ? 84U : 360U, 5000U + idx));
      co_await innerEpB->PushIncoming(MakePacket(expectedBA.back()));
    }

    co_await YieldToAsio(ioCtx);
    for (int step = 0; step < 60; ++step) {
      timeClient.FastForward(std::chrono::milliseconds(1));
      co_await YieldToAsio(ioCtx);
      for (int spin = 0; spin < 8; ++spin) {
        co_await Omni::Fiber::OmniYield();
      }
    }
    co_await YieldToAsio(ioCtx);

    EXPECT_GT(lossFilterAB->GetDroppedPackets(), 0U);
    EXPECT_EQ(innerEpB->GetWritten().size(), expectedAB.size());
    EXPECT_EQ(innerEpA->GetWritten().size(), expectedBA.size());

    const auto statsB = fecDecB->GetMetricsSnapshot();
    const auto statsA = fecEncA->GetMetricsSnapshot();
    EXPECT_GT(statsB.RecoverRestoredPackets, 0U);
    EXPECT_GT(statsA.RttEwmaUs, 0U);

    co_await graph->Stop();
    innerEpA->CloseIncoming();
    innerEpB->CloseIncoming();
    if (!wireAToB->IsClosed()) {
      wireAToB->GetConsumer().DiscardAndClose();
    }
    if (!wireBToA->IsClosed()) {
      wireBToA->GetConsumer().DiscardAndClose();
    }
    co_await current.WaitAll();
    testPassed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(testPassed);
}

TEST(FecPipelineGraphTest, PartialBatchTimeoutFlushAndReorderHoldbackReleaseViaTimeTravel) {
  boost::asio::io_context ioCtx;
  AsioWarpListener warpListener(ioCtx);
  Omni::TimeTravel::Client timeClient;
  timeClient.RegisterListener(warpListener);

  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool testPassed = false;
  manager.SpawnRoot("fec_graph_timers", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto wirePipe = std::make_shared<Omni::Fiber::Pipe<Packet>>();
    auto revUnused = std::make_shared<Omni::Fiber::Pipe<Packet>>();

    auto srcEp = std::make_shared<MockAppEndpoint>("srcEp");
    auto txWireEp = std::make_shared<MockWireEndpoint>("txWireEp", revUnused, wirePipe);
    auto rxWireEp = std::make_shared<MockWireEndpoint>("rxWireEp", wirePipe, revUnused);
    auto dstEp = std::make_shared<MockAppEndpoint>("dstEp");

    FecConfig cfg{};
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 10;
    cfg.Overhead = 0.50F;
    cfg.MaxOverhead = 0.50F;
    cfg.TimeoutMs = 15;
    cfg.ReorderHoldMs = 40;
    cfg.PingIntervalMs = 0;
    cfg.FeedbackTimeoutMs = 0;

    auto encSession = std::make_shared<FecSession>(cfg);
    auto decSession = std::make_shared<FecSession>(cfg);

    auto srcNode = std::make_shared<EndpointNode>(srcEp, "src_node");
    auto txWireNode = std::make_shared<EndpointNode>(txWireEp, "tx_wire_node");
    auto rxWireNode = std::make_shared<EndpointNode>(rxWireEp, "rx_wire_node");
    auto dstNode = std::make_shared<EndpointNode>(dstEp, "dst_node");

    class DropSecondPacketFilter final : public Filter {
    public:
      auto Pipe(Packet& /*pkt*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
        ++Count;
        if (Count == 2U) {
          co_return Error(AppMinorErrorCategory::kPacketDropped);
        }
        co_return ErrorCode{};
      }
      uint32_t Count = 0;
    };
    auto dropSecond = std::make_shared<DropSecondPacketFilter>();
    auto dropNode = std::make_shared<FilterNode>("drop_second", dropSecond, txWireNode->GetOutputSink());

    auto fecEnc = std::make_shared<FecEncodeNode>("fec_enc", encSession, ioCtx.get_executor(), dropNode);
    auto fecDec =
        std::make_shared<FecDecodeNode>("fec_dec", decSession, ioCtx.get_executor(), dstNode->GetOutputSink());

    auto graph = std::make_shared<PipelineGraph>("fec_timer_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(fecEnc));
    EXPECT_FALSE(co_await graph->AttachWorker(fecDec));
    EXPECT_FALSE(co_await graph->AttachEndpoint(srcNode, std::static_pointer_cast<PipelineSink<Packet>>(fecEnc)));
    EXPECT_FALSE(co_await graph->AttachEndpoint(rxWireNode, std::static_pointer_cast<PipelineSink<Packet>>(fecDec)));

    std::vector<Bytes> expected;
    expected.reserve(4);
    for (uint32_t idx = 0; idx < 4; ++idx) {
      expected.push_back(MakePayload(400, 300U + idx));
      co_await srcEp->PushIncoming(MakePacket(expected.back()));
    }

    co_await YieldToAsio(ioCtx);
    for (int spin = 0; spin < 16; ++spin) {
      co_await Omni::Fiber::OmniYield();
    }

    // Before TimeoutMs (15ms), seq 2 was dropped and seqs 3, 4 are held in reorder buffer -> only seq 1 delivered!
    EXPECT_EQ(dstEp->GetWritten().size(), 1U);
    if (dstEp->GetWritten().size() != 1U) {
      co_return;
    }
    EXPECT_EQ(dstEp->GetWritten()[0], expected[0]);

    // Fast-forward past TimeoutMs (15ms) + pacing ticks so FecEncodeNode::RunWorker flushes repairs
    for (int step = 0; step < 6; ++step) {
      timeClient.FastForward(std::chrono::milliseconds(5));
      co_await YieldToAsio(ioCtx);
      for (int spin = 0; spin < 8; ++spin) {
        co_await Omni::Fiber::OmniYield();
      }
    }

    EXPECT_EQ(dstEp->GetWritten().size(), 4U);
    if (dstEp->GetWritten().size() == 4U) {
      for (uint32_t idx = 0; idx < 4; ++idx) {
        EXPECT_EQ(dstEp->GetWritten()[idx], expected[idx]);
      }
    }
    EXPECT_GE(encSession->Snapshot().BatchFlushesTimeout, 1U);
    EXPECT_EQ(decSession->Snapshot().RecoverRestoredPackets, 1U);

    co_await graph->Stop();
    srcEp->CloseIncoming();
    dstEp->CloseIncoming();
    if (!wirePipe->IsClosed()) {
      wirePipe->GetConsumer().DiscardAndClose();
    }
    if (!revUnused->IsClosed()) {
      revUnused->GetConsumer().DiscardAndClose();
    }
    co_await current.WaitAll();
    testPassed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(testPassed);
}

} // namespace

auto main(int argc, char* argv[]) -> int {
  if (std::getenv("OMNI_TIMETRAVEL_IS_CHILD") != nullptr) {
    std::cout << "[Child] Running Google Test suite..." << std::endl;
    testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
  }

  std::cout << "[Parent] Starting orchestrator..." << std::endl;
  Omni::TimeTravel::Orchestrator orchestrator;
  const int status = orchestrator.Run(argv);
  std::cout << "[Parent] Orchestrator completed. Child status: " << status << std::endl;
  return status;
}

TEST(FecPipelineGraphTest, PushBatchRecoversLostPacketsIdenticallyToSinglePush) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  class CaptureSink final : public PipelineNodeBase,
                            public PipelineSink<Packet>,
                            public PipelineSink<std::span<Packet>> {
  public:
    explicit CaptureSink(std::string name) : _Name(std::move(name)) {}
    [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
    auto Push(Packet& pkt, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      auto span = pkt.Data();
      Frames.emplace_back(span.begin(), span.end());
      ++SingleCalls;
      co_return ErrorCode{};
    }
    auto Push(std::span<Packet>& packets, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      ++BatchCalls;
      for (auto& pkt : packets) {
        auto span = pkt.Data();
        Frames.emplace_back(span.begin(), span.end());
      }
      co_return ErrorCode{};
    }
    std::string _Name;
    std::vector<Bytes> Frames;
    std::size_t SingleCalls = 0;
    std::size_t BatchCalls = 0;
  };

  bool testPassed = false;
  manager.SpawnRoot("fec_push_batch_test", [&]() -> Omni::Fiber::Coroutine<void> {
    FecConfig cfg{};
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 4;
    cfg.Overhead = 0.50F;
    cfg.MaxOverhead = 0.50F;
    cfg.TimeoutMs = 50;
    cfg.ReorderHoldMs = 0;
    cfg.PingIntervalMs = 0;
    cfg.FeedbackTimeoutMs = 0;

    auto encSession = std::make_shared<FecSession>(cfg);
    auto decSession = std::make_shared<FecSession>(cfg);
    auto wireSink = std::make_shared<CaptureSink>("wire_sink");
    auto appSink = std::make_shared<CaptureSink>("app_sink");

    auto fecEnc = std::make_shared<FecEncodeNode>("fec_enc", encSession, ioCtx.get_executor());
    fecEnc->SetBatchOutput(wireSink);
    auto fecDec = std::make_shared<FecDecodeNode>("fec_dec", decSession, ioCtx.get_executor());
    fecDec->SetBatchOutput(appSink);

    Cancel cancel;
    std::vector<Bytes> expected;
    std::vector<Packet> inBatch;
    for (uint32_t idx = 0; idx < 4; ++idx) {
      expected.push_back(MakePayload(400, 900U + idx));
      inBatch.push_back(MakePacket(expected.back()));
    }
    std::span<Packet> inSpan{inBatch};
    EXPECT_FALSE(co_await fecEnc->Push(inSpan, cancel));
    EXPECT_EQ(wireSink->BatchCalls, 1U);
    EXPECT_EQ(wireSink->Frames.size(), 4U);

    auto encCodec = FecCodec::Create(cfg, true, std::make_shared<FecSession>(cfg));
    std::vector<Packet> directWire;
    for (uint32_t idx = 0; idx < 4; ++idx) {
      encCodec->OnPacket(MakePacket(expected[idx]), directWire);
    }
    for (int step = 0; step < 5; ++step) {
      encCodec->Tick(directWire, std::chrono::steady_clock::now() + std::chrono::milliseconds(step * 5));
    }
    EXPECT_GT(directWire.size(), 4U);
    if (directWire.size() <= 4U) {
      co_return;
    }

    std::vector<Packet> rxBatch;
    for (std::size_t idx = 0; idx < directWire.size(); ++idx) {
      if (idx == 1U) {
        continue;
      }
      rxBatch.push_back(std::move(directWire[idx]));
    }
    std::span<Packet> rxSpan{rxBatch};
    EXPECT_FALSE(co_await fecDec->Push(rxSpan, cancel));
    EXPECT_EQ(appSink->Frames.size(), 4U);
    EXPECT_EQ(decSession->Snapshot().RecoverRestoredPackets, 1U);
    for (const auto& exp : expected) {
      EXPECT_NE(std::ranges::find(appSink->Frames, exp), appSink->Frames.end());
    }
    testPassed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(testPassed);
}

TEST(FecPipelineGraphTest, TypedBatchEndpointAndFecGraphNegotiateHeadroom) {
  class HeadroomBatchEndpoint final : public Endpoint {
  public:
    HeadroomBatchEndpoint(std::string name, std::size_t requiredHeadroom)
        : _Name(std::move(name)), _RequiredHeadroom(requiredHeadroom) {}
    [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
    [[nodiscard]] auto GetRequiredHeadroom() const -> std::size_t override { return _RequiredHeadroom; }
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await _PipelineUsageCounter.WaitPipeline();
      co_return ErrorCode{};
    }
    auto Read(Packet& /*packet*/, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      (void)co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), []() -> void {}));
      co_return Error(AppErrorCategory::kEndOfStream);
    }
    auto Write(Packet& pkt, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      ++ObservedCount;
      MinFrontSpace = std::min(MinFrontSpace, pkt.FrontSpace());
      co_return ErrorCode{};
    }
    auto WriteBatch(std::span<Packet> packets, std::size_t& packetsWritten, Cancel& /*cancel*/)
        -> Omni::Fiber::Coroutine<ErrorCode> override {
      ++WriteBatchCalls;
      for (const auto& pkt : packets) {
        ++ObservedCount;
        MinFrontSpace = std::min(MinFrontSpace, pkt.FrontSpace());
      }
      packetsWritten = packets.size();
      co_return ErrorCode{};
    }
    std::size_t WriteBatchCalls = 0;
    std::size_t ObservedCount = 0;
    std::size_t MinFrontSpace = std::numeric_limits<std::size_t>::max();

  private:
    std::string _Name;
    std::size_t _RequiredHeadroom;
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("fec_typed_batch_headroom", [&]() -> Omni::Fiber::Coroutine<void> {
    FecConfig cfg{};
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 4;
    cfg.PingIntervalMs = 0;
    cfg.FeedbackTimeoutMs = 0;
    auto session = std::make_shared<FecSession>(cfg);

    auto innerEp = std::make_shared<HeadroomBatchEndpoint>("inner_ep", 0U);
    auto outerEp = std::make_shared<HeadroomBatchEndpoint>("outer_ep", 6U);
    EXPECT_FALSE(co_await innerEp->Start());
    EXPECT_FALSE(co_await outerEp->Start());

    auto innerNode = std::make_shared<EndpointNode>(innerEp, "inner_node");
    auto outerNode = std::make_shared<EndpointNode>(outerEp, "outer_node");

    auto enc = std::make_shared<FecEncodeNode>("fec_enc_batch_hr", session, ioCtx.get_executor());
    enc->SetBatchOutput(outerNode->GetBatchOutputSink());

    auto graph = std::make_shared<PipelineGraph>("fec_batch_headroom_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(enc));
    EXPECT_FALSE(co_await graph->AttachEndpoint(
        innerNode, std::static_pointer_cast<PipelineSink<std::span<Packet>>>(enc)));

    EXPECT_EQ(innerNode->GetReadHeadroom(), 0U);
    EXPECT_EQ(enc->GetOutHeadroom(), 6U);

    Cancel cancel;
    std::vector<Packet> inBatch;
    for (uint32_t idx = 0; idx < 3; ++idx) {
      inBatch.push_back(MakePacket(MakePayload(120, 77U + idx)));
    }
    std::span<Packet> inSpan{inBatch};
    EXPECT_FALSE(co_await enc->Push(inSpan, cancel));
    EXPECT_EQ(outerEp->WriteBatchCalls, 1U);
    EXPECT_EQ(outerEp->ObservedCount, 3U);
    EXPECT_GE(outerEp->MinFrontSpace, 6U);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await innerEp->Stop());
    EXPECT_FALSE(co_await outerEp->Stop());
    passed = true;
    co_return;
  });

  ioCtx.restart();
  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(FecPipelineGraphTest, OutputConstraintNegotiatesEmittedPacketHeadroom) {
  class HeadroomCheckSink final : public PipelineNodeBase, public PipelineSink<Packet> {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "headroom_check_sink"; }
    [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
        -> std::optional<ConstraintBox> override {
      if (inputType != std::type_index(typeid(Packet))) {
        return std::nullopt;
      }
      return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = 6});
    }
    auto Push(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      ObservedCount += 1;
      MinFrontSpace = std::min(MinFrontSpace, packet.FrontSpace());
      co_return ErrorCode{};
    }
    std::size_t ObservedCount = 0;
    std::size_t MinFrontSpace = std::numeric_limits<std::size_t>::max();
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    FecConfig cfg{};
    cfg.SymbolSize = 200;
    cfg.Mtu = 240;
    auto session = std::make_shared<FecSession>(cfg);
    auto sink = std::make_shared<HeadroomCheckSink>();
    auto enc = std::make_shared<FecEncodeNode>("fec_enc_hr", session, ioCtx.get_executor(), sink);
    auto srcEp = std::make_shared<MockAppEndpoint>("src_ep");
    EXPECT_FALSE(co_await srcEp->Start());
    auto srcNode = std::make_shared<EndpointNode>(srcEp, "src_node");

    auto graph = std::make_shared<PipelineGraph>("fec_headroom_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(enc));
    EXPECT_FALSE(co_await graph->AttachEndpoint(srcNode, std::static_pointer_cast<PipelineSink<Packet>>(enc)));

    // FEC constructs fresh output packets, so upstream srcNode headroom stays 0 while enc output headroom becomes 6.
    EXPECT_EQ(srcNode->GetReadHeadroom(), 0U);
    EXPECT_EQ(enc->GetOutHeadroom(), 6U);

    Cancel cancel;
    Packet pkt = MakePacket(MakePayload(120, 42));
    EXPECT_FALSE(co_await enc->Push(pkt, cancel));
    EXPECT_GT(sink->ObservedCount, 0U);
    EXPECT_GE(sink->MinFrontSpace, 6U);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await srcEp->Stop());
    passed = true;
    co_return;
  });

  ioCtx.restart();
  ioCtx.run();
  EXPECT_TRUE(passed);
}
