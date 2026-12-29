#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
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
#include "FilterChaCha20Poly1305.hpp"
#include "FilterXor.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "LossSimulator.hpp"
#include "Manager.hpp"
#include "OmniYield.hpp"
#include "Packet.hpp"
#include "Pipe.hpp"
#include "PipelineBatchNodes.hpp"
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

    EXPECT_FALSE(co_await graph->AttachEndpoint(innerNodeA, fecEncA));
    EXPECT_FALSE(co_await graph->AttachEndpoint(outerNodeA, inFilterA));
    EXPECT_FALSE(co_await graph->AttachEndpoint(innerNodeB, fecEncB));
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
    EXPECT_FALSE(co_await graph->AttachEndpoint(srcNode, fecEnc));
    EXPECT_FALSE(co_await graph->AttachEndpoint(rxWireNode, fecDec));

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
    EXPECT_FALSE(co_await graph->AttachEndpoint(srcNode, enc));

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

TEST(FecPipelineGraphTest, BoundedUpstreamAvailableHeadroomDoesNotRejectFecGraph) {
  class Headroom6Sink final : public PipelineNodeBase, public PipelineSink<Packet> {
  public:
    explicit Headroom6Sink(std::string name) : _Name(std::move(name)) {}
    [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
    [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
        -> std::optional<ConstraintBox> override {
      if (inputType != std::type_index(typeid(Packet))) {
        return std::nullopt;
      }
      return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = 6U});
    }
    auto Push(Packet& pkt, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      ++ObservedCount;
      MinFrontSpace = std::min(MinFrontSpace, pkt.FrontSpace());
      co_return ErrorCode{};
    }
    std::size_t ObservedCount = 0;
    std::size_t MinFrontSpace = std::numeric_limits<std::size_t>::max();
  private:
    std::string _Name;
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("fec_bounded_avail_hr", [&]() -> Omni::Fiber::Coroutine<void> {
    FecConfig cfg{};
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 4;
    cfg.PingIntervalMs = 0;
    cfg.FeedbackTimeoutMs = 0;
    auto session = std::make_shared<FecSession>(cfg);
    auto sink = std::make_shared<Headroom6Sink>("hr6_sink");
    auto enc = std::make_shared<FecEncodeNode>("fec_enc_avail", session, ioCtx.get_executor(), sink);
    auto srcEp = std::make_shared<MockAppEndpoint>("src_bounded");
    EXPECT_FALSE(co_await srcEp->Start());
    // Upstream AvailableReadHeadroom == 0 < downstream RequiredHeadroom == 6 must still succeed across FEC.
    auto srcNode = std::make_shared<EndpointNode>(srcEp, "src_bounded_node", 0U);

    auto graph = std::make_shared<PipelineGraph>("fec_avail_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(enc));
    EXPECT_FALSE(co_await graph->AttachEndpoint(srcNode, enc));
    EXPECT_EQ(srcNode->GetReadHeadroom(), 0U);
    EXPECT_EQ(enc->GetOutHeadroom(), 6U);

    Cancel cancel;
    Packet pkt = MakePacket(MakePayload(120, 99));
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


TEST(FecPipelineGraphTest, BatchAdapterWrapsSinglePacketFecNodesForRecoveryHeadroomAndChunking) {
  class BoundedBatchSink final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
  public:
    BoundedBatchSink(std::size_t maxBatch, std::size_t reqHeadroom)
        : _MaxBatch(maxBatch), _ReqHeadroom(reqHeadroom) {}
    [[nodiscard]] auto GetName() const -> std::string override { return "bounded_fec_sink"; }
    [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
        -> std::optional<ConstraintBox> override {
      if (inputType != std::type_index(typeid(std::span<Packet>))) {
        return std::nullopt;
      }
      return ConstraintBox::Make<std::span<Packet>>(
          PacketBatchConstraint{.PerPacket = PacketConstraint{.RequiredHeadroom = _ReqHeadroom},
                                .MaxBatchSize = _MaxBatch});
    }
    auto Push(std::span<Packet>& batch, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      BatchSizes.push_back(batch.size());
      for (const auto& pkt : batch) {
        EXPECT_GE(pkt.FrontSpace(), _ReqHeadroom);
        auto d = pkt.Data();
        Frames.emplace_back(d.begin(), d.end());
      }
      co_return ErrorCode{};
    }
    std::vector<std::size_t> BatchSizes;
    std::vector<Bytes> Frames;

  private:
    std::size_t _MaxBatch;
    std::size_t _ReqHeadroom;
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("fec_generic_batch_test", [&]() -> Omni::Fiber::Coroutine<void> {
    FecConfig cfg{};
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 4;
    cfg.Overhead = 0.50F;
    cfg.MaxOverhead = 0.50F;
    cfg.TimeoutMs = 5;
    cfg.ReorderHoldMs = 0;
    cfg.PingIntervalMs = 0;
    cfg.FeedbackTimeoutMs = 0;

    std::array<uint8_t, 32> aeadKey{};
    aeadKey.fill(0x5AU);
    auto aeadEnc = std::make_shared<FilterChaCha20Poly1305>(aeadKey);
    auto aeadDec = std::make_shared<FilterChaCha20Poly1305>(aeadKey);

    auto encSession = std::make_shared<FecSession>(cfg);
    auto decSession = std::make_shared<FecSession>(cfg);
    auto wireSink = std::make_shared<BoundedBatchSink>(2U, 6U);
    auto encBatchFilter = std::make_shared<BatchFilterNode>("enc_aead", aeadEnc, wireSink, false);
    auto encCollector = std::make_shared<BatchCollectorSink>("enc_collect", encBatchFilter);
    auto fecEnc = std::make_shared<FecEncodeNode>("fec_enc", encSession, ioCtx.get_executor(), encCollector);
    auto encAdapter = std::make_shared<BatchAdapterNode>("enc_adapter", fecEnc, encCollector);

    auto appSink = std::make_shared<BoundedBatchSink>(0U, 0U);
    auto decCollector = std::make_shared<BatchCollectorSink>("dec_collect", appSink);
    auto fecDec = std::make_shared<FecDecodeNode>("fec_dec", decSession, ioCtx.get_executor(), decCollector);
    auto decAdapter = std::make_shared<BatchAdapterNode>("dec_adapter", fecDec, decCollector);
    auto decBatchFilter = std::make_shared<BatchFilterNode>("dec_aead", aeadDec, decAdapter, true);

    auto innerEp = std::make_shared<MockAppEndpoint>("inner_ep");
    auto outerEp = std::make_shared<MockAppEndpoint>("outer_ep");
    EXPECT_FALSE(co_await innerEp->Start());
    EXPECT_FALSE(co_await outerEp->Start());
    auto innerNode = std::make_shared<EndpointNode>(innerEp, "inner_node", 0U);
    auto outerNode = std::make_shared<EndpointNode>(outerEp, "outer_node", 0U);

    auto graph = std::make_shared<PipelineGraph>("fec_generic_batch_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachWorker(fecEnc));
    EXPECT_FALSE(co_await graph->AttachWorker(fecDec));
    EXPECT_FALSE(co_await graph->AttachEndpoint(
        innerNode, std::static_pointer_cast<PipelineSink<std::span<Packet>>>(encAdapter)));
    EXPECT_FALSE(co_await graph->AttachEndpoint(
        outerNode, std::static_pointer_cast<PipelineSink<std::span<Packet>>>(decBatchFilter)));

    // Headroom propagates cleanly: 6 (wireSink) + 12 (AEAD nonce) = 18 on fecEnc, 0 on innerNode!
    EXPECT_EQ(innerNode->GetReadHeadroom(), 0U);
    EXPECT_EQ(fecEnc->GetOutHeadroom(), 18U);
    EXPECT_EQ(encCollector->GetMaxOutBatchSize(), 2U);

    Cancel cancel;
    std::vector<Bytes> expected;
    std::vector<Packet> inBatch;
    for (uint32_t i = 0; i < 4; ++i) {
      expected.push_back(MakePayload(400, 900U + i));
      inBatch.push_back(MakePacket(expected.back()));
    }
    std::span<Packet> inSpan{inBatch};
    EXPECT_FALSE(co_await encAdapter->Push(inSpan, cancel));

    // Wait for fecEnc RunWorker to emit RS repair shard(s) out-of-band through encCollector -> encBatchFilter -> wireSink.
    boost::asio::steady_timer waitTimer(ioCtx);
    for (int step = 0; step < 40 && wireSink->Frames.size() <= 4U; ++step) {
      waitTimer.expires_after(std::chrono::milliseconds(5));
      (void)co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_GT(wireSink->Frames.size(), 4U);
    for (std::size_t sz : wireSink->BatchSizes) {
      EXPECT_LE(sz, 2U);
    }

    // Drop wire frame #1 and decrypt + RS-recover all 4 payloads through BatchFilter(rev) -> BatchAdapter(FecDec).
    std::vector<Packet> rxBatch;
    for (std::size_t i = 0; i < wireSink->Frames.size(); ++i) {
      if (i == 1U) {
        continue;
      }
      rxBatch.push_back(MakePacket(wireSink->Frames[i]));
    }
    std::span<Packet> rxSpan{rxBatch};
    EXPECT_FALSE(co_await decBatchFilter->Push(rxSpan, cancel));

    EXPECT_EQ(appSink->Frames.size(), 4U);
    EXPECT_EQ(decSession->Snapshot().RecoverRestoredPackets, 1U);
    for (const auto& exp : expected) {
      EXPECT_NE(std::ranges::find(appSink->Frames, exp), appSink->Frames.end());
    }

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
