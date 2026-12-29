#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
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
#include "PipelineConstraint.hpp"
#include "PipelineGraph.hpp"
#include "PipelineBatchNodes.hpp"
#include "PipelineNode.hpp"
#include "PipelineRoutingNodes.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"

using namespace gh;

namespace {

struct ControlMsg {
  int Code = 0;
};

struct ControlConstraint {};

} // namespace

namespace gh {

template <> struct MessageTraits<ControlMsg> {
  using Constraint = ControlConstraint;
  static constexpr const char* kTypeName = "ControlMsg";

  static auto MergeForward(const Constraint& /*lhs*/, const Constraint& /*rhs*/) -> Constraint { return {}; }
  static auto MergeBackward(const Constraint& /*lhs*/, const Constraint& /*rhs*/) -> Constraint { return {}; }
  static auto IsSatisfiable(const Constraint& /*constraint*/) -> ErrorCode { return ErrorCode{}; }
  static auto CheckMessage(const Constraint& /*constraint*/, const ControlMsg& /*msg*/) -> ErrorCode {
    return ErrorCode{};
  }
};


} // namespace gh

namespace {

auto MakePacket(uint8_t tag, std::size_t size = 8, std::size_t offset = 0) -> Packet {
  Packet p(size, offset);
  std::ranges::fill(p.Data(), tag);
  return p;
}

class MockQueueEndpoint : public Endpoint {
public:
  explicit MockQueueEndpoint(std::string name, std::size_t requiredHeadroom = 0)
      : _Name(std::move(name)), _RequiredHeadroom(requiredHeadroom) {}
  ~MockQueueEndpoint() override {
    if (!_InPipe.IsClosed()) {
      _InPipe.GetConsumer().DiscardAndClose();
    }
  }

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetRequiredHeadroom() const -> std::size_t override { return _RequiredHeadroom; }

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
  std::size_t _RequiredHeadroom = 0;
  Omni::Fiber::Pipe<Packet> _InPipe;
  std::vector<std::vector<uint8_t>> _Written;
  std::size_t _ExpectedCount = 0;
  std::shared_ptr<Omni::Fiber::Event<void>> _DoneEvent;
};

class SerializedCheckSink final : public PipelineNodeBase, public PipelineSink<Packet> {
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

class RecordingSink final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  explicit RecordingSink(std::string name, ErrorCode returnError = {}, std::size_t requiredHeadroom = 0)
      : _Name(std::move(name)), _ReturnError(returnError), _RequiredHeadroom(requiredHeadroom) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
      -> std::optional<ConstraintBox> override {
    if (inputType != std::type_index(typeid(Packet)) || _RequiredHeadroom == 0) {
      return std::nullopt;
    }
    return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = _RequiredHeadroom});
  }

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
  std::size_t _RequiredHeadroom = 0;
  std::vector<std::vector<uint8_t>> _Received;
  std::size_t _ExpectedCount = 0;
  std::shared_ptr<Omni::Fiber::Event<void>> _DoneEvent;
};

// Accepts both Packet and ControlMsg on separate statically typed PipelineSink bases.
class MultiTypeSink final : public PipelineNodeBase, public PipelineSink<Packet>, public PipelineSink<ControlMsg> {
public:
  explicit MultiTypeSink(std::string name) : _Name(std::move(name)) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Push(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    PacketCount += 1;
    LastPacketByte = packet.Data().empty() ? 0 : packet.Data()[0];
    co_return ErrorCode{};
  }

  auto Push(ControlMsg& msg, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    ControlCount += 1;
    LastControlCode = msg.Code;
    co_return ErrorCode{};
  }

  std::size_t PacketCount = 0;
  uint8_t LastPacketByte = 0;
  std::size_t ControlCount = 0;
  int LastControlCode = 0;

private:
  std::string _Name;
};

// Translating node that adds/subtracts headroom on Packet edges.
class HeaderPrependNode final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  HeaderPrependNode(std::string name, std::size_t headerBytes, std::shared_ptr<PipelineSink<Packet>> next)
      : _Name(std::move(name)), _HeaderBytes(headerBytes), _Next(std::move(next)) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Next); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  [[nodiscard]] auto TranslateForwardConstraint(const std::optional<ConstraintBox>& input,
                                                const PipelineEdgeInfo& outEdge) const
      -> std::expected<ConstraintBox, ErrorCode> override {
    if (!input.has_value() || outEdge.MessageType != std::type_index(typeid(Packet))) {
      return outEdge.MakeDefaultConstraint();
    }
    auto pkt = input->Get<Packet>();
    if (pkt.AvailableHeadroom < _HeaderBytes) {
      return std::unexpected(Error(AppErrorCategory::kInvalidPacketReserved));
    }
    if (pkt.AvailableHeadroom != std::numeric_limits<std::size_t>::max()) {
      pkt.AvailableHeadroom -= _HeaderBytes;
    }
    return ConstraintBox::Make<Packet>(pkt);
  }

  [[nodiscard]] auto TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                 const ConstraintBox& outConstraint,
                                                 std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> override {
    if (inputType != std::type_index(typeid(Packet))) {
      return std::nullopt;
    }
    auto pkt = outConstraint.Get<Packet>();
    pkt.RequiredHeadroom += _HeaderBytes;
    return ConstraintBox::Make<Packet>(pkt);
  }

  void SetNext(std::shared_ptr<PipelineSink<Packet>> next) { _Next = std::move(next); }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (!_Next) {
      co_return ErrorCode{};
    }
    co_return co_await _Next->Push(packet, cancel);
  }

private:
  std::string _Name;
  std::size_t _HeaderBytes = 0;
  std::shared_ptr<PipelineSink<Packet>> _Next;
};

// Test-only type-changing node: gathers Packet -> std::span<Packet>.
class BatchNode final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  BatchNode(std::string name, std::size_t maxBatch, std::shared_ptr<PipelineSink<std::span<Packet>>> output)
      : _Name(std::move(name)), _MaxBatch(maxBatch), _EffectiveBatch(maxBatch), _Output(std::move(output)) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Output); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  [[nodiscard]] auto TranslateForwardConstraint(const std::optional<ConstraintBox>& input,
                                                const PipelineEdgeInfo& outEdge) const
      -> std::expected<ConstraintBox, ErrorCode> override {
    if (outEdge.MessageType != std::type_index(typeid(std::span<Packet>))) {
      return outEdge.MakeDefaultConstraint();
    }
    PacketConstraint perPacket;
    if (input.has_value() && input->GetType() == std::type_index(typeid(Packet))) {
      perPacket = input->Get<Packet>();
    }
    return ConstraintBox::Make<std::span<Packet>>(PacketBatchConstraint{
        .PerPacket = perPacket,
        .MaxBatchSize = _MaxBatch,
    });
  }

  [[nodiscard]] auto TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                 const ConstraintBox& outConstraint,
                                                 std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> override {
    if (inputType != std::type_index(typeid(Packet))) {
      return std::nullopt;
    }
    const auto& batch = outConstraint.Get<std::span<Packet>>();
    return ConstraintBox::Make<Packet>(batch.PerPacket);
  }

  auto OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/, const ConstraintBox& constraint)
      -> ErrorCode override {
    if (const auto* batch = constraint.TryGet<std::span<Packet>>(); batch != nullptr && batch->MaxBatchSize > 0) {
      _EffectiveBatch = std::min(_MaxBatch, batch->MaxBatchSize);
    }
    return ErrorCode{};
  }

  [[nodiscard]] auto GetEffectiveBatch() const -> std::size_t { return _EffectiveBatch; }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    _Buffer.push_back(std::move(packet));
    if (_Buffer.size() < _EffectiveBatch) {
      co_return ErrorCode{};
    }
    std::span<Packet> span{_Buffer};
    auto err = _Output ? co_await _Output->Push(span, cancel) : ErrorCode{};
    _Buffer.clear();
    co_return err;
  }

private:
  std::string _Name;
  std::size_t _MaxBatch = 1;
  std::size_t _EffectiveBatch = 1;
  std::vector<Packet> _Buffer;
  std::shared_ptr<PipelineSink<std::span<Packet>>> _Output;
};

class BatchSink final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
public:
  explicit BatchSink(std::string name, std::size_t requiredPerPacketHeadroom, std::size_t maxBatchSize)
      : _Name(std::move(name)), _RequiredHeadroom(requiredPerPacketHeadroom), _MaxBatchSize(maxBatchSize) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
      -> std::optional<ConstraintBox> override {
    if (inputType != std::type_index(typeid(std::span<Packet>))) {
      return std::nullopt;
    }
    return ConstraintBox::Make<std::span<Packet>>(PacketBatchConstraint{
        .PerPacket = PacketConstraint{.RequiredHeadroom = _RequiredHeadroom},
        .MaxBatchSize = _MaxBatchSize,
    });
  }

  auto Push(std::span<Packet>& batch, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    LastBatchSize = batch.size();
    BatchesReceived += 1;
    co_return ErrorCode{};
  }

  std::size_t LastBatchSize = 0;
  std::size_t BatchesReceived = 0;

private:
  std::string _Name;
  std::size_t _RequiredHeadroom = 0;
  std::size_t _MaxBatchSize = 0;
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

    auto filter = std::make_shared<FilterXor>(std::vector<char>{0x5A});
    auto filterFwd = std::make_shared<FilterNode>("fwd", filter, node2->GetOutputSink());
    auto filterRev = std::make_shared<FilterNode>("rev", filter, node1->GetOutputSink());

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

    auto fanIn = std::make_shared<FanInNode<Packet>>("OsFanIn", sink);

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
    cancel2.Trigger();
    co_await current.Join(f2);
    EXPECT_EQ(err2, Error(AppErrorCategory::kOperationAborted));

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
    auto fanOut = std::make_shared<FanOutNode<Packet>>("tee", true);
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
  std::weak_ptr<PipelineSink<Packet>> weakSink;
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
    auto tap = std::make_shared<TapNode<Packet>>(
        "tap", [&](const Packet& p) { observed.push_back(p.Data()[0]); }, sink);

    Cancel cancel;
    Packet pkt = MakePacket(0x77, 4);
    EXPECT_FALSE(co_await tap->Push(pkt, cancel));
    EXPECT_EQ(observed.size(), 1U);
    EXPECT_EQ(observed[0], 0x77);
    EXPECT_EQ(sink->GetReceived().size(), 1U);

    auto fanOut = std::make_shared<FanOutNode<Packet>>("tee_strict", false);
    bool secondarySawMark = false;
    auto tapMark = std::make_shared<TapNode<Packet>>(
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

TEST(PipelineGraphTest, MultiTypeSinkAcceptsDistinctTypedEdges) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto multi = std::make_shared<MultiTypeSink>("multi");
    std::shared_ptr<PipelineSink<Packet>> pktSink = multi;
    std::shared_ptr<PipelineSink<ControlMsg>> ctrlSink = multi;

    Cancel cancel;
    Packet pkt = MakePacket(0xAB, 4);
    ControlMsg ctrl{.Code = 99};
    EXPECT_FALSE(co_await pktSink->Push(pkt, cancel));
    EXPECT_FALSE(co_await ctrlSink->Push(ctrl, cancel));

    EXPECT_EQ(multi->PacketCount, 1U);
    EXPECT_EQ(multi->LastPacketByte, 0xAB);
    EXPECT_EQ(multi->ControlCount, 1U);
    EXPECT_EQ(multi->LastControlCode, 99);
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, HeadroomAccumulatesAndFanOutMergesAndDynamicAttachBumps) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto ep = std::make_shared<MockQueueEndpoint>("src");
    EXPECT_FALSE(co_await ep->Start());
    auto graph = std::make_shared<PipelineGraph>("HeadroomGraph");
    EXPECT_FALSE(co_await graph->Start());

    auto epNode = std::make_shared<EndpointNode>(ep, "srcNode");
    auto fanOut = std::make_shared<FanOutNode<Packet>>("tee");
    auto smallBranch = std::make_shared<RecordingSink>("small", ErrorCode{}, 2);
    fanOut->AddTarget(smallBranch, true);

    EXPECT_FALSE(co_await graph->AttachEndpoint(epNode, fanOut));
    EXPECT_EQ(epNode->GetReadHeadroom(), 2U);

    // Add a chained branch requiring 4 (prepend) + 3 (sink) = 7 bytes.
    auto sink3 = std::make_shared<RecordingSink>("sink3", ErrorCode{}, 3);
    auto prepend4 = std::make_shared<HeaderPrependNode>("prepend4", 4, sink3);
    fanOut->AddTarget(prepend4, false);

    // Re-resolve bumps headroom from 2 -> 7.
    EXPECT_FALSE(graph->ResolveConstraints());
    EXPECT_EQ(epNode->GetReadHeadroom(), 7U);

    // CheckMessage detects undersized pre-bump packet vs properly sized packet.
    PacketConstraint resolved{.RequiredHeadroom = epNode->GetReadHeadroom()};
    EXPECT_EQ(MessageTraits<Packet>::CheckMessage(resolved, MakePacket(1, 4, 2)),
              Error(AppErrorCategory::kInvalidPacketReserved));
    EXPECT_FALSE(MessageTraits<Packet>::CheckMessage(resolved, MakePacket(1, 4, 7)));

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, HeadroomConflictAndCycleAreRejected) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto ep = std::make_shared<MockQueueEndpoint>("fixed_src");
    EXPECT_FALSE(co_await ep->Start());
    auto graph = std::make_shared<PipelineGraph>("ConflictGraph");
    EXPECT_FALSE(co_await graph->Start());

    // Fixed producer cap = 4 bytes, downstream requires 6 bytes -> rejected.
    auto epNode = std::make_shared<EndpointNode>(ep, "fixedNode", 4);
    auto sink = std::make_shared<RecordingSink>("sink6", ErrorCode{}, 6);
    EXPECT_EQ(co_await graph->AttachEndpoint(epNode, sink), Error(AppErrorCategory::kInvalidPacketReserved));

    // Cycle detection: nodeA -> nodeB -> nodeA.
    auto nodeA = std::make_shared<HeaderPrependNode>("A", 2, nullptr);
    auto nodeB = std::make_shared<HeaderPrependNode>("B", 2, nodeA);
    nodeA->SetNext(nodeB);
    auto epNodeUnbounded = std::make_shared<EndpointNode>(ep, "unboundedNode");
    EXPECT_EQ(co_await graph->AttachEndpoint(epNodeUnbounded, nodeA),
              std::make_error_code(std::errc::invalid_argument));
    nodeA->SetNext(nullptr); // Break cycle for clean teardown.

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, BatchNodeTranslatesConstraintsAcrossMessageTypes) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto ep = std::make_shared<MockQueueEndpoint>("src");
    EXPECT_FALSE(co_await ep->Start());
    auto graph = std::make_shared<PipelineGraph>("BatchGraph");
    EXPECT_FALSE(co_await graph->Start());

    auto epNode = std::make_shared<EndpointNode>(ep, "srcNode");
    auto batchSink = std::make_shared<BatchSink>("batch_sink", 5, 2);
    auto batchNode = std::make_shared<BatchNode>("batcher", 8, batchSink);

    EXPECT_FALSE(co_await graph->AttachEndpoint(epNode, batchNode));
    // Backward translation propagated per-packet headroom 5 across Packet <-> std::span<Packet>.
    EXPECT_EQ(epNode->GetReadHeadroom(), 5U);
    // Downstream MaxBatchSize=2 clamped BatchNode's effective batch size from 8 -> 2.
    EXPECT_EQ(batchNode->GetEffectiveBatch(), 2U);

    Cancel cancel;
    Packet p1 = MakePacket(1, 4, 5);
    Packet p2 = MakePacket(2, 4, 5);
    EXPECT_FALSE(co_await batchNode->Push(p1, cancel));
    EXPECT_EQ(batchSink->BatchesReceived, 0U);
    EXPECT_FALSE(co_await batchNode->Push(p2, cancel));
    EXPECT_EQ(batchSink->BatchesReceived, 1U);
    EXPECT_EQ(batchSink->LastBatchSize, 2U);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, EndpointNodeBatchEdgePropagatesConstraintsAndAccountsStats) {
  class BatchQueueEndpoint final : public Endpoint {
  public:
    explicit BatchQueueEndpoint(std::string name, std::size_t requiredHeadroom = 0)
        : _Name(std::move(name)), _RequiredHeadroom(requiredHeadroom) {}
    [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
    [[nodiscard]] auto GetRequiredHeadroom() const -> std::size_t override { return _RequiredHeadroom; }

    auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      if (_Queue.empty()) {
        co_return Error(AppErrorCategory::kEndOfStream);
      }
      packet = std::move(_Queue.front());
      _Queue.erase(_Queue.begin());
      co_return ErrorCode{};
    }

    auto ReadBatch(std::span<Packet> packets, std::size_t& packetsRead, Cancel& cancel)
        -> Omni::Fiber::Coroutine<ErrorCode> override {
      packetsRead = 0;
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      while (packetsRead < packets.size() && !_Queue.empty()) {
        packets[packetsRead] = std::move(_Queue.front());
        _Queue.erase(_Queue.begin());
        ++packetsRead;
      }
      if (packetsRead == 0) {
        co_return Error(AppErrorCategory::kEndOfStream);
      }
      co_return ErrorCode{};
    }

    auto Write(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      _Written.push_back(std::vector<uint8_t>(packet.Data().begin(), packet.Data().end()));
      co_return ErrorCode{};
    }

    auto WriteBatch(std::span<Packet> packets, std::size_t& packetsWritten, Cancel& /*cancel*/)
        -> Omni::Fiber::Coroutine<ErrorCode> override {
      packetsWritten = 0;
      for (std::size_t i = 0; i < packets.size(); ++i) {
        if (_FailAtIndex == static_cast<int>(i)) {
          _FailAtIndex = -1;
          co_return std::error_code(EIO, std::system_category());
        }
        _Written.push_back(std::vector<uint8_t>(packets[i].Data().begin(), packets[i].Data().end()));
        ++packetsWritten;
      }
      co_return ErrorCode{};
    }

    void PushRx(Packet p) { _Queue.push_back(std::move(p)); }
    void FailNextWriteAt(int idx) { _FailAtIndex = idx; }
    [[nodiscard]] auto GetWritten() const -> const std::vector<std::vector<uint8_t>>& { return _Written; }

  protected:
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

  private:
    std::string _Name;
    std::size_t _RequiredHeadroom = 0;
    int _FailAtIndex = -1;
    std::vector<Packet> _Queue;
    std::vector<std::vector<uint8_t>> _Written;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto epIn = std::make_shared<BatchQueueEndpoint>("in");
    auto epOut = std::make_shared<BatchQueueEndpoint>("out", 4);
    EXPECT_FALSE(co_await epIn->Start());
    EXPECT_FALSE(co_await epOut->Start());

    auto graph = std::make_shared<PipelineGraph>("BatchEndpointGraph");
    EXPECT_FALSE(co_await graph->Start());

    auto nodeIn = std::make_shared<EndpointNode>(epIn, "inNode", std::numeric_limits<std::size_t>::max(), 2);
    auto nodeOut = std::make_shared<EndpointNode>(epOut, "outNode");

    // 1. Verify mid-batch non-critical (system_category EIO) error skips offending packet and accounts accurately.
    epOut->FailNextWriteAt(1);
    std::vector<Packet> batch;
    batch.push_back(MakePacket(0xA1, 3, 4));
    batch.push_back(MakePacket(0xA2, 4, 4));
    batch.push_back(MakePacket(0xA3, 5, 4));
    std::span<Packet> span{batch};
    Cancel cancel;
    EXPECT_FALSE(co_await nodeOut->GetBatchOutputSink()->Push(span, cancel));
    EXPECT_EQ(epOut->GetWritten().size(), 2U);
    EXPECT_EQ(nodeOut->GetTrafficStats().ForwardPackets, 2U);
    EXPECT_EQ(nodeOut->GetTrafficStats().ForwardBytes, 8U);

    // 2. Attach batch edge; verify headroom (4) propagates backward and queued RX batches account cleanly.
    epIn->PushRx(MakePacket(0x11, 5));
    epIn->PushRx(MakePacket(0x22, 6));
    epIn->PushRx(MakePacket(0x33, 7));
    EXPECT_FALSE(co_await graph->AttachEndpoint(nodeIn, nodeOut->GetBatchOutputSink()));
    EXPECT_EQ(nodeIn->GetReadHeadroom(), 4U);

    boost::asio::steady_timer timer(io.get_executor());
    timer.expires_after(std::chrono::milliseconds(30));
    co_await timer.async_wait(Omni::Fiber::AsioUseFiber);

    EXPECT_EQ(nodeIn->GetTrafficStats().BackwardPackets, 3U);
    EXPECT_EQ(nodeIn->GetTrafficStats().BackwardBytes, 18U);
    EXPECT_EQ(nodeOut->GetTrafficStats().ForwardPackets, 5U);
    EXPECT_EQ(nodeOut->GetTrafficStats().ForwardBytes, 26U);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await epIn->Stop());
    EXPECT_FALSE(co_await epOut->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, DetachEndpointClearsBatchTargetAndBreaksCycle) {
  class BatchLoopNode final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
  public:
    BatchLoopNode(std::string name, std::shared_ptr<PipelineSink<std::span<Packet>>> out)
        : _Name(std::move(name)), _Out(std::move(out)) {}
    [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
    [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
      if (auto edge = MakePipelineEdge(_Out); edge.has_value()) {
        return {std::move(*edge)};
      }
      return {};
    }
    auto Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_return _Out ? co_await _Out->Push(batch, cancel) : ErrorCode{};
    }
  private:
    std::string _Name;
    std::shared_ptr<PipelineSink<std::span<Packet>>> _Out;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("detach_batch_cycle", [&]() -> Omni::Fiber::Coroutine<void> {
    auto epA = std::make_shared<MockQueueEndpoint>("epA");
    auto epB = std::make_shared<MockQueueEndpoint>("epB");
    EXPECT_FALSE(co_await epA->Start());
    EXPECT_FALSE(co_await epB->Start());
    auto graph = std::make_shared<PipelineGraph>("DetachBatchGraph");
    EXPECT_FALSE(co_await graph->Start());

    std::weak_ptr<EndpointNode> weakA;
    std::weak_ptr<EndpointNode> weakB;
    {
      auto nodeA = std::make_shared<EndpointNode>(epA, "nodeA");
      auto nodeB = std::make_shared<EndpointNode>(epB, "nodeB");
      weakA = nodeA;
      weakB = nodeB;
      auto bridgeAB = std::make_shared<BatchLoopNode>("ab", nodeB->GetBatchOutputSink());
      auto bridgeBA = std::make_shared<BatchLoopNode>("ba", nodeA->GetBatchOutputSink());
      EXPECT_FALSE(co_await graph->AttachEndpoint(nodeA, bridgeAB));
      EXPECT_FALSE(co_await graph->AttachEndpoint(nodeB, bridgeBA));
      EXPECT_FALSE(co_await graph->DetachEndpoint(nodeA));
      EXPECT_FALSE(co_await graph->DetachEndpoint(nodeB));
      EXPECT_EQ(nodeA->GetBatchReadTarget(), nullptr);
      EXPECT_EQ(nodeB->GetBatchReadTarget(), nullptr);
    }
    EXPECT_TRUE(weakA.expired());
    EXPECT_TRUE(weakB.expired());

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await epA->Stop());
    EXPECT_FALSE(co_await epB->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, AttachEndpointRollsBackOnStoppedGraphAndReplaceRespectsAttachmentAndHeadroom) {
  class HeadroomEp final : public Endpoint {
  public:
    HeadroomEp(std::string name, std::size_t req) : _Name(std::move(name)), _Req(req) {}
    [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
    [[nodiscard]] auto GetRequiredHeadroom() const -> std::size_t override { return _Req; }
    void SetReadHeadroom(std::size_t hr) override { RecordedReadHeadroom = hr; }
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto Read(Packet& /*p*/, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      ++ReadCalls;
      (void)co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), []() -> void {}));
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto Write(Packet& /*p*/, Cancel& /*c*/) -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    std::size_t RecordedReadHeadroom = 0;
    std::size_t ReadCalls = 0;
  private:
    std::string _Name;
    std::size_t _Req = 0;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("attach_replace_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto epIn = std::make_shared<HeadroomEp>("epIn", 0U);
    auto epIn2 = std::make_shared<HeadroomEp>("epIn2", 0U);
    auto epOut = std::make_shared<HeadroomEp>("epOut", 2U);
    auto epOutBig = std::make_shared<HeadroomEp>("epOutBig", 8U);
    EXPECT_FALSE(co_await epIn->Start());
    EXPECT_FALSE(co_await epIn2->Start());
    EXPECT_FALSE(co_await epOut->Start());
    EXPECT_FALSE(co_await epOutBig->Start());

    auto nodeIn = std::make_shared<EndpointNode>(epIn, "nodeIn", 4U);
    auto nodeOut = std::make_shared<EndpointNode>(epOut, "nodeOut");

    auto stoppedGraph = std::make_shared<PipelineGraph>("Stopped");
    EXPECT_EQ(co_await stoppedGraph->AttachEndpoint(nodeIn, nodeOut->GetOutputSink()),
              Error(AppErrorCategory::kOperationAborted));
    EXPECT_EQ(nodeIn->GetReadTarget(), nullptr);
    EXPECT_EQ(nodeIn->GetBatchReadTarget(), nullptr);

    auto graph = std::make_shared<PipelineGraph>("Live");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(nodeIn, nodeOut->GetOutputSink()));
    EXPECT_EQ(nodeIn->GetReadHeadroom(), 2U);

    // Swap attached epIn -> epIn2: headroom propagates.
    EXPECT_FALSE(co_await graph->ReplaceEndpoint(nodeIn, epIn2));
    EXPECT_EQ(epIn2->RecordedReadHeadroom, 2U);

    // Swap unattached output-only nodeOut -> epOutBig (exceeds nodeIn AvailableReadHeadroom=4): rejected & rolled back.
    EXPECT_EQ(co_await graph->ReplaceEndpoint(nodeOut, epOutBig), Error(AppErrorCategory::kInvalidPacketReserved));
    EXPECT_EQ(nodeOut->GetEndpoint(), epOut);
    EXPECT_EQ(epOutBig->ReadCalls, 0U);

    // Valid swap on unattached output-only nodeOut must NOT spawn a reader fiber.
    auto epOut4 = std::make_shared<HeadroomEp>("epOut4", 4U);
    EXPECT_FALSE(co_await epOut4->Start());
    EXPECT_FALSE(co_await graph->ReplaceEndpoint(nodeOut, epOut4));
    EXPECT_EQ(nodeIn->GetReadHeadroom(), 4U);
    boost::asio::steady_timer timer(io.get_executor());
    timer.expires_after(std::chrono::milliseconds(10));
    co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    EXPECT_EQ(epOut4->ReadCalls, 0U);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await epIn->Stop());
    EXPECT_FALSE(co_await epIn2->Stop());
    EXPECT_FALSE(co_await epOut->Stop());
    EXPECT_FALSE(co_await epOut4->Stop());
    EXPECT_FALSE(co_await epOutBig->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, OutputSinkNormalizesAsioCanceledAndRetriesMutatingBatchSafely) {
  class CancelAndMutateEp final : public Endpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "CancelAndMutateEp"; }
    [[nodiscard]] auto GetRequiredHeadroom() const -> std::size_t override { return 2U; }
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto Read(Packet& /*p*/, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      (void)co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), []() -> void {}));
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto Write(Packet& /*p*/, Cancel& /*c*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_return std::make_error_code(std::errc::operation_canceled);
    }
    auto WriteBatch(std::span<Packet> packets, std::size_t& packetsWritten, Cancel& /*cancel*/)
        -> Omni::Fiber::Coroutine<ErrorCode> override {
      packetsWritten = 0;
      if (ReturnCancel) {
        co_return std::make_error_code(std::errc::operation_canceled);
      }
      for (const auto& pkt : packets) {
        if (pkt._Offset < sizeof(uint16_t)) {
          co_return Error(AppErrorCategory::kInvalidPacketReserved);
        }
      }
      for (auto& pkt : packets) {
        pkt.PushFront(static_cast<uint16_t>(0x1234));
      }
      if (FailOnceAt == 1) {
        FailOnceAt = -1;
        Sent.emplace_back(packets[0].Data().begin(), packets[0].Data().end());
        packetsWritten = 1;
        for (std::size_t i = 1; i < packets.size(); ++i) {
          (void)packets[i].PopFront<uint16_t>();
        }
        co_return std::error_code(EIO, std::system_category());
      }
      for (auto& pkt : packets) {
        Sent.emplace_back(pkt.Data().begin(), pkt.Data().end());
        ++packetsWritten;
      }
      co_return ErrorCode{};
    }
    bool ReturnCancel = false;
    int FailOnceAt = 1;
    std::vector<std::vector<uint8_t>> Sent;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("cancel_and_mutate_batch", [&]() -> Omni::Fiber::Coroutine<void> {
    auto ep = std::make_shared<CancelAndMutateEp>();
    EXPECT_FALSE(co_await ep->Start());
    auto node = std::make_shared<EndpointNode>(ep, "epNode");
    Cancel cancel;

    // 1. Single and batch write translate operation_canceled -> kOperationAborted.
    Packet single = MakePacket(0x55, 4, 2);
    EXPECT_EQ(co_await node->GetOutputSink()->Push(single, cancel), Error(AppErrorCategory::kOperationAborted));
    ep->ReturnCancel = true;
    std::vector<Packet> cancelBatch;
    cancelBatch.push_back(MakePacket(0x66, 4, 2));
    std::span<Packet> cancelSpan{cancelBatch};
    EXPECT_EQ(co_await node->GetBatchOutputSink()->Push(cancelSpan, cancel),
              Error(AppErrorCategory::kOperationAborted));

    // 2. Rolled-back packets retry cleanly with exact 2B headroom and no double header.
    ep->ReturnCancel = false;
    std::vector<Packet> batch;
    batch.push_back(MakePacket(0x11, 4, 2));
    batch.push_back(MakePacket(0x22, 4, 2));
    batch.push_back(MakePacket(0x33, 4, 2));
    std::span<Packet> span{batch};
    EXPECT_FALSE(co_await node->GetBatchOutputSink()->Push(span, cancel));
    EXPECT_EQ(ep->Sent.size(), 2U);
    EXPECT_EQ(ep->Sent[0].size(), 6U);
    EXPECT_EQ(ep->Sent[1].size(), 6U);

    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}


TEST(PipelineGraphTest, BatchAdapterNodeWrapsSingleAndChainedNodesWithHeadroomAndMaxBatchSize) {
  class HeadroomFilter final : public Filter {
  public:
    explicit HeadroomFilter(std::size_t reqHeadroom, bool dropEven = false)
        : _ReqHeadroom(reqHeadroom), _DropEven(dropEven) {}
    auto Pipe(Packet& packet, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<std::error_code> override {
      if (_DropEven && !packet.Data().empty() && (packet.Data()[0] % 2U == 0U)) {
        co_return Error(AppMinorErrorCategory::kPacketDropped);
      }
      EXPECT_GE(packet.FrontSpace(), _ReqHeadroom);
      if (!packet.Data().empty()) {
        packet.Data()[0] ^= 0xFFU;
      }
      co_return std::error_code{};
    }
    [[nodiscard]] auto GetRequiredHeadroom(bool /*reverse*/ = false) const -> std::size_t override { return _ReqHeadroom; }

  private:
    std::size_t _ReqHeadroom;
    bool _DropEven;
  };

  class BoundedBatchSink final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
  public:
    explicit BoundedBatchSink(std::size_t maxBatch, std::size_t reqHeadroom)
        : _MaxBatch(maxBatch), _ReqHeadroom(reqHeadroom) {}
    [[nodiscard]] auto GetName() const -> std::string override { return "bounded_batch_sink"; }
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
        if (!pkt.Data().empty()) {
          ReceivedFirstBytes.push_back(pkt.Data()[0]);
        }
      }
      co_return ErrorCode{};
    }
    std::vector<std::size_t> BatchSizes;
    std::vector<uint8_t> ReceivedFirstBytes;

  private:
    std::size_t _MaxBatch;
    std::size_t _ReqHeadroom;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("batch_adapter_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sink = std::make_shared<BoundedBatchSink>(2U, 6U);
    auto collector = std::make_shared<BatchCollectorSink>("collector", sink);
    auto inner2 = std::make_shared<FilterNode>("f2", std::make_shared<HeadroomFilter>(6U, false), collector);
    auto inner1 = std::make_shared<FilterNode>("f1", std::make_shared<HeadroomFilter>(6U, true), inner2);
    auto adapter = std::make_shared<BatchAdapterNode>("adapter", inner1, collector);

    auto ep = std::make_shared<MockQueueEndpoint>("src_ep");
    EXPECT_FALSE(co_await ep->Start());
    auto epNode = std::make_shared<EndpointNode>(ep, "src_node");

    auto graph = std::make_shared<PipelineGraph>("batch_adapter_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(epNode, std::static_pointer_cast<PipelineSink<std::span<Packet>>>(adapter)));

    // Constraint propagated backwards through BatchAdapter -> f1(6) -> f2(6) -> BatchCollector -> BoundedBatchSink(6) = 18.
    EXPECT_EQ(epNode->GetReadHeadroom(), 18U);
    EXPECT_EQ(collector->GetMaxOutBatchSize(), 2U);

    // Send 9 packets (bytes 1..9); even bytes (2,4,6,8) dropped -> 5 packets kept -> chunks [2, 2, 1].
    std::vector<Packet> batch;
    for (uint8_t i = 1; i <= 9; ++i) {
      batch.push_back(MakePacket(i, 4, 18));
    }
    std::span<Packet> span{batch};
    Cancel cancel;
    EXPECT_FALSE(co_await adapter->Push(span, cancel));

    EXPECT_EQ(sink->BatchSizes.size(), 3U);
    if (sink->BatchSizes.size() == 3U) {
      EXPECT_EQ(sink->BatchSizes[0], 2U);
      EXPECT_EQ(sink->BatchSizes[1], 2U);
      EXPECT_EQ(sink->BatchSizes[2], 1U);
    }
    EXPECT_EQ(sink->ReceivedFirstBytes, (std::vector<uint8_t>{1U, 3U, 5U, 7U, 9U})); // double-XOR restores original

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, BatchCollectorSinkSerializesOutOfBandAsyncPushSafely) {
  class RecordingBatchSink final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "rec_batch_sink"; }
    auto Push(std::span<Packet>& batch, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      Sizes.push_back(batch.size());
      for (const auto& p : batch) {
        Bytes.push_back(p.Data()[0]);
      }
      co_return ErrorCode{};
    }
    std::vector<std::size_t> Sizes;
    std::vector<uint8_t> Bytes;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("collector_oob_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sink = std::make_shared<RecordingBatchSink>();
    auto collector = std::make_shared<BatchCollectorSink>("oob_collector", sink);
    Cancel cancel;

    // Out-of-band push when _Collecting == false forwards immediately as a 1-packet span.
    Packet oob = MakePacket(0xAA, 4, 0);
    EXPECT_FALSE(co_await collector->Push(oob, cancel));
    EXPECT_EQ(sink->Sizes, (std::vector<std::size_t>{1U}));
    EXPECT_EQ(sink->Bytes, (std::vector<uint8_t>{0xAA}));

    // Collected batch push flushes together in one span.
    auto collectLock = co_await collector->AcquireCollectScope(cancel);
    EXPECT_NE(collectLock, nullptr);
    Packet b1 = MakePacket(0x11, 4, 0);
    Packet b2 = MakePacket(0x22, 4, 0);
    EXPECT_FALSE(co_await collector->Push(b1, cancel));
    EXPECT_FALSE(co_await collector->Push(b2, cancel));
    EXPECT_EQ(sink->Sizes.size(), 1U);
    EXPECT_FALSE(co_await collector->EndCollectAndFlush(cancel));
    collectLock.reset();
    EXPECT_EQ(sink->Sizes, (std::vector<std::size_t>{1U, 2U}));
    EXPECT_EQ(sink->Bytes, (std::vector<uint8_t>{0xAA, 0x11, 0x22}));
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, BatchFilterNodeCompactsDroppedPacketsAndChunksMaxBatchSize) {
  class SelectiveDropFilter final : public Filter {
  public:
    auto Pipe(Packet& pkt, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<std::error_code> override {
      if (pkt.Data()[0] % 2U == 0U) {
        co_return Error(AppMinorErrorCategory::kPacketDropped);
      }
      pkt.Data()[0] ^= 0x0FU;
      co_return std::error_code{};
    }
  };
  class BoundedSink final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "bf_sink"; }
    [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
        -> std::optional<ConstraintBox> override {
      if (inputType != std::type_index(typeid(std::span<Packet>))) {
        return std::nullopt;
      }
      return ConstraintBox::Make<std::span<Packet>>(PacketBatchConstraint{.MaxBatchSize = 2U});
    }
    auto Push(std::span<Packet>& batch, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      Sizes.push_back(batch.size());
      for (const auto& p : batch) {
        Values.push_back(p.Data()[0]);
      }
      co_return ErrorCode{};
    }
    std::vector<std::size_t> Sizes;
    std::vector<uint8_t> Values;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("batch_filter_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sink = std::make_shared<BoundedSink>();
    auto bf = std::make_shared<BatchFilterNode>("bf", std::make_shared<SelectiveDropFilter>(), sink);
    auto ep = std::make_shared<MockQueueEndpoint>("bf_ep");
    EXPECT_FALSE(co_await ep->Start());
    auto epNode = std::make_shared<EndpointNode>(ep, "bf_ep_node");
    auto graph = std::make_shared<PipelineGraph>("bf_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(epNode, std::static_pointer_cast<PipelineSink<std::span<Packet>>>(bf)));

    std::vector<Packet> batch;
    for (uint8_t i = 1; i <= 6; ++i) {
      batch.push_back(MakePacket(i, 4, 0));
    }
    std::span<Packet> span{batch};
    Cancel cancel;
    EXPECT_FALSE(co_await bf->Push(span, cancel));
    EXPECT_EQ(sink->Sizes, (std::vector<std::size_t>{2U, 1U}));
    EXPECT_EQ(sink->Values, (std::vector<uint8_t>{1U ^ 0x0FU, 3U ^ 0x0FU, 5U ^ 0x0FU}));

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, UnbatchNodeBridgesSpanToSinglePacketSinkAndPropagatesConstraints) {
  class SingleSink final : public PipelineNodeBase, public PipelineSink<Packet> {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "single_sink"; }
    [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
        -> std::optional<ConstraintBox> override {
      if (inputType != std::type_index(typeid(Packet))) {
        return std::nullopt;
      }
      return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = 8U});
    }
    auto Push(Packet& pkt, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      Values.push_back(pkt.Data()[0]);
      EXPECT_GE(pkt.FrontSpace(), 8U);
      co_return ErrorCode{};
    }
    std::vector<uint8_t> Values;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("unbatch_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sink = std::make_shared<SingleSink>();
    auto unbatch = std::make_shared<UnbatchNode>("unbatch", sink);
    auto ep = std::make_shared<MockQueueEndpoint>("ub_ep");
    EXPECT_FALSE(co_await ep->Start());
    auto epNode = std::make_shared<EndpointNode>(ep, "ub_ep_node");
    auto graph = std::make_shared<PipelineGraph>("ub_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(epNode, std::static_pointer_cast<PipelineSink<std::span<Packet>>>(unbatch)));

    EXPECT_EQ(epNode->GetReadHeadroom(), 8U);
    std::vector<Packet> batch;
    for (uint8_t i = 0; i < 4; ++i) {
      batch.push_back(MakePacket(0x40 + i, 4, 8));
    }
    std::span<Packet> span{batch};
    Cancel cancel;
    EXPECT_FALSE(co_await unbatch->Push(span, cancel));
    EXPECT_EQ(sink->Values, (std::vector<uint8_t>{0x40, 0x41, 0x42, 0x43}));

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}


TEST(PipelineGraphTest, BatchCollectorBypassesCollectionForSiblingFiberAndSurvivesDiscard) {
  class RecordingBatchSink final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "rec_b1_sink"; }
    auto Push(std::span<Packet>& batch, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      for (const auto& pkt : batch) {
        if (!pkt.Data().empty()) {
          Received.push_back(pkt.Data()[0]);
        }
      }
      co_return ErrorCode{};
    }
    std::vector<uint8_t> Received;
  };

  class SuspendingInner final : public PipelineNodeBase, public PipelineSink<Packet> {
  public:
    SuspendingInner(std::shared_ptr<BatchCollectorSink> col, std::shared_ptr<Omni::Fiber::Event<void>> gate)
        : _Col(std::move(col)), _Gate(std::move(gate)) {}
    [[nodiscard]] auto GetName() const -> std::string override { return "susp_inner"; }
    auto Push(Packet& pkt, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      auto err = co_await _Col->Push(pkt, cancel);
      if (err) {
        co_return err;
      }
      co_await *_Gate;
      co_return Error(AppErrorCategory::kOperationAborted);
    }

  private:
    std::shared_ptr<BatchCollectorSink> _Col;
    std::shared_ptr<Omni::Fiber::Event<void>> _Gate;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("b1_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sink = std::make_shared<RecordingBatchSink>();
    auto collector = std::make_shared<BatchCollectorSink>("b1_col", sink);
    auto gate = std::make_shared<Omni::Fiber::Event<void>>();
    auto inner = std::make_shared<SuspendingInner>(collector, gate);
    auto adapter = std::make_shared<BatchAdapterNode>("b1_adapter", inner, collector);

    auto& self = co_await Omni::Fiber::GetCurrentOmniFiber();
    ErrorCode batchErr;
    auto batchFiber = self.Spawn("batch_driver", [&]() -> Omni::Fiber::Coroutine<void> {
      std::vector<Packet> batch;
      batch.push_back(MakePacket(0xAAU));
      std::span<Packet> span{batch};
      Cancel cancel;
      batchErr = co_await adapter->Push(span, cancel);
      co_return;
    });

    Cancel siblingCancel;
    Packet oob = MakePacket(0x55U);
    EXPECT_FALSE(co_await collector->Push(oob, siblingCancel));
    EXPECT_EQ(sink->Received, (std::vector<uint8_t>{0x55U}));

    gate->Fire();
    co_await self.Join(batchFiber);
    EXPECT_EQ(batchErr, Error(AppErrorCategory::kOperationAborted));
    EXPECT_EQ(sink->Received, (std::vector<uint8_t>{0x55U}));
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}
