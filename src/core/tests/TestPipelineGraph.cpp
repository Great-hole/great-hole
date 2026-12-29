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
