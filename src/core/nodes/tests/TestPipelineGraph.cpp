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
#include "EndpointUdp.hpp"
#include "EndpointUdpDynMux.hpp"
#include "EndpointUdpMux.hpp"
#include "ErrorCode.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "Event.hpp"
#include "Fiber.hpp"
#include "FilterNode.hpp"
#include "FilterXor.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "Packet.hpp"
#include "PacketConstraint.hpp"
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

struct PacketBatchConstraint {
  PacketConstraint PerPacket;
  std::size_t MaxBatchSize = 0;
};

} // namespace

namespace gh {

template <> struct MessageTraits<ControlMsg> {
  using Constraint = ControlConstraint;
  static constexpr const char* kTypeName = "ControlMsg";

  static auto MergeForward(const Constraint& /*lhs*/, const Constraint& /*rhs*/) -> Constraint { return {}; }
  static auto MergeBackward(const Constraint& /*lhs*/, const Constraint& /*rhs*/) -> Constraint { return {}; }
  static auto Resolve(const Constraint& /*forward*/, const Constraint& /*backward*/) -> Constraint { return {}; }
  static auto IsSatisfiable(const Constraint& /*constraint*/) -> ErrorCode { return ErrorCode{}; }
  static auto CheckMessage(const Constraint& /*constraint*/, const ControlMsg& /*msg*/) -> ErrorCode {
    return ErrorCode{};
  }
};

template <> struct MessageTraits<std::span<Packet>> {
  using Constraint = PacketBatchConstraint;
  static constexpr const char* kTypeName = "Span<Packet>";

  static auto MergeForward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {
        .PerPacket = MessageTraits<Packet>::MergeForward(lhs.PerPacket, rhs.PerPacket),
        .MaxBatchSize = (lhs.MaxBatchSize == 0) ? rhs.MaxBatchSize
                        : (rhs.MaxBatchSize == 0) ? lhs.MaxBatchSize
                                                  : std::min(lhs.MaxBatchSize, rhs.MaxBatchSize),
    };
  }

  static auto MergeBackward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {
        .PerPacket = MessageTraits<Packet>::MergeBackward(lhs.PerPacket, rhs.PerPacket),
        .MaxBatchSize = (lhs.MaxBatchSize == 0) ? rhs.MaxBatchSize
                        : (rhs.MaxBatchSize == 0) ? lhs.MaxBatchSize
                                                  : std::min(lhs.MaxBatchSize, rhs.MaxBatchSize),
    };
  }

  static auto Resolve(const Constraint& forward, const Constraint& backward) -> Constraint {
    return {
        .PerPacket = MessageTraits<Packet>::Resolve(forward.PerPacket, backward.PerPacket),
        .MaxBatchSize = (forward.MaxBatchSize == 0) ? backward.MaxBatchSize
                        : (backward.MaxBatchSize == 0) ? forward.MaxBatchSize
                                                       : std::min(forward.MaxBatchSize, backward.MaxBatchSize),
    };
  }

  static auto IsSatisfiable(const Constraint& constraint) -> ErrorCode {
    return MessageTraits<Packet>::IsSatisfiable(constraint.PerPacket);
  }

  static auto CheckMessage(const Constraint& constraint, const std::span<Packet>& batch) -> ErrorCode {
    if (constraint.MaxBatchSize != 0 && batch.size() > constraint.MaxBatchSize) {
      return std::make_error_code(std::errc::invalid_argument);
    }
    for (const auto& pkt : batch) {
      if (auto err = MessageTraits<Packet>::CheckMessage(constraint.PerPacket, pkt); err) {
        return err;
      }
    }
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
    _FrontSpaces.push_back(packet.FrontSpace());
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
  [[nodiscard]] auto GetFrontSpaces() const -> const std::vector<std::size_t>& { return _FrontSpaces; }

private:
  std::string _Name;
  ErrorCode _ReturnError;
  std::size_t _RequiredHeadroom = 0;
  std::vector<std::vector<uint8_t>> _Received;
  std::vector<std::size_t> _FrontSpaces;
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
    pkt.GuaranteedHeadroom = (pkt.GuaranteedHeadroom > _HeaderBytes) ? (pkt.GuaranteedHeadroom - _HeaderBytes) : 0;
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

    node1->SetReadTarget(filterFwd);
    EXPECT_FALSE(co_await graph->AttachWorker(node1));
    node2->SetReadTarget(filterRev);
    EXPECT_FALSE(co_await graph->AttachWorker(node2));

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

    nodeMain->SetReadTarget(sink);
    EXPECT_FALSE(co_await graph->AttachWorker(nodeMain));
    nodeSibling->SetReadTarget(sink);
    EXPECT_FALSE(co_await graph->AttachWorker(nodeSibling));

    co_await epOld->PushIncoming(MakePacket(0x01, 2));
    co_await sink->WaitReceivedCount(1);
    epSibling->CloseIncoming();

    EXPECT_FALSE(co_await graph->RestartWorker(nodeMain, [&]() { nodeMain->SwapEndpoint(epNew); }));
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

    epNode->SetReadTarget(fanOut);
    EXPECT_FALSE(co_await graph->AttachWorker(epNode));
    EXPECT_EQ(epNode->GetPipelinePacketHeadroom(), 2U);

    // Add a chained branch requiring 4 (prepend) + 3 (sink) = 7 bytes.
    auto sink3 = std::make_shared<RecordingSink>("sink3", ErrorCode{}, 3);
    auto prepend4 = std::make_shared<HeaderPrependNode>("prepend4", 4, sink3);
    fanOut->AddTarget(prepend4, false);

    // Re-resolve bumps headroom from 2 -> 7.
    EXPECT_FALSE(graph->ResolveConstraints());
    EXPECT_EQ(epNode->GetPipelinePacketHeadroom(), 7U);

    // CheckMessage detects undersized pre-bump packet vs properly sized packet.
    PacketConstraint resolved{.RequiredHeadroom = epNode->GetPipelinePacketHeadroom()};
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

TEST(PipelineGraphTest, CycleIsRejected) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto ep = std::make_shared<MockQueueEndpoint>("src");
    EXPECT_FALSE(co_await ep->Start());
    auto graph = std::make_shared<PipelineGraph>("CycleGraph");
    EXPECT_FALSE(co_await graph->Start());

    // Cycle detection: nodeA -> nodeB -> nodeA.
    auto nodeA = std::make_shared<HeaderPrependNode>("A", 2, nullptr);
    auto nodeB = std::make_shared<HeaderPrependNode>("B", 2, nodeA);
    nodeA->SetNext(nodeB);
    auto epNode = std::make_shared<EndpointNode>(ep, "epNode");
    epNode->SetReadTarget(nodeA);
    EXPECT_EQ(co_await graph->AttachWorker(epNode), std::make_error_code(std::errc::invalid_argument));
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

    epNode->SetReadTarget(batchNode);
    EXPECT_FALSE(co_await graph->AttachWorker(epNode));
    // Backward translation propagated per-packet headroom 5 across Packet <-> std::span<Packet>.
    EXPECT_EQ(epNode->GetPipelinePacketHeadroom(), 5U);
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

namespace {

// Translating node that strips a header (freeing front headroom).
class HeaderStripNode final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  HeaderStripNode(std::string name, std::size_t headerBytes, std::shared_ptr<PipelineSink<Packet>> next)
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
    if (outEdge.MessageType != std::type_index(typeid(Packet))) {
      return outEdge.MakeDefaultConstraint();
    }
    PacketConstraint pkt = input.has_value() ? input->Get<Packet>() : PacketConstraint{};
    pkt.GuaranteedHeadroom += _HeaderBytes;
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
    pkt.RequiredHeadroom = (pkt.RequiredHeadroom > _HeaderBytes) ? (pkt.RequiredHeadroom - _HeaderBytes) : 0;
    return ConstraintBox::Make<Packet>(pkt);
  }

  auto OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/, const ConstraintBox& constraint)
      -> ErrorCode override {
    if (const auto* pkt = constraint.TryGet<Packet>(); pkt != nullptr) {
      ResolvedOutput = *pkt;
    }
    return ErrorCode{};
  }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (!_Next) {
      co_return ErrorCode{};
    }
    co_return co_await _Next->Push(packet, cancel);
  }

  PacketConstraint ResolvedOutput;

private:
  std::string _Name;
  std::size_t _HeaderBytes = 0;
  std::shared_ptr<PipelineSink<Packet>> _Next;
};

class DynMuxTestNotification final : public UdpDynMux::ChannelNotification {
public:
  auto OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
    EstablishedCount += 1;
    if (EstablishedCount >= ExpectedEstablished && ReadyEvent && !ReadyEvent->IsFired()) {
      ReadyEvent->Fire();
    }
    co_return;
  }
  auto OnChannelClosed(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
    co_return;
  }

  auto WaitEstablished(int count) -> Omni::Fiber::Coroutine<void> {
    if (EstablishedCount >= count) {
      co_return;
    }
    ExpectedEstablished = count;
    ReadyEvent = std::make_shared<Omni::Fiber::Event<void>>();
    co_await *ReadyEvent;
  }

  int EstablishedCount = 0;
  int ExpectedEstablished = 0;
  std::shared_ptr<Omni::Fiber::Event<void>> ReadyEvent;
};

} // namespace

TEST(PipelineGraphTest, HeaderStripNodePropagatesGuaranteedHeadroomAndSubtractsBackward) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto ep = std::make_shared<MockQueueEndpoint>("capped_src");
    EXPECT_FALSE(co_await ep->Start());
    auto graph = std::make_shared<PipelineGraph>("StripGraph");
    EXPECT_FALSE(co_await graph->Start());

    // HeaderStrip(2) adds 2 bytes of guaranteed headroom, so upstream only needs 3 - 2 = 1 byte for Sink(3).
    auto epNode = std::make_shared<EndpointNode>(ep, "srcNode");
    auto sink = std::make_shared<RecordingSink>("sink3", ErrorCode{}, 3);
    auto strip = std::make_shared<HeaderStripNode>("strip2", 2, sink);

    epNode->SetReadTarget(strip);
    EXPECT_FALSE(co_await graph->AttachWorker(epNode));

    // Upstream only needs 3 - 2 = 1 byte of headroom.
    EXPECT_EQ(epNode->GetPipelinePacketHeadroom(), 1U);
    // Consensus preserved GuaranteedHeadroom = 2 from forward pass on strip -> sink edge.
    EXPECT_EQ(strip->ResolvedOutput.GuaranteedHeadroom, 2U);
    EXPECT_EQ(strip->ResolvedOutput.RequiredHeadroom, 3U);
    EXPECT_EQ(strip->ResolvedOutput.ExtraReservationNeeded(), 1U);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, UdpEndpointsPropagateHeadroomAcrossPipelineGraph) {
  using boost::asio::ip::udp;

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    // 1) Udp -> UdpDynMux -> UdpMux end-to-end chain:
    //    - Udp (Provided=0) -> UdpDynMux (Required=2): Udp reserves 2 bytes.
    //    - UdpDynMux (Provided=2) -> UdpMux (Required=1): UdpDynMux reserves 0 extra bytes.
    //    - UdpDynMux (Provided=2) -> HeaderPrepend(4) -> UdpMux (Required=1): total Required=5, UdpDynMux reserves 3.
    auto udpSender = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto udpRecv = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    EXPECT_FALSE(co_await udpSender->Start());
    EXPECT_FALSE(co_await udpRecv->Start());

    auto udpTxCh = co_await udpSender->CreateChannel(udpRecv->LocalEndpoint());
    auto udpRxCh = co_await udpRecv->CreateChannel(udpSender->LocalEndpoint());
    EXPECT_NE(udpTxCh, nullptr);
    EXPECT_NE(udpRxCh, nullptr);
    if (!udpTxCh || !udpRxCh) {
      co_return;
    }

    DynMuxTestNotification dynNotifyA;
    DynMuxTestNotification dynNotifyB;
    auto dynA = std::make_shared<UdpDynMux>(io.get_executor(),
                                            udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), dynNotifyA);
    auto dynB = std::make_shared<UdpDynMux>(io.get_executor(),
                                            udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), dynNotifyB);
    EXPECT_FALSE(co_await dynA->Start());
    EXPECT_FALSE(co_await dynB->Start());

    UdpDynMux::PskType psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    UdpDynMux::ChannelNotificationTarget targetA;
    UdpDynMux::ChannelNotificationTarget targetB;
    auto dynChA = co_await dynA->CreateChannel(psk, targetA, std::make_shared<ResolverStaticEndpoint>(dynB->LocalEndpoint()));
    auto dynChB = co_await dynB->CreateChannel(psk, targetB);
    EXPECT_NE(dynChA, nullptr);
    EXPECT_NE(dynChB, nullptr);
    if (!dynChA || !dynChB) {
      co_return;
    }

    co_await dynNotifyA.WaitEstablished(1);
    co_await dynNotifyB.WaitEstablished(1);

    auto muxA = std::make_shared<UdpMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto muxB = std::make_shared<UdpMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    EXPECT_FALSE(co_await muxA->Start());
    EXPECT_FALSE(co_await muxB->Start());

    auto muxChA = co_await muxA->CreateChannel(7, std::make_shared<ResolverStaticEndpoint>(muxB->LocalEndpoint()));
    auto muxChB = co_await muxB->CreateChannel(7);
    EXPECT_NE(muxChA, nullptr);
    EXPECT_NE(muxChB, nullptr);
    if (!muxChA || !muxChB) {
      co_return;
    }

    auto graph = std::make_shared<PipelineGraph>("UdpHeadroomGraph");
    EXPECT_FALSE(co_await graph->Start());

    auto udpRxNode = std::make_shared<EndpointNode>(udpRxCh, "udpRx");
    auto dynNodeA = std::make_shared<EndpointNode>(dynChA, "dynA");
    auto dynNodeB = std::make_shared<EndpointNode>(dynChB, "dynB");
    auto muxNodeA = std::make_shared<EndpointNode>(muxChA, "muxA");

    // Wire: udpRx -> dynA:out, dynB -> muxA:out
    udpRxNode->SetReadTarget(dynNodeA->GetOutputSink());
    dynNodeB->SetReadTarget(muxNodeA->GetOutputSink());

    EXPECT_FALSE(co_await graph->AttachWorker(udpRxNode));
    EXPECT_FALSE(co_await graph->AttachWorker(dynNodeB));

    EXPECT_EQ(udpRxNode->GetPipelinePacketHeadroom(), UdpDynMux::kHeaderSize);
    EXPECT_EQ(udpRecv->GetReadHeadroom(), UdpDynMux::kHeaderSize);
    // dynB requires 1 byte downstream (UdpMux), but dynB already provides 2 bytes -> 0 extra reservation!
    EXPECT_EQ(dynNodeB->GetPipelinePacketHeadroom(), UdpMux::kHeaderSize);
    EXPECT_EQ(dynB->GetReadHeadroom(), 0U);

    // Send 2 packets through the full chain (1st exercises cold-start in-flight safety, 2nd is steady-state zero-copy).
    Cancel cancel;
    for (uint8_t seq = 1; seq <= 2; ++seq) {
      Packet sendPkt = MakePacket(seq, 12, 0);
      EXPECT_FALSE(co_await udpTxCh->Write(sendPkt, cancel));

      Packet recvPkt;
      EXPECT_FALSE(co_await muxChB->Read(recvPkt, cancel));
      EXPECT_EQ(recvPkt.DataSize(), 12U);
      EXPECT_EQ(recvPkt.Data()[0], seq);
      EXPECT_GE(recvPkt.FrontSpace(), UdpMux::kHeaderSize);
    }

    // Now add a branch on dynB requiring 4 (prepend) + 1 (mux) = 5 bytes -> dynB needs 5 - 2 = 3 extra bytes.
    auto prepend4 = std::make_shared<HeaderPrependNode>("prepend4", 4, muxNodeA->GetOutputSink());
    EXPECT_FALSE(co_await graph->RestartWorker(dynNodeB, [&]() { dynNodeB->SetReadTarget(prepend4); }));
    EXPECT_EQ(dynNodeB->GetPipelinePacketHeadroom(), 5U);
    EXPECT_EQ(dynB->GetReadHeadroom(), 3U);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await muxB->Stop());
    EXPECT_FALSE(co_await muxA->Stop());
    EXPECT_FALSE(co_await dynB->Stop());
    EXPECT_FALSE(co_await dynA->Stop());
    EXPECT_FALSE(co_await udpRecv->Stop());
    EXPECT_FALSE(co_await udpSender->Stop());
    co_await current.WaitAll();
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}

TEST(PipelineGraphTest, EndpointNodeEnsuresHeadroomForInFlightColdStartPacket) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto ep = std::make_shared<MockQueueEndpoint>("src");
    EXPECT_FALSE(co_await ep->Start());
    auto graph = std::make_shared<PipelineGraph>("ColdStartHeadroomGraph");
    EXPECT_FALSE(co_await graph->Start());

    auto epNode = std::make_shared<EndpointNode>(ep, "srcNode");
    auto fanOut = std::make_shared<FanOutNode<Packet>>("router");
    epNode->SetReadTarget(fanOut);

    // Attach before any downstream branch exists -> _PipelinePacketHeadroom starts at 0,
    // and RunWorker suspends in ep->Read(p, stop) with a 0-headroom packet.
    EXPECT_FALSE(co_await graph->AttachWorker(epNode));
    EXPECT_EQ(epNode->GetPipelinePacketHeadroom(), 0U);

    // Dynamically add a downstream branch requiring 4 bytes and re-resolve while Read() is pending.
    auto sink = std::make_shared<RecordingSink>("sink", ErrorCode{}, 4);
    fanOut->AddTarget(sink, false);
    EXPECT_FALSE(graph->ResolveConstraints());
    EXPECT_EQ(epNode->GetPipelinePacketHeadroom(), 4U);

    // Deliver a 0-offset packet to the already-pending Read(); EndpointNode must ensure headroom >= 4.
    co_await ep->PushIncoming(MakePacket(0xAB, 10, 0));
    co_await sink->WaitReceivedCount(1);

    EXPECT_EQ(sink->GetReceived().size(), 1U);
    if (!sink->GetReceived().empty()) {
      EXPECT_EQ(sink->GetReceived()[0].size(), 10U);
      EXPECT_EQ(sink->GetReceived()[0][0], 0xABU);
    }
    EXPECT_EQ(sink->GetFrontSpaces().size(), 1U);
    if (!sink->GetFrontSpaces().empty()) {
      EXPECT_GE(sink->GetFrontSpaces()[0], 4U);
    }

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}
