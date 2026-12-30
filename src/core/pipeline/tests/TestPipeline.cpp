#include <algorithm>
#include <cstddef>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Event.hpp"
#include "Manager.hpp"
#include "PipelineConstraint.hpp"
#include "PipelineGraph.hpp"
#include "PipelineNode.hpp"
#include "PipelineRoutingNodes.hpp"

namespace gh {

struct IntMsg {
  int Value = 0;
};

struct IntConstraint {
  std::size_t MinCap = 0;
  std::size_t MaxCap = std::numeric_limits<std::size_t>::max();
};

template <> struct MessageTraits<IntMsg> {
  using Constraint = IntConstraint;
  static constexpr const char* kTypeName = "IntMsg";

  static auto MergeForward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {.MinCap = std::max(lhs.MinCap, rhs.MinCap), .MaxCap = std::min(lhs.MaxCap, rhs.MaxCap)};
  }

  static auto MergeBackward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {.MinCap = std::max(lhs.MinCap, rhs.MinCap), .MaxCap = std::min(lhs.MaxCap, rhs.MaxCap)};
  }

  static auto Resolve(const Constraint& forward, const Constraint& backward) -> Constraint {
    return {.MinCap = std::max(forward.MinCap, backward.MinCap), .MaxCap = std::min(forward.MaxCap, backward.MaxCap)};
  }

  static auto IsSatisfiable(const Constraint& c) -> ErrorCode {
    if (c.MaxCap < c.MinCap) {
      return std::make_error_code(std::errc::value_too_large);
    }
    return ErrorCode{};
  }
};

} // namespace gh

namespace {

using namespace gh;

class IntSink final : public PipelineNodeBase, public PipelineSink<IntMsg> {
public:
  IntSink(std::string name, std::size_t requiredCap = 0) : _Name(std::move(name)), _RequiredCap(requiredCap) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
      -> std::optional<ConstraintBox> override {
    if (inputType != std::type_index(typeid(IntMsg)) || _RequiredCap == 0) {
      return std::nullopt;
    }
    return ConstraintBox::Make<IntMsg>(IntConstraint{.MinCap = _RequiredCap});
  }

  auto Push(IntMsg& msg, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
    Values.push_back(msg.Value);
    co_return ErrorCode{};
  }

  std::vector<int> Values;

private:
  std::string _Name;
  std::size_t _RequiredCap;
};

class IntSourceWorker final : public PipelineNodeBase, public GraphWorkerNode {
public:
  IntSourceWorker(std::string name, std::shared_ptr<PipelineSink<IntMsg>> target,
                  std::size_t maxCap = std::numeric_limits<std::size_t>::max())
      : _Name(std::move(name)), _Target(std::move(target)), _MaxCap(maxCap) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetWorkerName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Target); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }
  [[nodiscard]] auto TranslateForwardConstraint(const std::optional<ConstraintBox>& /*input*/,
                                                const PipelineEdgeInfo& /*outEdge*/) const
      -> std::expected<ConstraintBox, ErrorCode> override {
    return ConstraintBox::Make<IntMsg>(IntConstraint{.MinCap = 0, .MaxCap = _MaxCap});
  }
  auto OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/, const ConstraintBox& constraint)
      -> ErrorCode override {
    if (const auto* c = constraint.TryGet<IntMsg>(); c != nullptr) {
      ResolvedMinCap = c->MinCap;
    }
    return ErrorCode{};
  }

  auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> override {
    ++StartCount;
    IntMsg msg{.Value = EmitValue};
    if (_Target) {
      co_await _Target->Push(msg, stop);
    }
    co_await stop.GetFiberCancelEvent();
  }

  void OnDetached() override {
    Detached = true;
    _Target.reset();
  }

  int EmitValue = 42;
  int StartCount = 0;
  std::size_t ResolvedMinCap = 0;
  bool Detached = false;

private:
  std::string _Name;
  std::shared_ptr<PipelineSink<IntMsg>> _Target;
  std::size_t _MaxCap;
};

TEST(PipelineModuleTest, StandaloneGraphConstraintsRestartAndSnapshot) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool passed = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto graph = std::make_shared<PipelineGraph>("StandaloneGraph");
    EXPECT_FALSE(co_await graph->Start());

    auto sink = std::make_shared<IntSink>("int_sink", 10);
    auto fanOut = std::make_shared<FanOutNode<IntMsg>>("tee");
    fanOut->AddTarget(sink, true);

    // Unsatisfiable constraint (maxCap=5 < required=10) is rejected before spawning.
    auto badSrc = std::make_shared<IntSourceWorker>("bad_src", fanOut, 5);
    EXPECT_EQ(co_await graph->AttachWorker(badSrc), std::make_error_code(std::errc::value_too_large));
    EXPECT_EQ(badSrc->StartCount, 0);

    // Satisfiable source attaches, negotiates constraint, runs, and appears in snapshot.
    auto src = std::make_shared<IntSourceWorker>("good_src", fanOut, 20);
    EXPECT_FALSE(co_await graph->AttachWorker(src));
    EXPECT_EQ(src->ResolvedMinCap, 10U);

    auto snap = graph->GetSnapshot();
    EXPECT_EQ(snap.Workers.size(), 1U);
    EXPECT_EQ(snap.Edges.size(), 2U);

    // RestartWorker stops, mutates, and respawns without calling OnDetached().
    EXPECT_FALSE(co_await graph->RestartWorker(src, [&]() { src->EmitValue = 99; }));
    EXPECT_FALSE(src->Detached);
    EXPECT_EQ(src->StartCount, 2);

    EXPECT_FALSE(co_await graph->DetachWorker(src));
    EXPECT_TRUE(src->Detached);
    EXPECT_EQ(sink->Values, (std::vector<int>{42, 99}));

    EXPECT_FALSE(co_await graph->Stop());
    passed = true;
    co_return;
  });

  io.run();
  EXPECT_TRUE(passed);
}

} // namespace
