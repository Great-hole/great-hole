#pragma once

#include <cstdint>
#include <expected>
#include <format>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <typeindex>
#include <vector>

#ifdef _WIN32
#include <winerror.h>
#endif

#include <boost/log/trivial.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Filter.hpp"
#include "Packet.hpp"
#include "PipelineConstraint.hpp"

namespace gh {

using PortId = uint32_t;

class PipelineNodeBase;

inline auto IsCriticalPipelineError(const ErrorCode& err) -> bool {
  if (!err || err.category() == AppMinorErrorCategory::kErrorCategory) {
    return false;
  }
  if (err.category() == std::system_category()) {
    if (err == std::errc::invalid_argument || err == std::errc::io_error || err == std::errc::connection_refused ||
        err == std::errc::network_unreachable || err == std::errc::host_unreachable ||
        err == std::errc::operation_canceled) {
      return false;
    }
#ifdef _WIN32
    if (err.value() == ERROR_OPERATION_ABORTED || err.value() == ERROR_INSUFFICIENT_BUFFER) {
      return false;
    }
#endif
    return true;
  }
  return true;
}

// Non-template metadata for a single typed outgoing edge.
struct PipelineEdgeInfo {
  std::shared_ptr<PipelineNodeBase> Target;
  std::type_index MessageType{typeid(void)};
  std::string_view TypeName;
  std::function<ConstraintBox()> MakeDefaultConstraint;
};

// Pure typed input port interface. Nodes supporting multiple message types inherit
// from multiple PipelineSink<Msg> bases without diamond inheritance.
template <typename Msg> class PipelineSink {
public:
  virtual ~PipelineSink() = default;

  virtual auto Push(Msg& msg, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> = 0;
};

// Non-template graph metadata and constraint-negotiation base shared by all nodes.
class PipelineNodeBase {
public:
  virtual ~PipelineNodeBase() = default;

  [[nodiscard]] virtual auto GetName() const -> std::string = 0;
  [[nodiscard]] virtual auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> { return {}; }

  // Optional local constraint demand on an incoming port of type inputType.
  [[nodiscard]] virtual auto GetRequiredInputConstraint(std::type_index /*inputType*/) const
      -> std::optional<ConstraintBox> {
    return std::nullopt;
  }

  // Forward pass (producer -> consumer): produce the constraint emitted on outEdge.
  [[nodiscard]] virtual auto TranslateForwardConstraint(const std::optional<ConstraintBox>& input,
                                                        const PipelineEdgeInfo& outEdge) const
      -> std::expected<ConstraintBox, ErrorCode> {
    if (input.has_value() && input->GetType() == outEdge.MessageType) {
      return *input;
    }
    return outEdge.MakeDefaultConstraint();
  }

  // Backward pass (consumer -> producer): map an outgoing edge's resolved constraint
  // back to inputType, or return std::nullopt if it does not propagate.
  [[nodiscard]] virtual auto TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                         const ConstraintBox& outConstraint,
                                                         std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> {
    if (outConstraint.GetType() == inputType) {
      return outConstraint;
    }
    return std::nullopt;
  }

  // Invoked after DAG consensus succeeds.
  virtual auto OnResolvedInputConstraint(const ConstraintBox& /*constraint*/) -> ErrorCode { return ErrorCode{}; }
  virtual auto OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/, const ConstraintBox& /*constraint*/)
      -> ErrorCode {
    return ErrorCode{};
  }
};

template <typename Msg>
auto MakePipelineEdge(const std::shared_ptr<PipelineSink<Msg>>& sink) -> std::optional<PipelineEdgeInfo> {
  if (!sink) {
    return std::nullopt;
  }
  auto base = std::dynamic_pointer_cast<PipelineNodeBase>(sink);
  if (!base) {
    return std::nullopt;
  }
  return PipelineEdgeInfo{
      .Target = std::move(base),
      .MessageType = std::type_index(typeid(Msg)),
      .TypeName = MessageTraits<Msg>::kTypeName,
      .MakeDefaultConstraint = []() -> ConstraintBox { return ConstraintBox::MakeDefault<Msg>(); },
  };
}

class GraphWorkerNode {
public:
  virtual ~GraphWorkerNode() = default;

  [[nodiscard]] virtual auto GetWorkerName() const -> std::string = 0;
  virtual auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> = 0;
};

class FilterNode final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  FilterNode(std::string name, std::shared_ptr<Filter> filter, std::shared_ptr<PipelineSink<Packet>> next,
             bool reverse = false)
      : _Name(std::move(name)), _Filter(std::move(filter)), _Next(std::move(next)), _Reverse(reverse) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetNext() const -> std::shared_ptr<PipelineSink<Packet>> { return _Next; }
  [[nodiscard]] auto IsReverse() const -> bool { return _Reverse; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Next); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
      -> std::optional<ConstraintBox> override {
    if (inputType != std::type_index(typeid(Packet))) {
      return std::nullopt;
    }
    const std::size_t need = _Filter ? _Filter->GetRequiredHeadroom(_Reverse) : 0;
    if (need == 0) {
      return std::nullopt;
    }
    return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = need});
  }

  [[nodiscard]] auto TranslateForwardConstraint(const std::optional<ConstraintBox>& input,
                                                const PipelineEdgeInfo& outEdge) const
      -> std::expected<ConstraintBox, ErrorCode> override {
    if (!input.has_value() || outEdge.MessageType != std::type_index(typeid(Packet))) {
      return outEdge.MakeDefaultConstraint();
    }
    const std::size_t need = _Filter ? _Filter->GetRequiredHeadroom(_Reverse) : 0;
    auto pkt = input->Get<Packet>();
    if (pkt.AvailableHeadroom < need) {
      return std::unexpected(Error(AppErrorCategory::kInvalidPacketReserved));
    }
    if (pkt.AvailableHeadroom != std::numeric_limits<std::size_t>::max()) {
      pkt.AvailableHeadroom -= need;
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
    const std::size_t need = _Filter ? _Filter->GetRequiredHeadroom(_Reverse) : 0;
    auto pkt = outConstraint.Get<Packet>();
    pkt.RequiredHeadroom += need;
    return ConstraintBox::Make<Packet>(pkt);
  }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (_Filter) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto errPipe = co_await (_Reverse ? _Filter->PipeReverse(packet, cancel) : _Filter->Pipe(packet, cancel));
      if (errPipe) {
        if (errPipe == Error(AppErrorCategory::kOperationAborted)) {
          co_return errPipe;
        }
        if (IsCriticalPipelineError(errPipe)) {
          BOOST_LOG_TRIVIAL(error) << std::format("{} filter error: {}", _Name, errPipe.message());
          co_return errPipe;
        }
        BOOST_LOG_TRIVIAL(warning) << std::format("{} filter error (non-critical): {}", _Name, errPipe.message());
        co_return ErrorCode{};
      }
    }
    if (!_Next) {
      co_return ErrorCode{};
    }
    co_return co_await _Next->Push(packet, cancel);
  }

private:
  std::string _Name;
  std::shared_ptr<Filter> _Filter;
  std::shared_ptr<PipelineSink<Packet>> _Next;
  bool _Reverse = false;
};

template <typename Msg> class TapNode final : public PipelineNodeBase, public PipelineSink<Msg> {
public:
  TapNode(std::string name, std::function<void(const Msg&)> observer, std::shared_ptr<PipelineSink<Msg>> next)
      : _Name(std::move(name)), _Observer(std::move(observer)), _Next(std::move(next)) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetNext() const -> std::shared_ptr<PipelineSink<Msg>> { return _Next; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Next); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  auto Push(Msg& msg, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (_Observer) {
      _Observer(msg);
    }
    if (!_Next) {
      co_return ErrorCode{};
    }
    co_return co_await _Next->Push(msg, cancel);
  }

private:
  std::string _Name;
  std::function<void(const Msg&)> _Observer;
  std::shared_ptr<PipelineSink<Msg>> _Next;
};

} // namespace gh
