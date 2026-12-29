#include "EndpointNode.hpp"

#include <format>
#include <system_error>
#include <utility>

#include <boost/log/trivial.hpp>

#include "PipelineUsageCounter.hpp"

namespace gh {

EndpointNode::EndpointNode(std::shared_ptr<Endpoint> endpoint, std::string name, std::size_t availableReadHeadroom)
    : _Endpoint(std::move(endpoint)),
      _Name(name.empty() ? std::format("EndpointNode[{}]", _Endpoint ? _Endpoint->GetName() : "null")
                         : std::move(name)),
      _AvailableReadHeadroom(availableReadHeadroom) {}

auto EndpointNode::GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> {
  if (auto edge = MakePipelineEdge(_ReadTarget); edge.has_value()) {
    return {std::move(*edge)};
  }
  return {};
}

auto EndpointNode::TranslateForwardConstraint(const std::optional<ConstraintBox>& /*input*/,
                                              const PipelineEdgeInfo& /*outEdge*/) const
    -> std::expected<ConstraintBox, ErrorCode> {
  return ConstraintBox::Make<Packet>(PacketConstraint{
      .RequiredHeadroom = 0,
      .AvailableHeadroom = _AvailableReadHeadroom,
  });
}

auto EndpointNode::OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/, const ConstraintBox& constraint)
    -> ErrorCode {
  if (const auto* pktConstraint = constraint.TryGet<Packet>(); pktConstraint != nullptr) {
    BumpReadHeadroom(pktConstraint->RequiredHeadroom);
  }
  return ErrorCode{};
}

auto EndpointNode::GetOutputSink() -> std::shared_ptr<PipelineSink<Packet>> {
  auto sink = _OutputSink.lock();
  if (!sink) {
    sink = std::make_shared<OutputSink>(shared_from_this());
    _OutputSink = sink;
  }
  return sink;
}

auto EndpointNode::OutputSink::GetRequiredInputConstraint(std::type_index inputType) const
    -> std::optional<ConstraintBox> {
  if (inputType != std::type_index(typeid(Packet))) {
    return std::nullopt;
  }
  auto endpoint = _Owner->_Endpoint;
  if (!endpoint) {
    return std::nullopt;
  }
  auto required = endpoint->GetRequiredHeadroom();
  if (required == 0) {
    return std::nullopt;
  }
  return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = required});
}

auto EndpointNode::OutputSink::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  auto endpoint = _Owner->_Endpoint;
  if (!endpoint) {
    co_return Error(AppErrorCategory::kEndOfStream);
  }
  auto errWrite = co_await endpoint->Write(packet, cancel);
  if (errWrite) {
    if (errWrite == Error(AppErrorCategory::kOperationAborted) || errWrite == Error(AppErrorCategory::kEndOfStream)) {
      co_return errWrite;
    }
    if (IsCriticalPipelineError(errWrite)) {
      BOOST_LOG_TRIVIAL(error) << std::format("{} write error: {}", _Owner->_Name, errWrite.message());
      co_return errWrite;
    }
    BOOST_LOG_TRIVIAL(warning) << std::format("{} write error (non-critical): {}", _Owner->_Name, errWrite.message());
    co_return ErrorCode{};
  }
  _Owner->_TrafficStats.OnForward(packet._Length);
  co_return ErrorCode{};
}

auto EndpointNode::RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> {
  auto endpoint = _Endpoint;
  if (!endpoint) {
    co_return;
  }

  struct ActivePipelineGuard {
    PipelineUsageCounter& Counter;
    explicit ActivePipelineGuard(Endpoint& ep) : Counter(ep.GetPipelineUsageCounter()) { Counter.AddPipeline(); }
    ~ActivePipelineGuard() { Counter.RemovePipeline(); }
  } guard(*endpoint);

  BOOST_LOG_TRIVIAL(info) << std::format("{} reader started", _Name);
  bool hitEof = false;

  while (!stop.IsTriggered()) {
    Packet p(Packet::kCapacity, _ReadHeadroom.load(std::memory_order_relaxed));
    auto errRead = co_await endpoint->Read(p, stop);
    if (errRead) {
      if (errRead == Error(AppErrorCategory::kOperationAborted)) {
        continue;
      }
      if (errRead == Error(AppErrorCategory::kEndOfStream)) {
        BOOST_LOG_TRIVIAL(info) << std::format("{} EoF detected", _Name);
        hitEof = true;
        break;
      }
      if (IsCriticalPipelineError(errRead)) {
        BOOST_LOG_TRIVIAL(error) << std::format("{} read error: {}", _Name, errRead.message());
        throw std::system_error(errRead, "EndpointNode read error");
      }
      BOOST_LOG_TRIVIAL(warning) << std::format("{} read error (non-critical): {}", _Name, errRead.message());
      continue;
    }

    _TrafficStats.OnBackword(p._Length);

    auto target = _ReadTarget;
    if (!target) {
      continue;
    }

    auto errPush = co_await target->Push(p, stop);
    if (errPush) {
      if (errPush == Error(AppErrorCategory::kOperationAborted)) {
        continue;
      }
      if (errPush == Error(AppErrorCategory::kEndOfStream)) {
        BOOST_LOG_TRIVIAL(info) << std::format("{} downstream EoF detected", _Name);
        hitEof = true;
        break;
      }
      if (IsCriticalPipelineError(errPush)) {
        BOOST_LOG_TRIVIAL(error) << std::format("{} downstream error: {}", _Name, errPush.message());
        throw std::system_error(errPush, "EndpointNode downstream error");
      }
      BOOST_LOG_TRIVIAL(warning) << std::format("{} downstream error (non-critical): {}", _Name, errPush.message());
    }
  }

  BOOST_LOG_TRIVIAL(info) << std::format("{} reader exited", _Name);
  if (hitEof && _OnEof) {
    _OnEof();
  }
  co_return;
}

} // namespace gh
