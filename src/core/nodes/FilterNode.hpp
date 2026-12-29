#pragma once

#include <format>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Filter.hpp"
#include "Packet.hpp"
#include "PacketConstraint.hpp"
#include "PipelineNode.hpp"

namespace gh {

class FilterNode final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  FilterNode(std::string name, std::shared_ptr<Filter> filter, std::shared_ptr<PipelineSink<Packet>> next)
      : _Name(std::move(name)), _Filter(std::move(filter)), _Next(std::move(next)) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetNext() const -> std::shared_ptr<PipelineSink<Packet>> { return _Next; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Next); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (_Filter) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto errPipe = co_await _Filter->Pipe(packet, cancel);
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
};

} // namespace gh
