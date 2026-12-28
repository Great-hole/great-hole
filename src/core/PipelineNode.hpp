#pragma once

#include <cstdint>
#include <format>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <system_error>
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

namespace gh {

using PortId = uint32_t;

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

class PipelineNode {
public:
  virtual ~PipelineNode() = default;

  [[nodiscard]] virtual auto GetName() const -> std::string = 0;
  virtual auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> = 0;
  virtual auto PushBatch(std::span<Packet> packets, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
    for (auto& packet : packets) {
      auto err = co_await Push(packet, cancel);
      if (err) {
        co_return err;
      }
    }
    co_return ErrorCode{};
  }
  [[nodiscard]] virtual auto GetDownstreamNodes() const -> std::vector<std::shared_ptr<PipelineNode>> { return {}; }
};

class GraphWorkerNode {
public:
  virtual ~GraphWorkerNode() = default;

  [[nodiscard]] virtual auto GetWorkerName() const -> std::string = 0;
  virtual auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> = 0;
};

class FilterNode final : public PipelineNode {
public:
  FilterNode(std::string name, std::vector<std::shared_ptr<Filter>> filters, bool reverse,
             std::shared_ptr<PipelineNode> next)
      : _Name(std::move(name)), _Filters(std::move(filters)), _Reverse(reverse), _Next(std::move(next)) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetNext() const -> std::shared_ptr<PipelineNode> { return _Next; }
  [[nodiscard]] auto GetDownstreamNodes() const -> std::vector<std::shared_ptr<PipelineNode>> override {
    if (_Next) {
      return {_Next};
    }
    return {};
  }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    for (std::size_t idx = 0; idx < _Filters.size(); ++idx) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto& filter = _Filters[_Reverse ? (_Filters.size() - 1 - idx) : idx];
      auto errPipe = co_await filter->Pipe(packet, cancel);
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

  auto PushBatch(std::span<Packet> packets, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    std::size_t runStart = 0;
    for (std::size_t pktIdx = 0; pktIdx < packets.size(); ++pktIdx) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      bool dropPacket = false;
      for (std::size_t idx = 0; idx < _Filters.size(); ++idx) {
        if (cancel.IsTriggered()) {
          co_return Error(AppErrorCategory::kOperationAborted);
        }
        auto& filter = _Filters[_Reverse ? (_Filters.size() - 1 - idx) : idx];
        auto errPipe = co_await filter->Pipe(packets[pktIdx], cancel);
        if (errPipe) {
          if (errPipe == Error(AppErrorCategory::kOperationAborted)) {
            co_return errPipe;
          }
          if (IsCriticalPipelineError(errPipe)) {
            BOOST_LOG_TRIVIAL(error) << std::format("{} filter error: {}", _Name, errPipe.message());
            co_return errPipe;
          }
          BOOST_LOG_TRIVIAL(warning) << std::format("{} filter error (non-critical): {}", _Name, errPipe.message());
          dropPacket = true;
          break;
        }
      }
      if (dropPacket) {
        if (_Next && pktIdx > runStart) {
          auto errNext = co_await _Next->PushBatch(packets.subspan(runStart, pktIdx - runStart), cancel);
          if (errNext) {
            co_return errNext;
          }
        }
        runStart = pktIdx + 1;
      }
    }
    if (_Next && packets.size() > runStart) {
      co_return co_await _Next->PushBatch(packets.subspan(runStart), cancel);
    }
    co_return ErrorCode{};
  }

private:
  std::string _Name;
  std::vector<std::shared_ptr<Filter>> _Filters;
  bool _Reverse = false;
  std::shared_ptr<PipelineNode> _Next;
};

class TapNode final : public PipelineNode {
public:
  TapNode(std::string name, std::function<void(const Packet&)> observer, std::shared_ptr<PipelineNode> next)
      : _Name(std::move(name)), _Observer(std::move(observer)), _Next(std::move(next)) {}

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetNext() const -> std::shared_ptr<PipelineNode> { return _Next; }
  [[nodiscard]] auto GetDownstreamNodes() const -> std::vector<std::shared_ptr<PipelineNode>> override {
    if (_Next) {
      return {_Next};
    }
    return {};
  }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (_Observer) {
      _Observer(packet);
    }
    if (!_Next) {
      co_return ErrorCode{};
    }
    co_return co_await _Next->Push(packet, cancel);
  }

  auto PushBatch(std::span<Packet> packets, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (_Observer) {
      for (const auto& packet : packets) {
        _Observer(packet);
      }
    }
    if (!_Next || packets.empty()) {
      co_return ErrorCode{};
    }
    co_return co_await _Next->PushBatch(packets, cancel);
  }

private:
  std::string _Name;
  std::function<void(const Packet&)> _Observer;
  std::shared_ptr<PipelineNode> _Next;
};

} // namespace gh
