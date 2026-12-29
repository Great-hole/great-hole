#include "EndpointNode.hpp"

#include <algorithm>
#include <format>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "PipelineUsageCounter.hpp"
#ifdef _WIN32
#include <windows.h>
#endif

namespace gh {

namespace {

[[nodiscard]] auto IsCancellationError(const ErrorCode& err) -> bool {
  if (err == Error(AppErrorCategory::kOperationAborted)) {
    return true;
  }
  if (err == std::errc::operation_canceled) {
    return true;
  }
#ifdef _WIN32
  if (err.category() == std::system_category() && err.value() == ERROR_OPERATION_ABORTED) {
    return true;
  }
#endif
  return false;
}

} // namespace

EndpointNode::EndpointNode(std::shared_ptr<Endpoint> endpoint, std::string name, std::size_t availableReadHeadroom,
                           std::size_t readBatchSize)
    : _Endpoint(std::move(endpoint)),
      _Name(name.empty() ? std::format("EndpointNode[{}]", _Endpoint ? _Endpoint->GetName() : "null")
                         : std::move(name)),
      _AvailableReadHeadroom(availableReadHeadroom),
      _ReadBatchSize(readBatchSize > 0 ? readBatchSize : 1),
      _EffectiveReadBatchSize(_ReadBatchSize) {}

auto EndpointNode::GetOrCreateOutputSink() -> std::shared_ptr<OutputSink> {
  auto sink = _OutputSink.lock();
  if (!sink) {
    sink = std::make_shared<OutputSink>(shared_from_this());
    _OutputSink = sink;
  }
  return sink;
}

auto EndpointNode::GetOutputSink() -> std::shared_ptr<PipelineSink<Packet>> { return GetOrCreateOutputSink(); }

auto EndpointNode::GetBatchOutputSink() -> std::shared_ptr<PipelineSink<std::span<Packet>>> {
  return GetOrCreateOutputSink();
}

auto EndpointNode::OutputSink::GetRequiredInputConstraint(std::type_index inputType) const
    -> std::optional<ConstraintBox> {
  auto endpoint = _Owner->_Endpoint;
  if (!endpoint) {
    return std::nullopt;
  }
  auto required = endpoint->GetRequiredHeadroom();
  if (required == 0) {
    return std::nullopt;
  }
  if (inputType == std::type_index(typeid(Packet))) {
    return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = required});
  }
  if (inputType == std::type_index(typeid(std::span<Packet>))) {
    return ConstraintBox::Make<std::span<Packet>>(
        PacketBatchConstraint{.PerPacket = PacketConstraint{.RequiredHeadroom = required}, .MaxBatchSize = 0});
  }
  return std::nullopt;
}

auto EndpointNode::OutputSink::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  auto endpoint = _Owner->_Endpoint;
  if (!endpoint) {
    co_return Error(AppErrorCategory::kEndOfStream);
  }
  auto errWrite = co_await endpoint->Write(packet, cancel);
  if (errWrite) {
    if (IsCancellationError(errWrite)) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (errWrite == Error(AppErrorCategory::kEndOfStream)) {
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

auto EndpointNode::OutputSink::Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  auto endpoint = _Owner->_Endpoint;
  if (!endpoint) {
    co_return Error(AppErrorCategory::kEndOfStream);
  }
  if (batch.empty()) {
    co_return ErrorCode{};
  }

  std::size_t offset = 0;
  while (offset < batch.size()) {
    auto slice = batch.subspan(offset);
    std::size_t written = 0;
    auto errWrite = co_await endpoint->WriteBatch(slice, written, cancel);
    if (written > 0) {
      std::size_t totalBytes = 0;
      for (const auto& pkt : slice.first(written)) {
        totalBytes += pkt._Length;
      }
      _Owner->_TrafficStats.OnForwardBatch(written, totalBytes);
    }
    if (!errWrite) {
      break;
    }
    if (IsCancellationError(errWrite)) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (errWrite == Error(AppErrorCategory::kEndOfStream)) {
      co_return errWrite;
    }
    if (IsCriticalPipelineError(errWrite)) {
      BOOST_LOG_TRIVIAL(error) << std::format("{} batch write error: {}", _Owner->_Name, errWrite.message());
      co_return errWrite;
    }
    BOOST_LOG_TRIVIAL(warning) << std::format("{} batch write error (non-critical): {}", _Owner->_Name,
                                              errWrite.message());
    if (written == 0 && errWrite == Error(AppMinorErrorCategory::kInvalidPacketSession)) {
      co_return ErrorCode{};
    }
    offset += written + 1;
  }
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
  std::vector<Packet> readBuffer;

  while (!stop.IsTriggered()) {
    auto batchTarget = _BatchReadTarget;
    if (batchTarget) {
      const auto batchCap = std::max<std::size_t>(1, _EffectiveReadBatchSize.load(std::memory_order_relaxed));
      const auto headroom = _ReadHeadroom.load(std::memory_order_relaxed);
      readBuffer.clear();
      readBuffer.reserve(batchCap);
      for (std::size_t i = 0; i < batchCap; ++i) {
        readBuffer.emplace_back(Packet::kCapacity, headroom);
      }

      std::size_t packetsRead = 0;
      auto errRead = co_await endpoint->ReadBatch(readBuffer, packetsRead, stop);
      if (packetsRead > 0) {
        std::size_t totalBytes = 0;
        for (std::size_t i = 0; i < packetsRead; ++i) {
          totalBytes += readBuffer[i]._Length;
        }
        _TrafficStats.OnBackwardBatch(packetsRead, totalBytes);

        std::span<Packet> span{readBuffer.data(), packetsRead};
        auto errPush = co_await batchTarget->Push(span, stop);
        if (errPush) {
          if (errPush == Error(AppErrorCategory::kEndOfStream)) {
            BOOST_LOG_TRIVIAL(info) << std::format("{} downstream EoF detected", _Name);
            hitEof = true;
            break;
          }
          if (errPush != Error(AppErrorCategory::kOperationAborted)) {
            if (IsCriticalPipelineError(errPush)) {
              BOOST_LOG_TRIVIAL(error) << std::format("{} downstream batch error: {}", _Name, errPush.message());
              throw std::system_error(errPush, "EndpointNode downstream batch error");
            }
            BOOST_LOG_TRIVIAL(warning) << std::format("{} downstream batch error (non-critical): {}", _Name,
                                                      errPush.message());
          }
        }
      }
      if (errRead) {
        if (IsCancellationError(errRead)) {
          break;
        }
        if (errRead == Error(AppErrorCategory::kEndOfStream)) {
          BOOST_LOG_TRIVIAL(info) << std::format("{} EoF detected", _Name);
          hitEof = true;
          break;
        }
        if (IsCriticalPipelineError(errRead)) {
          BOOST_LOG_TRIVIAL(error) << std::format("{} batch read error: {}", _Name, errRead.message());
          throw std::system_error(errRead, "EndpointNode batch read error");
        }
        BOOST_LOG_TRIVIAL(warning) << std::format("{} batch read error (non-critical): {}", _Name, errRead.message());
      }
      continue;
    }

    Packet p(Packet::kCapacity, _ReadHeadroom.load(std::memory_order_relaxed));
    auto errRead = co_await endpoint->Read(p, stop);
    if (errRead) {
      if (IsCancellationError(errRead)) {
        break;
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
