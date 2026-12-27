#include "EndpointNode.hpp"

#include <cstddef>
#include <format>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "PipelineUsageCounter.hpp"

namespace gh {

namespace {

constexpr std::size_t kWorkerReadBatchSize = 32;

void ResetPacketSlot(Packet& pkt) {
  if (pkt._Data.size() < Packet::kCapacity + Packet::kReservedFront) {
    pkt = Packet{};
  } else {
    pkt._Offset = Packet::kReservedFront;
    pkt._Length = Packet::kCapacity;
    pkt.SetMark(nullptr);
  }
}

} // namespace

EndpointNode::EndpointNode(std::shared_ptr<Endpoint> endpoint, std::string name)
    : _Endpoint(std::move(endpoint)),
      _Name(name.empty() ? std::format("EndpointNode[{}]", _Endpoint ? _Endpoint->GetName() : "null")
                         : std::move(name)) {}

auto EndpointNode::GetOutputSink() -> std::shared_ptr<PipelineNode> {
  auto sink = _OutputSink.lock();
  if (!sink) {
    sink = std::make_shared<OutputSink>(shared_from_this());
    _OutputSink = sink;
  }
  return sink;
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

auto EndpointNode::OutputSink::PushBatch(std::span<Packet> packets, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (packets.empty()) {
    co_return ErrorCode{};
  }
  auto endpoint = _Owner->_Endpoint;
  if (!endpoint) {
    co_return Error(AppErrorCategory::kEndOfStream);
  }
  std::size_t totalBytes = 0;
  for (const auto& packet : packets) {
    totalBytes += packet._Length;
  }
  auto errWrite = co_await endpoint->WriteBatch(packets, cancel);
  if (errWrite) {
    if (errWrite == Error(AppErrorCategory::kOperationAborted) || errWrite == Error(AppErrorCategory::kEndOfStream)) {
      co_return errWrite;
    }
    if (IsCriticalPipelineError(errWrite)) {
      BOOST_LOG_TRIVIAL(error) << std::format("{} batch write error: {}", _Owner->_Name, errWrite.message());
      co_return errWrite;
    }
    BOOST_LOG_TRIVIAL(warning) << std::format("{} batch write error (non-critical): {}", _Owner->_Name,
                                              errWrite.message());
    co_return ErrorCode{};
  }
  for (std::size_t idx = 0; idx < packets.size(); ++idx) {
    _Owner->_TrafficStats.OnForward(0);
  }
  _Owner->_TrafficStats.ForwardBytes += totalBytes;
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

  std::vector<Packet> batch(kWorkerReadBatchSize);
  std::size_t touchedSlots = 0;

  while (!stop.IsTriggered()) {
    for (std::size_t idx = 0; idx < touchedSlots; ++idx) {
      ResetPacketSlot(batch[idx]);
    }
    std::size_t packetsRead = 0;
    auto errRead = co_await endpoint->ReadBatch(batch, packetsRead, stop);
    touchedSlots = (packetsRead > 0) ? packetsRead : 1;

    if (packetsRead > 0) {
      for (std::size_t idx = 0; idx < packetsRead; ++idx) {
        _TrafficStats.OnBackword(batch[idx]._Length);
      }

      if (auto target = _ReadTarget; target) {
        auto readySpan = std::span<Packet>(batch.data(), packetsRead);
        auto errPush = (packetsRead == 1) ? co_await target->Push(readySpan[0], stop)
                                          : co_await target->PushBatch(readySpan, stop);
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
    }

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
    }
  }

  BOOST_LOG_TRIVIAL(info) << std::format("{} reader exited", _Name);
  if (hitEof && _OnEof) {
    _OnEof();
  }
  co_return;
}

} // namespace gh
