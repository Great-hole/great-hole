#include "FecNodes.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/log/trivial.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "FecCodec.hpp"
#include "FecConfig.hpp"
#include "Mutex.hpp"
#include "Packet.hpp"
#include "PipelineNode.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"

namespace gh {

namespace {

constexpr auto kEncodeTickInterval = std::chrono::milliseconds(1);
constexpr auto kDecodeTickInterval = std::chrono::milliseconds(2);

auto AcquireCancellableLock(Omni::Fiber::Mutex& mutex, Cancel& cancel)
    -> Omni::Fiber::Coroutine<std::unique_ptr<Omni::Fiber::LockGuard>> {
  std::unique_ptr<Omni::Fiber::LockGuard> guard;
  while (!guard) {
    if (cancel.IsTriggered()) {
      co_return nullptr;
    }
    auto [cancelFired, lockRes] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(mutex, [](std::unique_ptr<Omni::Fiber::LockGuard> lockGuard) { return lockGuard; }));
    if (cancelFired) {
      co_return nullptr;
    }
    if (lockRes.has_value()) {
      guard = std::move(lockRes.value());
    }
  }
  co_return guard;
}

void BumpAtomicMax(std::atomic<std::size_t>& target, std::size_t required) {
  auto current = target.load(std::memory_order_relaxed);
  while (required > current && !target.compare_exchange_weak(current, required, std::memory_order_relaxed)) {
  }
}

void EnsurePacketHeadroom(Packet& pkt, std::size_t required) {
  if (required == 0 || pkt.FrontSpace() >= required) {
    return;
  }
  Packet padded(pkt.DataSize(), required);
  std::ranges::copy(pkt.Data(), padded.Data().begin());
  if (pkt.HasMark()) {
    padded.SetMark(pkt._Mark);
  }
  pkt = std::move(padded);
}

auto ForwardEmittedPackets(const std::string& nodeName, const std::shared_ptr<PipelineSink<Packet>>& output,
                           const std::shared_ptr<PipelineSink<std::span<Packet>>>& batchOutput,
                           std::size_t outHeadroom, std::vector<Packet>& emitted, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (emitted.empty() || (!output && !batchOutput)) {
    co_return ErrorCode{};
  }
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  for (auto& outPkt : emitted) {
    EnsurePacketHeadroom(outPkt, outHeadroom);
  }
  if (batchOutput) {
    std::span<Packet> span{emitted};
    auto err = co_await batchOutput->Push(span, cancel);
    if (err) {
      if (err == Error(AppErrorCategory::kOperationAborted)) {
        co_return err;
      }
      if (IsCriticalPipelineError(err)) {
        BOOST_LOG_TRIVIAL(error) << std::format("{} downstream error: {}", nodeName, err.message());
        co_return err;
      }
    }
    co_return ErrorCode{};
  }
  for (auto& outPkt : emitted) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto err = co_await output->Push(outPkt, cancel);
    if (err) {
      if (err == Error(AppErrorCategory::kOperationAborted)) {
        co_return err;
      }
      if (IsCriticalPipelineError(err)) {
        BOOST_LOG_TRIVIAL(error) << std::format("{} downstream error: {}", nodeName, err.message());
        co_return err;
      }
    }
  }
  co_return ErrorCode{};
}

} // namespace

FecEncodeNode::FecEncodeNode(std::string name, std::shared_ptr<FecSession> session,
                             boost::asio::any_io_executor executor, std::shared_ptr<PipelineSink<Packet>> output)
    : _Name(std::move(name)), _WorkerName(_Name + ":worker"),
      _Session(session ? std::move(session) : std::make_shared<FecSession>(FecConfig{})),
      _Executor(std::move(executor)), _Output(std::move(output)),
      _Codec(FecCodec::Create(_Session->GetConfig(), true, _Session)) {
  _BatchEmitted.reserve(64);
}

auto FecEncodeNode::GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> {
  if (auto edge = MakePipelineEdge(_BatchOutput); edge.has_value()) {
    return {std::move(*edge)};
  }
  if (auto edge = MakePipelineEdge(_Output); edge.has_value()) {
    return {std::move(*edge)};
  }
  return {};
}

auto FecEncodeNode::TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                const ConstraintBox& /*outConstraint*/,
                                                std::type_index /*inputType*/) const
    -> std::expected<std::optional<ConstraintBox>, ErrorCode> {
  // FEC constructs fresh output Packets instead of pushing headers onto input Packets in-place.
  return std::nullopt;
}

auto FecEncodeNode::OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/, const ConstraintBox& constraint)
    -> ErrorCode {
  if (const auto* pkt = constraint.TryGet<Packet>(); pkt != nullptr) {
    BumpAtomicMax(_OutHeadroom, pkt->RequiredHeadroom);
  } else if (const auto* batch = constraint.TryGet<std::span<Packet>>(); batch != nullptr) {
    BumpAtomicMax(_OutHeadroom, batch->PerPacket.RequiredHeadroom);
  }
  return ErrorCode{};
}

auto FecEncodeNode::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  auto guard = co_await AcquireCancellableLock(_Mutex, cancel);
  if (!guard) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  _BatchEmitted.clear();
  _Codec->OnPacket(std::move(packet), _BatchEmitted);
  if (_BatchEmitted.empty()) {
    co_return ErrorCode{};
  }
  std::vector<Packet> emitted;
  emitted.swap(_BatchEmitted);
  auto output = _Output;
  auto batchOutput = _BatchOutput;
  const auto outHeadroom = _OutHeadroom.load(std::memory_order_relaxed);
  auto err = co_await ForwardEmittedPackets(_Name, output, batchOutput, outHeadroom, emitted, cancel);
  emitted.clear();
  _BatchEmitted.swap(emitted);
  co_return err;
}

auto FecEncodeNode::Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (batch.empty()) {
    co_return ErrorCode{};
  }
  auto guard = co_await AcquireCancellableLock(_Mutex, cancel);
  if (!guard) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  _BatchEmitted.clear();
  const auto now = std::chrono::steady_clock::now();
  for (auto& pkt : batch) {
    _Codec->OnPacket(std::move(pkt), _BatchEmitted, now);
  }
  if (_BatchEmitted.empty()) {
    co_return ErrorCode{};
  }
  std::vector<Packet> emitted;
  emitted.swap(_BatchEmitted);
  auto output = _Output;
  auto batchOutput = _BatchOutput;
  const auto outHeadroom = _OutHeadroom.load(std::memory_order_relaxed);
  auto err = co_await ForwardEmittedPackets(_Name, output, batchOutput, outHeadroom, emitted, cancel);
  emitted.clear();
  _BatchEmitted.swap(emitted);
  co_return err;
}

auto FecEncodeNode::RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> {
  boost::asio::steady_timer timer(_Executor);
  std::vector<Packet> emitted;

  while (!stop.IsTriggered()) {
    timer.expires_after(kEncodeTickInterval);
    auto [waitErr] = co_await timer.async_wait(stop.AsioSlot()());
    if (waitErr || stop.IsTriggered()) {
      break;
    }

    auto guard = co_await AcquireCancellableLock(_Mutex, stop);
    if (!guard) {
      break;
    }

    emitted.clear();
    _Codec->Tick(emitted);
    if (!emitted.empty()) {
      auto output = _Output;
      auto batchOutput = _BatchOutput;
      const auto outHeadroom = _OutHeadroom.load(std::memory_order_relaxed);
      auto pushErr = co_await ForwardEmittedPackets(_WorkerName, output, batchOutput, outHeadroom, emitted, stop);
      if (pushErr && pushErr == Error(AppErrorCategory::kOperationAborted)) {
        break;
      }
    }
  }
  co_return;
}

FecDecodeNode::FecDecodeNode(std::string name, std::shared_ptr<FecSession> session,
                             boost::asio::any_io_executor executor, std::shared_ptr<PipelineSink<Packet>> output)
    : _Name(std::move(name)), _WorkerName(_Name + ":worker"),
      _Session(session ? std::move(session) : std::make_shared<FecSession>(FecConfig{})),
      _Executor(std::move(executor)), _Output(std::move(output)),
      _Codec(FecCodec::Create(_Session->GetConfig(), false, _Session)) {
  _BatchEmitted.reserve(64);
}

auto FecDecodeNode::GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> {
  if (auto edge = MakePipelineEdge(_BatchOutput); edge.has_value()) {
    return {std::move(*edge)};
  }
  if (auto edge = MakePipelineEdge(_Output); edge.has_value()) {
    return {std::move(*edge)};
  }
  return {};
}

auto FecDecodeNode::TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                const ConstraintBox& /*outConstraint*/,
                                                std::type_index /*inputType*/) const
    -> std::expected<std::optional<ConstraintBox>, ErrorCode> {
  return std::nullopt;
}

auto FecDecodeNode::OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/, const ConstraintBox& constraint)
    -> ErrorCode {
  if (const auto* pkt = constraint.TryGet<Packet>(); pkt != nullptr) {
    BumpAtomicMax(_OutHeadroom, pkt->RequiredHeadroom);
  } else if (const auto* batch = constraint.TryGet<std::span<Packet>>(); batch != nullptr) {
    BumpAtomicMax(_OutHeadroom, batch->PerPacket.RequiredHeadroom);
  }
  return ErrorCode{};
}

auto FecDecodeNode::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  auto guard = co_await AcquireCancellableLock(_Mutex, cancel);
  if (!guard) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  _BatchEmitted.clear();
  _Codec->OnPacket(std::move(packet), _BatchEmitted);
  if (_BatchEmitted.empty()) {
    co_return ErrorCode{};
  }
  std::vector<Packet> emitted;
  emitted.swap(_BatchEmitted);
  auto output = _Output;
  auto batchOutput = _BatchOutput;
  const auto outHeadroom = _OutHeadroom.load(std::memory_order_relaxed);
  auto err = co_await ForwardEmittedPackets(_Name, output, batchOutput, outHeadroom, emitted, cancel);
  emitted.clear();
  _BatchEmitted.swap(emitted);
  co_return err;
}

auto FecDecodeNode::Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (batch.empty()) {
    co_return ErrorCode{};
  }
  auto guard = co_await AcquireCancellableLock(_Mutex, cancel);
  if (!guard) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  _BatchEmitted.clear();
  const auto now = std::chrono::steady_clock::now();
  for (auto& pkt : batch) {
    _Codec->OnPacket(std::move(pkt), _BatchEmitted, now);
  }
  if (_BatchEmitted.empty()) {
    co_return ErrorCode{};
  }
  std::vector<Packet> emitted;
  emitted.swap(_BatchEmitted);
  auto output = _Output;
  auto batchOutput = _BatchOutput;
  const auto outHeadroom = _OutHeadroom.load(std::memory_order_relaxed);
  auto err = co_await ForwardEmittedPackets(_Name, output, batchOutput, outHeadroom, emitted, cancel);
  emitted.clear();
  _BatchEmitted.swap(emitted);
  co_return err;
}

auto FecDecodeNode::RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> {
  boost::asio::steady_timer timer(_Executor);
  std::vector<Packet> emitted;

  while (!stop.IsTriggered()) {
    timer.expires_after(kDecodeTickInterval);
    auto [waitErr] = co_await timer.async_wait(stop.AsioSlot()());
    if (waitErr || stop.IsTriggered()) {
      break;
    }

    auto guard = co_await AcquireCancellableLock(_Mutex, stop);
    if (!guard) {
      break;
    }

    emitted.clear();
    _Codec->Tick(emitted);
    if (!emitted.empty()) {
      auto output = _Output;
      auto batchOutput = _BatchOutput;
      const auto outHeadroom = _OutHeadroom.load(std::memory_order_relaxed);
      auto pushErr = co_await ForwardEmittedPackets(_WorkerName, output, batchOutput, outHeadroom, emitted, stop);
      if (pushErr && pushErr == Error(AppErrorCategory::kOperationAborted)) {
        break;
      }
    }
  }
  co_return;
}

} // namespace gh
