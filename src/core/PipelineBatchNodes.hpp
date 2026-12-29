#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <expected>
#include <format>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <typeindex>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "FiberLockUtil.hpp"
#include "Filter.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Mutex.hpp"
#include "Packet.hpp"
#include "PipelineConstraint.hpp"
#include "PipelineNode.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"

namespace gh {

namespace detail {

inline void TightenAtomicMinNonZero(std::atomic<std::size_t>& dst, std::size_t value) noexcept {
  if (value == 0U) {
    return;
  }
  auto current = dst.load(std::memory_order_relaxed);
  while ((current == 0U || value < current) &&
         !dst.compare_exchange_weak(current, value, std::memory_order_relaxed, std::memory_order_relaxed)) {
  }
}

inline auto PushChunkedToBatchSink(const std::string& nodeName,
                                   const std::shared_ptr<PipelineSink<std::span<Packet>>>& downstream,
                                   std::span<Packet> packets, std::size_t maxBatchSize, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (packets.empty() || !downstream) {
    co_return ErrorCode{};
  }
  const std::size_t chunkLimit = (maxBatchSize > 0U) ? maxBatchSize : packets.size();
  for (std::size_t offset = 0U; offset < packets.size(); offset += chunkLimit) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    const std::size_t count = std::min(chunkLimit, packets.size() - offset);
    auto chunk = packets.subspan(offset, count);
    auto err = co_await downstream->Push(chunk, cancel);
    if (err) {
      if (err == Error(AppErrorCategory::kOperationAborted) || err == Error(AppErrorCategory::kEndOfStream)) {
        co_return err;
      }
      if (IsCriticalPipelineError(err)) {
        BOOST_LOG_TRIVIAL(error) << std::format("{} downstream batch error: {}", nodeName, err.message());
        co_return err;
      }
      BOOST_LOG_TRIVIAL(warning) << std::format("{} downstream batch error (non-critical): {}", nodeName,
                                                err.message());
    }
  }
  co_return ErrorCode{};
}

} // namespace detail

// Collector bridge placed at the exit of a single-packet subgraph wrapped by BatchAdapterNode.
// While BatchAdapterNode is driving a batch loop (_Collecting == true), Push() moves emitted packets
// into _Collected with zero suspension and flushes them together in EndCollectAndFlush().
// Out-of-band asynchronous pushes (e.g., timer-driven FEC repairs) bypass collection and forward
// directly downstream, serialized by _FlushMutex.
class BatchCollectorSink final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  BatchCollectorSink(std::string name, std::shared_ptr<PipelineSink<std::span<Packet>>> downstream = nullptr)
      : _Name(std::move(name)), _Downstream(std::move(downstream)) {
    _Collected.reserve(64);
  }
  ~BatchCollectorSink() override = default;

  BatchCollectorSink(const BatchCollectorSink&) = delete;
  auto operator=(const BatchCollectorSink&) -> BatchCollectorSink& = delete;
  BatchCollectorSink(BatchCollectorSink&&) = delete;
  auto operator=(BatchCollectorSink&&) -> BatchCollectorSink& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Downstream); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  [[nodiscard]] auto TranslateForwardConstraint(const std::optional<ConstraintBox>& input,
                                                const PipelineEdgeInfo& outEdge) const
      -> std::expected<ConstraintBox, ErrorCode> override {
    if (outEdge.MessageType == std::type_index(typeid(std::span<Packet>))) {
      if (input.has_value()) {
        if (const auto* pkt = input->TryGet<Packet>(); pkt != nullptr) {
          return ConstraintBox::Make<std::span<Packet>>(
              PacketBatchConstraint{.PerPacket = *pkt, .MaxBatchSize = 0});
        }
      }
      return outEdge.MakeDefaultConstraint();
    }
    return PipelineNodeBase::TranslateForwardConstraint(input, outEdge);
  }

  [[nodiscard]] auto TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                 const ConstraintBox& outConstraint,
                                                 std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> override {
    if (inputType == std::type_index(typeid(Packet))) {
      if (const auto* batch = outConstraint.TryGet<std::span<Packet>>(); batch != nullptr) {
        return ConstraintBox::Make<Packet>(batch->PerPacket);
      }
    }
    return std::nullopt;
  }

  auto OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/, const ConstraintBox& constraint)
      -> ErrorCode override {
    if (const auto* batch = constraint.TryGet<std::span<Packet>>(); batch != nullptr) {
      detail::TightenAtomicMinNonZero(_MaxOutBatchSize, batch->MaxBatchSize);
    }
    return ErrorCode{};
  }

  void SetDownstream(std::shared_ptr<PipelineSink<std::span<Packet>>> downstream) {
    _Downstream = std::move(downstream);
  }
  [[nodiscard]] auto GetDownstream() const -> std::shared_ptr<PipelineSink<std::span<Packet>>> { return _Downstream; }
  [[nodiscard]] auto GetMaxOutBatchSize() const noexcept -> std::size_t {
    return _MaxOutBatchSize.load(std::memory_order_relaxed);
  }

  // Acquires exclusive collection scope bound to the caller's fiber.
  // Concurrent pushes from any other fiber (e.g., timer-driven FEC repairs) bypass collection
  // and take the direct _FlushMutex-serialized downstream path.
  auto AcquireCollectScope(Cancel& cancel)
      -> Omni::Fiber::Coroutine<std::unique_ptr<Omni::Fiber::LockGuard>> {
    auto guard = co_await AcquireCancellableLock(_CollectMutex, cancel);
    if (!guard) {
      co_return nullptr;
    }
    auto& currentFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
    _Collected.clear();
    _CollectingFiber = &currentFiber;
    co_return guard;
  }

  void DiscardCollected() {
    _CollectingFiber = nullptr;
    _Collected.clear();
  }

  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (_CollectingFiber != nullptr) {
      auto& currentFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
      if (&currentFiber == _CollectingFiber) {
        _Collected.push_back(std::move(packet));
        co_return ErrorCode{};
      }
    }
    auto downstream = _Downstream;
    if (!downstream) {
      co_return ErrorCode{};
    }
    auto guard = co_await AcquireCancellableLock(_FlushMutex, cancel);
    if (!guard) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    std::span<Packet> one(&packet, 1);
    auto err = co_await downstream->Push(one, cancel);
    if (err) {
      if (err == Error(AppErrorCategory::kOperationAborted) || err == Error(AppErrorCategory::kEndOfStream)) {
        co_return err;
      }
      if (IsCriticalPipelineError(err)) {
        BOOST_LOG_TRIVIAL(error) << std::format("{} async batch push error: {}", _Name, err.message());
        co_return err;
      }
      BOOST_LOG_TRIVIAL(warning) << std::format("{} async batch push error (non-critical): {}", _Name, err.message());
      co_return ErrorCode{};
    }
    co_return ErrorCode{};
  }

  auto EndCollectAndFlush(Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
    _CollectingFiber = nullptr;
    std::vector<Packet> out;
    out.swap(_Collected);
    if (out.empty()) {
      co_return ErrorCode{};
    }
    auto downstream = _Downstream;
    if (!downstream) {
      out.clear();
      _Collected.swap(out);
      co_return ErrorCode{};
    }
    auto guard = co_await AcquireCancellableLock(_FlushMutex, cancel);
    if (!guard) {
      out.clear();
      _Collected.swap(out);
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    const std::size_t maxBatch = _MaxOutBatchSize.load(std::memory_order_relaxed);
    auto err = co_await detail::PushChunkedToBatchSink(_Name, downstream, out, maxBatch, cancel);
    out.clear();
    _Collected.swap(out);
    co_return err;
  }

private:
  std::string _Name;
  std::shared_ptr<PipelineSink<std::span<Packet>>> _Downstream;
  std::vector<Packet> _Collected;
  Omni::Fiber::Fiber* _CollectingFiber = nullptr;
  std::atomic<std::size_t> _MaxOutBatchSize{0};
  Omni::Fiber::Mutex _CollectMutex;
  Omni::Fiber::Mutex _FlushMutex;
};

// Generic adapter wrapping any single-packet PipelineSink<Packet> node or subgraph
// (_InnerEntry -> ... -> _Collector -> downstream) into a batch-typed PipelineSink<std::span<Packet>>.
class BatchAdapterNode final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
public:
  BatchAdapterNode(std::string name, std::shared_ptr<PipelineSink<Packet>> innerEntry,
                   std::shared_ptr<BatchCollectorSink> collector)
      : _Name(std::move(name)), _InnerEntry(std::move(innerEntry)), _Collector(std::move(collector)) {}
  ~BatchAdapterNode() override = default;

  BatchAdapterNode(const BatchAdapterNode&) = delete;
  auto operator=(const BatchAdapterNode&) -> BatchAdapterNode& = delete;
  BatchAdapterNode(BatchAdapterNode&&) = delete;
  auto operator=(BatchAdapterNode&&) -> BatchAdapterNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetInnerEntry() const -> std::shared_ptr<PipelineSink<Packet>> { return _InnerEntry; }
  [[nodiscard]] auto GetCollector() const -> std::shared_ptr<BatchCollectorSink> { return _Collector; }

  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_InnerEntry); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  [[nodiscard]] auto TranslateForwardConstraint(const std::optional<ConstraintBox>& input,
                                                const PipelineEdgeInfo& outEdge) const
      -> std::expected<ConstraintBox, ErrorCode> override {
    if (outEdge.MessageType == std::type_index(typeid(Packet))) {
      if (input.has_value()) {
        if (const auto* batch = input->TryGet<std::span<Packet>>(); batch != nullptr) {
          return ConstraintBox::Make<Packet>(batch->PerPacket);
        }
      }
      return outEdge.MakeDefaultConstraint();
    }
    return PipelineNodeBase::TranslateForwardConstraint(input, outEdge);
  }

  [[nodiscard]] auto TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                 const ConstraintBox& outConstraint,
                                                 std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> override {
    if (inputType == std::type_index(typeid(std::span<Packet>))) {
      if (const auto* pkt = outConstraint.TryGet<Packet>(); pkt != nullptr) {
        return ConstraintBox::Make<std::span<Packet>>(
            PacketBatchConstraint{.PerPacket = *pkt, .MaxBatchSize = 0});
      }
    }
    return std::nullopt;
  }

  auto Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (batch.empty() || !_InnerEntry || !_Collector) {
      co_return ErrorCode{};
    }
    auto collector = _Collector;
    auto inner = _InnerEntry;
    auto collectLock = co_await collector->AcquireCollectScope(cancel);
    if (!collectLock) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    struct CollectGuard {
      std::shared_ptr<BatchCollectorSink> Collector;
      bool Active = true;
      ~CollectGuard() {
        if (Active && Collector) {
          Collector->DiscardCollected();
        }
      }
    } guard{collector, true};
    for (auto& pkt : batch) {
      if (cancel.IsTriggered()) {
        guard.Active = false;
        collector->DiscardCollected();
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto err = co_await inner->Push(pkt, cancel);
      if (err) {
        if (err == Error(AppErrorCategory::kOperationAborted) || IsCriticalPipelineError(err)) {
          guard.Active = false;
          collector->DiscardCollected();
          co_return err;
        }
        if (err == Error(AppErrorCategory::kEndOfStream)) {
          guard.Active = false;
          (void)co_await collector->EndCollectAndFlush(cancel);
          co_return err;
        }
        BOOST_LOG_TRIVIAL(warning) << std::format("{} inner error (non-critical): {}", _Name, err.message());
      }
    }
    guard.Active = false;
    co_return co_await collector->EndCollectAndFlush(cancel);
  }

private:
  std::string _Name;
  std::shared_ptr<PipelineSink<Packet>> _InnerEntry;
  std::shared_ptr<BatchCollectorSink> _Collector;
};

// Direct batch fast-path for gh::Filter: avoids per-packet inner PipelineNode dispatch
// and compacts dropped packets in-place before chunked forwarding to _Next.
class BatchFilterNode final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
public:
  BatchFilterNode(std::string name, std::shared_ptr<Filter> filter,
                  std::shared_ptr<PipelineSink<std::span<Packet>>> next, bool reverse = false)
      : _Name(std::move(name)), _Filter(std::move(filter)), _Next(std::move(next)), _Reverse(reverse) {}
  ~BatchFilterNode() override = default;

  BatchFilterNode(const BatchFilterNode&) = delete;
  auto operator=(const BatchFilterNode&) -> BatchFilterNode& = delete;
  BatchFilterNode(BatchFilterNode&&) = delete;
  auto operator=(BatchFilterNode&&) -> BatchFilterNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetNext() const -> std::shared_ptr<PipelineSink<std::span<Packet>>> { return _Next; }
  [[nodiscard]] auto IsReverse() const -> bool { return _Reverse; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Next); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
      -> std::optional<ConstraintBox> override {
    if (inputType != std::type_index(typeid(std::span<Packet>))) {
      return std::nullopt;
    }
    const std::size_t need = _Filter ? _Filter->GetRequiredHeadroom(_Reverse) : 0U;
    if (need == 0U) {
      return std::nullopt;
    }
    return ConstraintBox::Make<std::span<Packet>>(
        PacketBatchConstraint{.PerPacket = PacketConstraint{.RequiredHeadroom = need}, .MaxBatchSize = 0});
  }

  [[nodiscard]] auto TranslateForwardConstraint(const std::optional<ConstraintBox>& input,
                                                const PipelineEdgeInfo& outEdge) const
      -> std::expected<ConstraintBox, ErrorCode> override {
    if (!input.has_value() || outEdge.MessageType != std::type_index(typeid(std::span<Packet>))) {
      return outEdge.MakeDefaultConstraint();
    }
    const std::size_t need = _Filter ? _Filter->GetRequiredHeadroom(_Reverse) : 0U;
    auto batch = input->Get<std::span<Packet>>();
    if (batch.PerPacket.AvailableHeadroom < need) {
      return std::unexpected(Error(AppErrorCategory::kInvalidPacketReserved));
    }
    if (batch.PerPacket.AvailableHeadroom != std::numeric_limits<std::size_t>::max()) {
      batch.PerPacket.AvailableHeadroom -= need;
    }
    return ConstraintBox::Make<std::span<Packet>>(batch);
  }

  [[nodiscard]] auto TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                 const ConstraintBox& outConstraint,
                                                 std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> override {
    if (inputType != std::type_index(typeid(std::span<Packet>))) {
      return std::nullopt;
    }
    const auto* batchPtr = outConstraint.TryGet<std::span<Packet>>();
    if (batchPtr == nullptr) {
      return std::nullopt;
    }
    auto batch = *batchPtr;
    const std::size_t need = _Filter ? _Filter->GetRequiredHeadroom(_Reverse) : 0U;
    batch.PerPacket.RequiredHeadroom += need;
    return ConstraintBox::Make<std::span<Packet>>(batch);
  }

  auto OnResolvedOutputConstraint(const PipelineEdgeInfo& /*outEdge*/, const ConstraintBox& constraint)
      -> ErrorCode override {
    if (const auto* batch = constraint.TryGet<std::span<Packet>>(); batch != nullptr) {
      detail::TightenAtomicMinNonZero(_MaxOutBatchSize, batch->MaxBatchSize);
    }
    return ErrorCode{};
  }

  auto Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (batch.empty()) {
      co_return ErrorCode{};
    }
    std::size_t kept = batch.size();
    if (_Filter) {
      kept = 0U;
      for (std::size_t idx = 0U; idx < batch.size(); ++idx) {
        if (cancel.IsTriggered()) {
          co_return Error(AppErrorCategory::kOperationAborted);
        }
        auto errPipe = _Reverse ? co_await _Filter->PipeReverse(batch[idx], cancel)
                                : co_await _Filter->Pipe(batch[idx], cancel);
        if (errPipe) {
          if (errPipe == Error(AppErrorCategory::kOperationAborted)) {
            co_return errPipe;
          }
          if (IsCriticalPipelineError(errPipe)) {
            BOOST_LOG_TRIVIAL(error) << std::format("{} filter error: {}", _Name, errPipe.message());
            co_return errPipe;
          }
          BOOST_LOG_TRIVIAL(warning) << std::format("{} filter error (non-critical): {}", _Name, errPipe.message());
          continue;
        }
        if (kept != idx) {
          batch[kept] = std::move(batch[idx]);
        }
        ++kept;
      }
    }
    if (kept == 0U || !_Next) {
      co_return ErrorCode{};
    }
    const std::size_t maxBatch = _MaxOutBatchSize.load(std::memory_order_relaxed);
    co_return co_await detail::PushChunkedToBatchSink(_Name, _Next, batch.first(kept), maxBatch, cancel);
  }

private:
  std::string _Name;
  std::shared_ptr<Filter> _Filter;
  std::shared_ptr<PipelineSink<std::span<Packet>>> _Next;
  bool _Reverse = false;
  std::atomic<std::size_t> _MaxOutBatchSize{0};
};

// Bridges a batch edge (std::span<Packet>) back to any single-packet PipelineSink<Packet>.
class UnbatchNode final : public PipelineNodeBase, public PipelineSink<std::span<Packet>> {
public:
  UnbatchNode(std::string name, std::shared_ptr<PipelineSink<Packet>> next)
      : _Name(std::move(name)), _Next(std::move(next)) {}
  ~UnbatchNode() override = default;

  UnbatchNode(const UnbatchNode&) = delete;
  auto operator=(const UnbatchNode&) -> UnbatchNode& = delete;
  UnbatchNode(UnbatchNode&&) = delete;
  auto operator=(UnbatchNode&&) -> UnbatchNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetNext() const -> std::shared_ptr<PipelineSink<Packet>> { return _Next; }
  [[nodiscard]] auto GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> override {
    if (auto edge = MakePipelineEdge(_Next); edge.has_value()) {
      return {std::move(*edge)};
    }
    return {};
  }

  [[nodiscard]] auto TranslateForwardConstraint(const std::optional<ConstraintBox>& input,
                                                const PipelineEdgeInfo& outEdge) const
      -> std::expected<ConstraintBox, ErrorCode> override {
    if (outEdge.MessageType == std::type_index(typeid(Packet))) {
      if (input.has_value()) {
        if (const auto* batch = input->TryGet<std::span<Packet>>(); batch != nullptr) {
          return ConstraintBox::Make<Packet>(batch->PerPacket);
        }
      }
      return outEdge.MakeDefaultConstraint();
    }
    return PipelineNodeBase::TranslateForwardConstraint(input, outEdge);
  }

  [[nodiscard]] auto TranslateBackwardConstraint(const PipelineEdgeInfo& /*outEdge*/,
                                                 const ConstraintBox& outConstraint,
                                                 std::type_index inputType) const
      -> std::expected<std::optional<ConstraintBox>, ErrorCode> override {
    if (inputType == std::type_index(typeid(std::span<Packet>))) {
      if (const auto* pkt = outConstraint.TryGet<Packet>(); pkt != nullptr) {
        return ConstraintBox::Make<std::span<Packet>>(
            PacketBatchConstraint{.PerPacket = *pkt, .MaxBatchSize = 0});
      }
    }
    return std::nullopt;
  }

  auto Push(std::span<Packet>& batch, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (!_Next || batch.empty()) {
      co_return ErrorCode{};
    }
    for (auto& pkt : batch) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto err = co_await _Next->Push(pkt, cancel);
      if (err) {
        if (err == Error(AppErrorCategory::kOperationAborted) || err == Error(AppErrorCategory::kEndOfStream)) {
          co_return err;
        }
        if (IsCriticalPipelineError(err)) {
          BOOST_LOG_TRIVIAL(error) << std::format("{} unbatch downstream error: {}", _Name, err.message());
          co_return err;
        }
        BOOST_LOG_TRIVIAL(warning) << std::format("{} unbatch downstream error (non-critical): {}", _Name,
                                                  err.message());
      }
    }
    co_return ErrorCode{};
  }

private:
  std::string _Name;
  std::shared_ptr<PipelineSink<Packet>> _Next;
};

} // namespace gh
