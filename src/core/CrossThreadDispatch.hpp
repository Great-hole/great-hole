#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <typeindex>
#include <vector>

#include <boost/asio/any_io_executor.hpp>

#include "AwaiterCustom.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Packet.hpp"
#include "PipelineNode.hpp"
#include "SharedAwaiter.hpp"

namespace gh {

// Bounded cross-thread packet queue with coalesced asio::post wakeups.
// Safe for MPSC producers pushing from arbitrary OS threads to a single consumer fiber
// running on the target worker's io_context executor.
class CrossThreadPacketQueue final {
public:
  static constexpr std::size_t kDefaultCapacity = 4096;

  explicit CrossThreadPacketQueue(boost::asio::any_io_executor targetExecutor,
                                  std::size_t capacity = kDefaultCapacity);
  ~CrossThreadPacketQueue() = default;

  CrossThreadPacketQueue(const CrossThreadPacketQueue&) = delete;
  auto operator=(const CrossThreadPacketQueue&) -> CrossThreadPacketQueue& = delete;
  CrossThreadPacketQueue(CrossThreadPacketQueue&&) = delete;
  auto operator=(CrossThreadPacketQueue&&) -> CrossThreadPacketQueue& = delete;

  void AwaitValue() {}
  [[nodiscard]] auto AwaitReady() const -> bool;
  auto operator co_await() -> Omni::Fiber::AwaiterCustom<CrossThreadPacketQueue, Omni::Fiber::SharedAwaiter>;

  [[nodiscard]] auto TryPush(Packet&& packet) -> bool;
  auto Drain(std::vector<Packet>& out, std::size_t maxItems = 64U) -> std::size_t;
  void Close();

  [[nodiscard]] auto DroppedCount() const noexcept -> uint64_t { return _Dropped.load(std::memory_order_relaxed); }
  [[nodiscard]] auto IsClosed() const noexcept -> bool { return _Closed.load(std::memory_order_acquire); }

private:
  mutable std::mutex _Mutex;
  boost::asio::any_io_executor _Executor;
  std::size_t _Capacity;
  std::deque<Packet> _Queue;
  bool _NotifyPending = false;
  std::atomic<bool> _Closed{false};
  std::atomic<uint64_t> _Dropped{0};
  Omni::Fiber::SharedAwaiter::ContextStorage _AwaitContext;
};

// Worker attached to a destination worker thread's PipelineGraph.
// Drains batches from a CrossThreadPacketQueue and feeds them into the worker-local sink.
class CrossThreadIngressWorker final : public GraphWorkerNode {
public:
  CrossThreadIngressWorker(std::string name, std::shared_ptr<CrossThreadPacketQueue> queue,
                           std::shared_ptr<PipelineSink<Packet>> target);
  ~CrossThreadIngressWorker() override = default;

  CrossThreadIngressWorker(const CrossThreadIngressWorker&) = delete;
  auto operator=(const CrossThreadIngressWorker&) -> CrossThreadIngressWorker& = delete;
  CrossThreadIngressWorker(CrossThreadIngressWorker&&) = delete;
  auto operator=(CrossThreadIngressWorker&&) -> CrossThreadIngressWorker& = delete;

  [[nodiscard]] auto GetWorkerName() const -> std::string override { return _Name; }
  auto RunWorker(Cancel& stop) -> Omni::Fiber::Coroutine<void> override;

private:
  std::string _Name;
  std::shared_ptr<CrossThreadPacketQueue> _Queue;
  std::shared_ptr<PipelineSink<Packet>> _Target;
};

enum class DispatchHashPolicy : uint8_t {
  kInnerFlowSymmetric,
  kInnerDestIp,
  kUdpDynMuxChannelId,
  kUdpMuxId,
  kCustom,
};

// PipelineSink that deterministically selects a target worker queue per packet using stable hashing
// and delivers without cross-thread context switches on every packet (via coalesced queue wakeups).
class SelectDispatchNode final : public PipelineNodeBase, public PipelineSink<Packet> {
public:
  using HashSelectorFn = std::function<uint32_t(const Packet&, uint32_t workerCount)>;

  SelectDispatchNode(std::string name, std::vector<std::shared_ptr<CrossThreadPacketQueue>> targets,
                     DispatchHashPolicy policy = DispatchHashPolicy::kInnerFlowSymmetric,
                     std::size_t requiredHeadroom = 0U, HashSelectorFn customSelector = {});
  ~SelectDispatchNode() override = default;

  SelectDispatchNode(const SelectDispatchNode&) = delete;
  auto operator=(const SelectDispatchNode&) -> SelectDispatchNode& = delete;
  SelectDispatchNode(SelectDispatchNode&&) = delete;
  auto operator=(SelectDispatchNode&&) -> SelectDispatchNode& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }
  [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
      -> std::optional<ConstraintBox> override;
  auto Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  [[nodiscard]] auto SelectBucket(const Packet& packet) const -> uint32_t;
  [[nodiscard]] auto WorkerCount() const noexcept -> uint32_t {
    return static_cast<uint32_t>(_Targets.size());
  }
  [[nodiscard]] auto RoutedCount(uint32_t index) const noexcept -> uint64_t;
  [[nodiscard]] auto DroppedCount() const noexcept -> uint64_t;

private:
  std::string _Name;
  std::vector<std::shared_ptr<CrossThreadPacketQueue>> _Targets;
  DispatchHashPolicy _Policy;
  std::size_t _RequiredHeadroom;
  HashSelectorFn _CustomSelector;
  std::unique_ptr<std::atomic<uint64_t>[]> _Routed;
  std::atomic<uint64_t> _Dropped{0};
};

} // namespace gh
