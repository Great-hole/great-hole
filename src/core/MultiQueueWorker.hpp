#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <thread>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/io_context.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"

namespace gh {

// Resolves requested worker count (0 => std::thread::hardware_concurrency(), clamped to [1, 64]).
[[nodiscard]] auto ResolveMultiQueueWorkerCount(uint32_t requestedWorkers) noexcept -> uint32_t;

// Deterministic domain-separated per-worker subkey derivation (RFC 6234 SHA-256 counter KDF).
// Enables N share-nothing multi-queue workers to derive distinct 16-byte (UdpDynMux) or 32-byte
// (TcpPool / FakeTcp / ChaCha20-Poly1305) subkeys from a single master PSK so every packet of an
// RS(256) FEC block stays pinned to its matching remote worker queue without cross-thread hops.
[[nodiscard]] auto DeriveWorkerSubkey(std::span<const uint8_t> masterKey, uint32_t workerId, std::size_t outLen)
    -> std::vector<uint8_t>;

struct MultiQueueWorkerContext {
  boost::asio::any_io_executor Executor;
  Cancel& StopApplication;
  uint32_t WorkerId = 1;    // 1-based [1..WorkerCount]
  uint32_t WorkerCount = 1; // Total parallel share-nothing queues
};

// Share-nothing vertical multi-queue execution engine:
// Spawns N isolated OS threads, each owning an independent boost::asio::io_context and
// Omni::Fiber::Manager with zero locks or cross-thread context switches on the packet datapath.
class MultiQueueRunner final {
public:
  using WorkerTaskFactory = std::function<Omni::Fiber::Coroutine<void>(MultiQueueWorkerContext)>;

  explicit MultiQueueRunner(uint32_t requestedWorkers = 1);
  ~MultiQueueRunner() = default;

  MultiQueueRunner(const MultiQueueRunner&) = delete;
  auto operator=(const MultiQueueRunner&) -> MultiQueueRunner& = delete;
  MultiQueueRunner(MultiQueueRunner&&) = delete;
  auto operator=(MultiQueueRunner&&) -> MultiQueueRunner& = delete;

  [[nodiscard]] auto WorkerCount() const noexcept -> uint32_t { return _WorkerCount; }

  // Runs N share-nothing worker loops and blocks until all workers complete.
  // Rethrows the first unhandled worker exception after gracefully stopping sibling workers.
  void Run(const WorkerTaskFactory& factory);

  // Thread-safe stop broadcast: posts Cancel::Trigger() onto each worker's own io_context thread.
  void RequestStopAll() noexcept;

private:
  struct WorkerSlot {
    boost::asio::io_context IoContext{1};
    std::unique_ptr<Cancel> StopSignal;
    std::atomic<bool> Ready{false};
  };

  uint32_t _WorkerCount = 1;
  std::atomic<bool> _StopRequested{false};
  std::mutex _SlotsMutex;
  std::vector<std::shared_ptr<WorkerSlot>> _Slots;
};

} // namespace gh
