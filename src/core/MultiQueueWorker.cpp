#include "MultiQueueWorker.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <format>
#include <memory>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"

namespace gh {

namespace {

constexpr uint32_t kMaxMultiQueueWorkers = 64;
constexpr std::size_t kMqSha256BlockSize = 64;
constexpr std::size_t kMqSha256DigestSize = 32;

constexpr std::array<uint32_t, 64> kMqSha256RoundConstants = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

class CompactSha256 final {
public:
  void Update(std::span<const uint8_t> input) noexcept {
    _TotalBits += static_cast<uint64_t>(input.size()) * 8ULL;
    std::size_t pos = 0;
    if (_BufLen > 0U) {
      const std::size_t take = std::min(kMqSha256BlockSize - _BufLen, input.size());
      std::ranges::copy(input.first(take), std::span<uint8_t>(_Buffer).subspan(_BufLen).begin());
      _BufLen += take;
      pos += take;
      if (_BufLen == kMqSha256BlockSize) {
        Transform(_Buffer);
        _BufLen = 0;
      }
    }
    while (pos + kMqSha256BlockSize <= input.size()) {
      Transform(input.subspan(pos, kMqSha256BlockSize));
      pos += kMqSha256BlockSize;
    }
    if (pos < input.size()) {
      const auto tail = input.subspan(pos);
      std::ranges::copy(tail, _Buffer.begin());
      _BufLen = tail.size();
    }
  }

  [[nodiscard]] auto Finalize() noexcept -> std::array<uint8_t, kMqSha256DigestSize> {
    _Buffer.at(_BufLen++) = 0x80U;
    if (_BufLen > 56U) {
      while (_BufLen < kMqSha256BlockSize) {
        _Buffer.at(_BufLen++) = 0U;
      }
      Transform(_Buffer);
      _BufLen = 0;
    }
    while (_BufLen < 56U) {
      _Buffer.at(_BufLen++) = 0U;
    }
    for (std::size_t idx = 0; idx < 8U; ++idx) {
      const auto shift = static_cast<uint32_t>((7U - idx) * 8U);
      _Buffer.at(56U + idx) = static_cast<uint8_t>((_TotalBits >> shift) & 0xFFULL);
    }
    Transform(_Buffer);

    std::array<uint8_t, kMqSha256DigestSize> out{};
    for (std::size_t idx = 0; idx < 8U; ++idx) {
      const uint32_t word = _State.at(idx);
      out.at(idx * 4U) = static_cast<uint8_t>((word >> 24U) & 0xFFU);
      out.at((idx * 4U) + 1U) = static_cast<uint8_t>((word >> 16U) & 0xFFU);
      out.at((idx * 4U) + 2U) = static_cast<uint8_t>((word >> 8U) & 0xFFU);
      out.at((idx * 4U) + 3U) = static_cast<uint8_t>(word & 0xFFU);
    }
    return out;
  }

private:
  void Transform(std::span<const uint8_t> block) noexcept {
    std::array<uint32_t, 64> words{};
    for (std::size_t idx = 0; idx < 16U; ++idx) {
      const std::size_t base = idx * 4U;
      words.at(idx) = (static_cast<uint32_t>(block[base]) << 24U) | (static_cast<uint32_t>(block[base + 1U]) << 16U) |
                      (static_cast<uint32_t>(block[base + 2U]) << 8U) | static_cast<uint32_t>(block[base + 3U]);
    }
    for (std::size_t idx = 16U; idx < 64U; ++idx) {
      const uint32_t prev15 = words.at(idx - 15U);
      const uint32_t prev2 = words.at(idx - 2U);
      const uint32_t sig0 = std::rotr(prev15, 7) ^ std::rotr(prev15, 18) ^ (prev15 >> 3U);
      const uint32_t sig1 = std::rotr(prev2, 17) ^ std::rotr(prev2, 19) ^ (prev2 >> 10U);
      words.at(idx) = words.at(idx - 16U) + sig0 + words.at(idx - 7U) + sig1;
    }

    uint32_t regA = _State.at(0);
    uint32_t regB = _State.at(1);
    uint32_t regC = _State.at(2);
    uint32_t regD = _State.at(3);
    uint32_t regE = _State.at(4);
    uint32_t regF = _State.at(5);
    uint32_t regG = _State.at(6);
    uint32_t regH = _State.at(7);

    for (std::size_t idx = 0; idx < 64U; ++idx) {
      const uint32_t sum1 = std::rotr(regE, 6) ^ std::rotr(regE, 11) ^ std::rotr(regE, 25);
      const uint32_t choose = (regE & regF) ^ ((~regE) & regG);
      const uint32_t temp1 = regH + sum1 + choose + kMqSha256RoundConstants.at(idx) + words.at(idx);
      const uint32_t sum0 = std::rotr(regA, 2) ^ std::rotr(regA, 13) ^ std::rotr(regA, 22);
      const uint32_t maj = (regA & regB) ^ (regA & regC) ^ (regB & regC);
      const uint32_t temp2 = sum0 + maj;

      regH = regG;
      regG = regF;
      regF = regE;
      regE = regD + temp1;
      regD = regC;
      regC = regB;
      regB = regA;
      regA = temp1 + temp2;
    }

    _State.at(0) += regA;
    _State.at(1) += regB;
    _State.at(2) += regC;
    _State.at(3) += regD;
    _State.at(4) += regE;
    _State.at(5) += regF;
    _State.at(6) += regG;
    _State.at(7) += regH;
  }

  std::array<uint32_t, 8> _State = {
      0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
  };
  std::array<uint8_t, kMqSha256BlockSize> _Buffer{};
  std::size_t _BufLen = 0;
  uint64_t _TotalBits = 0;
};

[[nodiscard]] auto CompactHmacSha256(std::span<const uint8_t> key, std::span<const uint8_t> msg)
    -> std::array<uint8_t, kMqSha256DigestSize> {
  std::array<uint8_t, kMqSha256BlockSize> keyBlock{};
  if (key.size() > kMqSha256BlockSize) {
    CompactSha256 hashKey;
    hashKey.Update(key);
    const auto digest = hashKey.Finalize();
    std::ranges::copy(digest, keyBlock.begin());
  } else {
    std::ranges::copy(key, keyBlock.begin());
  }

  std::array<uint8_t, kMqSha256BlockSize> ipad{};
  std::array<uint8_t, kMqSha256BlockSize> opad{};
  for (std::size_t idx = 0; idx < kMqSha256BlockSize; ++idx) {
    ipad.at(idx) = static_cast<uint8_t>(keyBlock.at(idx) ^ 0x36U);
    opad.at(idx) = static_cast<uint8_t>(keyBlock.at(idx) ^ 0x5CU);
  }

  CompactSha256 inner;
  inner.Update(ipad);
  inner.Update(msg);
  const auto innerDigest = inner.Finalize();

  CompactSha256 outer;
  outer.Update(opad);
  outer.Update(innerDigest);
  return outer.Finalize();
}

} // namespace

auto ResolveMultiQueueWorkerCount(uint32_t requestedWorkers) noexcept -> uint32_t {
  if (requestedWorkers == 0U) {
    const unsigned int hwThreads = std::thread::hardware_concurrency();
    return std::clamp<uint32_t>(hwThreads == 0U ? 1U : hwThreads, 1U, kMaxMultiQueueWorkers);
  }
  return std::clamp<uint32_t>(requestedWorkers, 1U, kMaxMultiQueueWorkers);
}

auto DeriveWorkerSubkey(std::span<const uint8_t> masterKey, uint32_t workerId, std::size_t outLen)
    -> std::vector<uint8_t> {
  if (masterKey.empty()) {
    throw std::invalid_argument("DeriveWorkerSubkey: masterKey must not be empty");
  }
  if (outLen == 0U || outLen > 1024U) {
    throw std::invalid_argument("DeriveWorkerSubkey: outLen must be in [1, 1024]");
  }

  static constexpr std::string_view kDomain = "GH-MQ-WORKER-SUBKEY-v1";
  std::vector<uint8_t> result(outLen);
  std::size_t generated = 0;
  uint32_t blockCounter = 1;

  while (generated < outLen) {
    std::array<uint8_t, kDomain.size() + 8U> info{};
    for (std::size_t idx = 0; idx < kDomain.size(); ++idx) {
      info.at(idx) = static_cast<uint8_t>(kDomain[idx]);
    }
    const std::size_t off = kDomain.size();
    info.at(off) = static_cast<uint8_t>((workerId >> 24U) & 0xFFU);
    info.at(off + 1U) = static_cast<uint8_t>((workerId >> 16U) & 0xFFU);
    info.at(off + 2U) = static_cast<uint8_t>((workerId >> 8U) & 0xFFU);
    info.at(off + 3U) = static_cast<uint8_t>(workerId & 0xFFU);
    info.at(off + 4U) = static_cast<uint8_t>((blockCounter >> 24U) & 0xFFU);
    info.at(off + 5U) = static_cast<uint8_t>((blockCounter >> 16U) & 0xFFU);
    info.at(off + 6U) = static_cast<uint8_t>((blockCounter >> 8U) & 0xFFU);
    info.at(off + 7U) = static_cast<uint8_t>(blockCounter & 0xFFU);

    const auto digest = CompactHmacSha256(masterKey, info);
    const std::size_t take = std::min<std::size_t>(kMqSha256DigestSize, outLen - generated);
    std::ranges::copy(std::span<const uint8_t>(digest).first(take),
                      std::span<uint8_t>(result).subspan(generated, take).begin());
    generated += take;
    ++blockCounter;
  }
  return result;
}

MultiQueueRunner::MultiQueueRunner(uint32_t requestedWorkers)
    : _WorkerCount(ResolveMultiQueueWorkerCount(requestedWorkers)) {}

void MultiQueueRunner::RequestStopAll() noexcept {
  _StopRequested.store(true, std::memory_order_release);
  try {
    std::vector<std::shared_ptr<WorkerSlot>> snapshot;
    {
      const std::scoped_lock lock(_SlotsMutex);
      snapshot = _Slots;
    }
    for (const auto& slot : snapshot) {
      if (slot) {
        boost::asio::post(slot->IoContext, [slot]() {
          if (slot->Ready.load(std::memory_order_acquire) && slot->StopSignal) {
            slot->StopSignal->Trigger();
          }
        });
      }
    }
  } catch (...) {
  }
}

void MultiQueueRunner::Run(const WorkerTaskFactory& factory) {
  if (!factory) {
    throw std::invalid_argument("MultiQueueRunner::Run: factory must not be empty");
  }

  if (_StopRequested.load(std::memory_order_acquire)) {
    return;
  }
  {
    const std::scoped_lock lock(_SlotsMutex);
    _Slots.clear();
    _Slots.reserve(_WorkerCount);
    for (uint32_t idx = 0; idx < _WorkerCount; ++idx) {
      _Slots.push_back(std::make_shared<WorkerSlot>());
    }
  }

  std::mutex errMutex;
  std::exception_ptr firstException;

  auto runSingleWorker = [&](uint32_t idx) {
    const uint32_t workerId = idx + 1U;
    std::shared_ptr<WorkerSlot> slot;
    {
      const std::scoped_lock lock(_SlotsMutex);
      slot = _Slots.at(idx);
    }

    try {
      auto workGuard = boost::asio::make_work_guard(slot->IoContext);
      Omni::Fiber::AsioExecutor executor(slot->IoContext.get_executor());
      Omni::Fiber::Manager manager(executor);

      manager.SpawnRoot(std::format("mq_worker_{}", workerId), [&]() -> Omni::Fiber::Coroutine<void> {
        struct WorkGuardRelease final {
          decltype(workGuard)& Guard;
          explicit WorkGuardRelease(decltype(workGuard)& guard) noexcept : Guard(guard) {}
          ~WorkGuardRelease() { Guard.reset(); }
          WorkGuardRelease(const WorkGuardRelease&) = delete;
          auto operator=(const WorkGuardRelease&) -> WorkGuardRelease& = delete;
          WorkGuardRelease(WorkGuardRelease&&) = delete;
          auto operator=(WorkGuardRelease&&) -> WorkGuardRelease& = delete;
        };
        const WorkGuardRelease releaseGuard(workGuard);

        slot->StopSignal = std::make_unique<Cancel>();
        slot->Ready.store(true, std::memory_order_release);
        if (_StopRequested.load(std::memory_order_acquire)) {
          slot->StopSignal->Trigger();
        }

        auto& rootFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
        co_await factory(MultiQueueWorkerContext{
            .Executor = slot->IoContext.get_executor(),
            .StopApplication = *slot->StopSignal,
            .WorkerId = workerId,
            .WorkerCount = _WorkerCount,
        });
        co_await rootFiber.WaitAll();
        slot->Ready.store(false, std::memory_order_release);
        slot->StopSignal.reset();
      });

      slot->IoContext.run();
    } catch (...) {
      {
        const std::scoped_lock lock(errMutex);
        if (!firstException) {
          firstException = std::current_exception();
        }
      }
      RequestStopAll();
    }
  };

  if (_WorkerCount == 1U) {
    runSingleWorker(0U);
  } else {
    std::vector<std::thread> threads;
    threads.reserve(_WorkerCount);
    for (uint32_t idx = 0; idx < _WorkerCount; ++idx) {
      threads.emplace_back([&runSingleWorker, idx]() { runSingleWorker(idx); });
    }
    for (auto& workerThread : threads) {
      if (workerThread.joinable()) {
        workerThread.join();
      }
    }
  }

  {
    const std::scoped_lock lock(_SlotsMutex);
    _Slots.clear();
  }

  if (firstException) {
    std::rethrow_exception(firstException);
  }
}

} // namespace gh
