#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "AdaptiveOverhead.hpp"
#include "FecConfig.hpp"
#include "Packet.hpp"

namespace gh {

struct FecMetricsSnapshot {
  uint64_t EncSourcePackets = 0;
  uint64_t EncRepairPackets = 0;
  uint64_t EncSmallPackets = 0;
  uint64_t EncControlPackets = 0;
  uint64_t BatchFlushesFull = 0;
  uint64_t BatchFlushesTimeout = 0;
  uint64_t DeadbandSuppressions = 0;
  uint64_t OverheadMaxHits = 0;
  uint64_t FeedbackStaleTimeouts = 0;

  uint64_t DecSourcePackets = 0;
  uint64_t DecSmallPackets = 0;
  uint64_t DecControlPackets = 0;
  uint64_t DecDuplicates = 0;
  uint64_t DecMissingWire = 0;
  uint64_t ReorderEarlyArrivals = 0;

  uint64_t RecoverAttempts = 0;
  uint64_t RecoverSuccessBatches = 0;
  uint64_t RecoverRestoredPackets = 0;
  uint64_t RecoverFailed = 0;
  uint64_t RecoverAbandoned = 0;
  uint64_t DecodeTimeoutCleanups = 0;

  float AppliedOverhead = 0.0F;
  float MeasuredWireLossRate = 0.0F;
  float MeasuredBurstLen = 1.0F;
  float PeerLossRate = 0.0F;
  float PeerBurstLen = 1.0F;
  uint64_t RttEwmaUs = 0;
  uint32_t ConsecutivePingLost = 0;
};

// Lock-free shared session state coupling a co-located FEC encoder and decoder pair.
// Carries raw pre-recovery wire loss feedback, RTT echo state, and structured metrics
// without external file I/O or platform-specific syscalls.
class FecSession final {
public:
  using TimePoint = std::chrono::steady_clock::time_point;

  explicit FecSession(FecConfig cfg = {}) : _Config(std::move(cfg)), _AppliedOverhead(_Config.Overhead) {}

  [[nodiscard]] auto GetConfig() const -> const FecConfig& { return _Config; }

  void PublishLocalLoss(float rawLossRate, float burstLen, bool notifyPeer) {
    _LatestWireLossRate.store(rawLossRate, std::memory_order_relaxed);
    _LatestWireBurstLen.store(burstLen, std::memory_order_relaxed);
    _LatestLossGen.fetch_add(1, std::memory_order_release);
    if (notifyPeer) {
      _PendingLossNotify.store(true, std::memory_order_release);
    }
  }

  void RecordPeerFeedbackByte(float lossRate, TimePoint now) {
    _PeerLossRate.store(lossRate, std::memory_order_relaxed);
    const auto nowNs = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    _LastPeerFeedbackNs.store(nowNs, std::memory_order_release);
    _HasPeerFeedback.store(true, std::memory_order_release);
  }

  void RecordPeerExtendedFeedback(float burstLen, uint8_t lossGen) {
    _PeerBurstLen.store(burstLen, std::memory_order_relaxed);
    _PeerLossGen.store(lossGen, std::memory_order_release);
  }

  void SetPeerFeedbackForTest(float lossRate, float burstLen, uint8_t lossGen, TimePoint now) {
    RecordPeerFeedbackByte(lossRate, now);
    RecordPeerExtendedFeedback(burstLen, lossGen);
  }

  void QueueFeedbackEcho(uint64_t pingTimestampUs) {
    _PendingEchoTimestampUs.store(pingTimestampUs, std::memory_order_relaxed);
    _HasPendingEcho.store(true, std::memory_order_release);
  }

  [[nodiscard]] auto ConsumePendingEcho(uint64_t& outEchoUs) -> bool {
    if (!_HasPendingEcho.exchange(false, std::memory_order_acq_rel)) {
      return false;
    }
    outEchoUs = _PendingEchoTimestampUs.load(std::memory_order_relaxed);
    return true;
  }

  [[nodiscard]] auto ConsumePendingLossNotify() -> bool {
    return _PendingLossNotify.exchange(false, std::memory_order_acq_rel);
  }

  void RecordPingSent(uint64_t sentTimestampUs) {
    if (_AwaitingPingReply.exchange(true, std::memory_order_acq_rel)) {
      _ConsecutivePingLost.fetch_add(1, std::memory_order_relaxed);
    }
    _LastPingSentUs.store(sentTimestampUs, std::memory_order_relaxed);
  }

  void RecordPingEchoReply(uint64_t echoTimestampUs, TimePoint now) {
    const auto nowUs =
        static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count());
    if (nowUs >= echoTimestampUs) {
      const uint64_t sampleUs = nowUs - echoTimestampUs;
      const uint64_t prevUs = _RttEwmaUs.load(std::memory_order_relaxed);
      const uint64_t nextUs = (prevUs == 0U) ? sampleUs : ((prevUs * 7U + sampleUs) / 8U);
      _RttEwmaUs.store(nextUs, std::memory_order_relaxed);
    }
    _AwaitingPingReply.store(false, std::memory_order_release);
    _ConsecutivePingLost.store(0, std::memory_order_relaxed);
  }

  [[nodiscard]] auto GetLocalLossRate() const -> float { return _LatestWireLossRate.load(std::memory_order_relaxed); }
  [[nodiscard]] auto GetLocalBurstLen() const -> float { return _LatestWireBurstLen.load(std::memory_order_relaxed); }
  [[nodiscard]] auto GetLocalLossGen() const -> uint8_t { return _LatestLossGen.load(std::memory_order_acquire); }

  [[nodiscard]] auto GetPeerLossRate() const -> float { return _PeerLossRate.load(std::memory_order_relaxed); }
  [[nodiscard]] auto GetPeerBurstLen() const -> float { return _PeerBurstLen.load(std::memory_order_relaxed); }
  [[nodiscard]] auto GetPeerLossGen() const -> uint8_t { return _PeerLossGen.load(std::memory_order_acquire); }
  [[nodiscard]] auto HasPeerFeedback() const -> bool { return _HasPeerFeedback.load(std::memory_order_acquire); }
  [[nodiscard]] auto GetLastPeerFeedbackTime() const -> TimePoint {
    const int64_t rawNs = _LastPeerFeedbackNs.load(std::memory_order_acquire);
    return TimePoint{std::chrono::duration_cast<TimePoint::duration>(std::chrono::nanoseconds(rawNs))};
  }
  [[nodiscard]] auto GetRttEwmaUs() const -> uint64_t { return _RttEwmaUs.load(std::memory_order_relaxed); }
  [[nodiscard]] auto GetConsecutivePingLost() const -> uint32_t {
    return _ConsecutivePingLost.load(std::memory_order_relaxed);
  }

  // Metrics recorders (lock-free relaxed atomics)
  void AddEncSource() { _EncSourcePackets.fetch_add(1, std::memory_order_relaxed); }
  void AddEncRepair(uint32_t count) { _EncRepairPackets.fetch_add(count, std::memory_order_relaxed); }
  void AddEncSmall() { _EncSmallPackets.fetch_add(1, std::memory_order_relaxed); }
  void AddEncControl() { _EncControlPackets.fetch_add(1, std::memory_order_relaxed); }
  void AddBatchFlushFull() { _BatchFlushesFull.fetch_add(1, std::memory_order_relaxed); }
  void AddBatchFlushTimeout() { _BatchFlushesTimeout.fetch_add(1, std::memory_order_relaxed); }
  void AddDeadbandSuppression() { _DeadbandSuppressions.fetch_add(1, std::memory_order_relaxed); }
  void AddOverheadMaxHit() { _OverheadMaxHits.fetch_add(1, std::memory_order_relaxed); }
  void AddFeedbackStaleTimeout() { _FeedbackStaleTimeouts.fetch_add(1, std::memory_order_relaxed); }
  void SetAppliedOverhead(float val) { _AppliedOverhead.store(val, std::memory_order_relaxed); }

  void AddDecSource() { _DecSourcePackets.fetch_add(1, std::memory_order_relaxed); }
  void AddDecSmall() { _DecSmallPackets.fetch_add(1, std::memory_order_relaxed); }
  void AddDecControl() { _DecControlPackets.fetch_add(1, std::memory_order_relaxed); }
  void AddDecDuplicate() { _DecDuplicates.fetch_add(1, std::memory_order_relaxed); }
  void AddDecMissingWire(uint32_t count = 1) { _DecMissingWire.fetch_add(count, std::memory_order_relaxed); }
  void AddReorderEarly() { _ReorderEarlyArrivals.fetch_add(1, std::memory_order_relaxed); }
  void AddRecoverAttempt() { _RecoverAttempts.fetch_add(1, std::memory_order_relaxed); }
  void AddRecoverSuccess(uint32_t restoredCount) {
    _RecoverSuccessBatches.fetch_add(1, std::memory_order_relaxed);
    _RecoverRestoredPackets.fetch_add(restoredCount, std::memory_order_relaxed);
  }
  void AddRecoverFailed() { _RecoverFailed.fetch_add(1, std::memory_order_relaxed); }
  void AddRecoverAbandoned() { _RecoverAbandoned.fetch_add(1, std::memory_order_relaxed); }
  void AddDecodeTimeoutCleanup() { _DecodeTimeoutCleanups.fetch_add(1, std::memory_order_relaxed); }

  [[nodiscard]] auto Snapshot() const -> FecMetricsSnapshot {
    return FecMetricsSnapshot{
        .EncSourcePackets = _EncSourcePackets.load(std::memory_order_relaxed),
        .EncRepairPackets = _EncRepairPackets.load(std::memory_order_relaxed),
        .EncSmallPackets = _EncSmallPackets.load(std::memory_order_relaxed),
        .EncControlPackets = _EncControlPackets.load(std::memory_order_relaxed),
        .BatchFlushesFull = _BatchFlushesFull.load(std::memory_order_relaxed),
        .BatchFlushesTimeout = _BatchFlushesTimeout.load(std::memory_order_relaxed),
        .DeadbandSuppressions = _DeadbandSuppressions.load(std::memory_order_relaxed),
        .OverheadMaxHits = _OverheadMaxHits.load(std::memory_order_relaxed),
        .FeedbackStaleTimeouts = _FeedbackStaleTimeouts.load(std::memory_order_relaxed),
        .DecSourcePackets = _DecSourcePackets.load(std::memory_order_relaxed),
        .DecSmallPackets = _DecSmallPackets.load(std::memory_order_relaxed),
        .DecControlPackets = _DecControlPackets.load(std::memory_order_relaxed),
        .DecDuplicates = _DecDuplicates.load(std::memory_order_relaxed),
        .DecMissingWire = _DecMissingWire.load(std::memory_order_relaxed),
        .ReorderEarlyArrivals = _ReorderEarlyArrivals.load(std::memory_order_relaxed),
        .RecoverAttempts = _RecoverAttempts.load(std::memory_order_relaxed),
        .RecoverSuccessBatches = _RecoverSuccessBatches.load(std::memory_order_relaxed),
        .RecoverRestoredPackets = _RecoverRestoredPackets.load(std::memory_order_relaxed),
        .RecoverFailed = _RecoverFailed.load(std::memory_order_relaxed),
        .RecoverAbandoned = _RecoverAbandoned.load(std::memory_order_relaxed),
        .DecodeTimeoutCleanups = _DecodeTimeoutCleanups.load(std::memory_order_relaxed),
        .AppliedOverhead = _AppliedOverhead.load(std::memory_order_relaxed),
        .MeasuredWireLossRate = _LatestWireLossRate.load(std::memory_order_relaxed),
        .MeasuredBurstLen = _LatestWireBurstLen.load(std::memory_order_relaxed),
        .PeerLossRate = _PeerLossRate.load(std::memory_order_relaxed),
        .PeerBurstLen = _PeerBurstLen.load(std::memory_order_relaxed),
        .RttEwmaUs = _RttEwmaUs.load(std::memory_order_relaxed),
        .ConsecutivePingLost = _ConsecutivePingLost.load(std::memory_order_relaxed),
    };
  }

private:
  FecConfig _Config;

  std::atomic<uint64_t> _PendingEchoTimestampUs{0};
  std::atomic<bool> _HasPendingEcho{false};
  std::atomic<bool> _PendingLossNotify{false};
  std::atomic<uint64_t> _RttEwmaUs{0};
  std::atomic<uint64_t> _LastPingSentUs{0};
  std::atomic<bool> _AwaitingPingReply{false};
  std::atomic<uint32_t> _ConsecutivePingLost{0};

  std::atomic<float> _LatestWireLossRate{0.0F};
  std::atomic<float> _LatestWireBurstLen{1.0F};
  std::atomic<uint8_t> _LatestLossGen{0};

  std::atomic<float> _PeerLossRate{0.0F};
  std::atomic<float> _PeerBurstLen{1.0F};
  std::atomic<uint8_t> _PeerLossGen{0};
  std::atomic<bool> _HasPeerFeedback{false};
  std::atomic<int64_t> _LastPeerFeedbackNs{0};

  std::atomic<uint64_t> _EncSourcePackets{0};
  std::atomic<uint64_t> _EncRepairPackets{0};
  std::atomic<uint64_t> _EncSmallPackets{0};
  std::atomic<uint64_t> _EncControlPackets{0};
  std::atomic<uint64_t> _BatchFlushesFull{0};
  std::atomic<uint64_t> _BatchFlushesTimeout{0};
  std::atomic<uint64_t> _DeadbandSuppressions{0};
  std::atomic<uint64_t> _OverheadMaxHits{0};
  std::atomic<uint64_t> _FeedbackStaleTimeouts{0};
  std::atomic<float> _AppliedOverhead{0.0F};

  std::atomic<uint64_t> _DecSourcePackets{0};
  std::atomic<uint64_t> _DecSmallPackets{0};
  std::atomic<uint64_t> _DecControlPackets{0};
  std::atomic<uint64_t> _DecDuplicates{0};
  std::atomic<uint64_t> _DecMissingWire{0};
  std::atomic<uint64_t> _ReorderEarlyArrivals{0};
  std::atomic<uint64_t> _RecoverAttempts{0};
  std::atomic<uint64_t> _RecoverSuccessBatches{0};
  std::atomic<uint64_t> _RecoverRestoredPackets{0};
  std::atomic<uint64_t> _RecoverFailed{0};
  std::atomic<uint64_t> _RecoverAbandoned{0};
  std::atomic<uint64_t> _DecodeTimeoutCleanups{0};
};

// Pluggable FEC codec interface (symmetric OnPacket + Tick contract for encoder and decoder).
class FecCodec {
public:
  using TimePoint = std::chrono::steady_clock::time_point;

  FecCodec() = default;
  virtual ~FecCodec() = default;
  FecCodec(const FecCodec&) = default;
  auto operator=(const FecCodec&) -> FecCodec& = default;
  FecCodec(FecCodec&&) = default;
  auto operator=(FecCodec&&) -> FecCodec& = default;
  [[nodiscard]] virtual auto Name() const -> std::string = 0;

  virtual void OnPacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now = std::chrono::steady_clock::now()) = 0;
  virtual void Tick(std::vector<Packet>& out, TimePoint now = std::chrono::steady_clock::now()) = 0;
  [[nodiscard]] virtual auto MaxBatch() const -> std::size_t = 0;

  [[nodiscard]] static auto Create(const FecConfig& cfg, bool isEncoder, std::shared_ptr<FecSession> session = nullptr,
                                   std::optional<std::reference_wrapper<AdaptiveOverhead>> overheadCtrl = std::nullopt)
      -> std::unique_ptr<FecCodec>;
};

} // namespace gh
