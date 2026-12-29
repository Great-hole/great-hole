#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <utility>

#include "FecConfig.hpp"

namespace gh {

class PacketOperatorNode;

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

// Single-threaded cooperative shared session state coupling a co-located FEC encoder
// and decoder pair running on the same OS thread without preemption.
class FecSession final {
public:
  using TimePoint = std::chrono::steady_clock::time_point;

  explicit FecSession(FecConfig cfg = {});

  [[nodiscard]] auto GetConfig() const -> const FecConfig& { return _Config; }

  void SetEncoderNode(std::weak_ptr<PacketOperatorNode> node) { _EncoderNode = std::move(node); }

  void PublishLocalLoss(float rawLossRate, float burstLen, bool notifyPeer);
  void RecordPeerFeedbackByte(float lossRate, TimePoint now);
  void RecordPeerExtendedFeedback(float burstLen, uint8_t lossGen);
  void SetPeerFeedbackForTest(float lossRate, float burstLen, uint8_t lossGen, TimePoint now);

  void QueueFeedbackEcho(uint64_t pingTimestampUs);
  [[nodiscard]] auto HasPendingEcho() const -> bool { return _HasPendingEcho; }
  [[nodiscard]] auto HasPendingLossNotify() const -> bool { return _PendingLossNotify; }
  [[nodiscard]] auto ConsumePendingEcho(uint64_t& outEchoUs) -> bool;
  [[nodiscard]] auto ConsumePendingLossNotify() -> bool;

  void RecordPingSent(uint64_t sentTimestampUs);
  void RecordPingEchoReply(uint64_t echoTimestampUs, TimePoint now);

  [[nodiscard]] auto GetLocalLossRate() const -> float { return _Metrics.MeasuredWireLossRate; }
  [[nodiscard]] auto GetLocalBurstLen() const -> float { return _Metrics.MeasuredBurstLen; }
  [[nodiscard]] auto GetLocalLossGen() const -> uint8_t { return _LatestLossGen; }

  [[nodiscard]] auto GetPeerLossRate() const -> float { return _Metrics.PeerLossRate; }
  [[nodiscard]] auto GetPeerBurstLen() const -> float { return _Metrics.PeerBurstLen; }
  [[nodiscard]] auto GetPeerLossGen() const -> uint8_t { return _PeerLossGen; }
  [[nodiscard]] auto HasPeerFeedback() const -> bool { return _HasPeerFeedback; }
  [[nodiscard]] auto GetLastPeerFeedbackTime() const -> TimePoint { return _LastPeerFeedbackTime; }
  [[nodiscard]] auto GetRttEwmaUs() const -> uint64_t { return _Metrics.RttEwmaUs; }
  [[nodiscard]] auto GetConsecutivePingLost() const -> uint32_t { return _Metrics.ConsecutivePingLost; }
  [[nodiscard]] auto EffectiveDecodeTimeoutMs() const -> uint32_t;

  void AddEncSource() { ++_Metrics.EncSourcePackets; }
  void AddEncRepair(uint32_t count) { _Metrics.EncRepairPackets += count; }
  void AddEncSmall() { ++_Metrics.EncSmallPackets; }
  void AddEncControl() { ++_Metrics.EncControlPackets; }
  void AddBatchFlushFull() { ++_Metrics.BatchFlushesFull; }
  void AddBatchFlushTimeout() { ++_Metrics.BatchFlushesTimeout; }
  void AddDeadbandSuppression() { ++_Metrics.DeadbandSuppressions; }
  void AddOverheadMaxHit() { ++_Metrics.OverheadMaxHits; }
  void AddFeedbackStaleTimeout() { ++_Metrics.FeedbackStaleTimeouts; }
  void SetAppliedOverhead(float val) { _Metrics.AppliedOverhead = val; }

  void AddDecSource() { ++_Metrics.DecSourcePackets; }
  void AddDecSmall() { ++_Metrics.DecSmallPackets; }
  void AddDecControl() { ++_Metrics.DecControlPackets; }
  void AddDecDuplicate() { ++_Metrics.DecDuplicates; }
  void AddDecMissingWire(uint32_t count = 1) { _Metrics.DecMissingWire += count; }
  void AddReorderEarly() { ++_Metrics.ReorderEarlyArrivals; }
  void AddRecoverAttempt() { ++_Metrics.RecoverAttempts; }
  void AddRecoverSuccess(uint32_t restoredCount) {
    ++_Metrics.RecoverSuccessBatches;
    _Metrics.RecoverRestoredPackets += restoredCount;
  }
  void AddRecoverFailed() { ++_Metrics.RecoverFailed; }
  void AddRecoverAbandoned() { ++_Metrics.RecoverAbandoned; }
  void AddDecodeTimeoutCleanup() { ++_Metrics.DecodeTimeoutCleanups; }

  [[nodiscard]] auto Snapshot() const -> FecMetricsSnapshot { return _Metrics; }

private:
  void WakeEncoder();

  FecConfig _Config;
  std::weak_ptr<PacketOperatorNode> _EncoderNode;

  uint64_t _PendingEchoTimestampUs = 0;
  bool _HasPendingEcho = false;
  bool _PendingLossNotify = false;
  uint64_t _LastPingSentUs = 0;
  bool _AwaitingPingReply = false;

  uint8_t _LatestLossGen = 0;
  uint8_t _PeerLossGen = 0;
  bool _HasPeerFeedback = false;
  TimePoint _LastPeerFeedbackTime{};

  FecMetricsSnapshot _Metrics{};
};

} // namespace gh
