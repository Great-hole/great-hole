#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "AdaptiveOverhead.hpp"
#include "FecCodec.hpp"
#include "FecConfig.hpp"

namespace gh {

// Cauchy GF(256) systematic Reed-Solomon FEC codec.
//
// Preserves key datapath invariants:
// 1. Zero-latency systematic source emission + adaptive-paced repair/small-packet queues.
// 2. Raw pre-recovery 256-bit sliding wire loss & burst tracker (32-shard reorder grace).
// 3. Finite-block-length Binomial + Gilbert burst repair sizing with asymmetric 2 Hz decay & deadband.
// 4. 1..8 lane block interleaving with startup stagger + bounded reorder holdback.
// 5. 4096-slot source/repair rings, repair buffer pool, 512-entry small-packet dedup, and peer-restart resync.
class RsCodec final : public FecCodec {
public:
  RsCodec(FecConfig cfg, bool isEncoder, std::shared_ptr<FecSession> session = nullptr,
          std::optional<std::reference_wrapper<AdaptiveOverhead>> overheadCtrl = std::nullopt);
  ~RsCodec() override = default;

  RsCodec(const RsCodec&) = delete;
  auto operator=(const RsCodec&) -> RsCodec& = delete;
  RsCodec(RsCodec&&) = delete;
  auto operator=(RsCodec&&) -> RsCodec& = delete;

  [[nodiscard]] auto Name() const -> std::string override { return "rs"; }
  void OnPacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now = std::chrono::steady_clock::now()) override;
  void Tick(std::vector<Packet>& out, TimePoint now = std::chrono::steady_clock::now()) override;
  [[nodiscard]] auto MaxBatch() const -> std::size_t override { return _Cfg.MaxBatch; }

  [[nodiscard]] static auto MaxSymbolSize(const FecConfig& cfg) -> uint32_t;

private:
  static constexpr uint32_t kSeqMask = 0xFFFFFFU;
  static constexpr uint32_t kSmallSeqMask = 0xFFFFFU;
  static constexpr uint32_t kRsSrcSlots = 4096U;
  static constexpr uint32_t kRsRepairSlots = 4096U;
  static constexpr uint8_t kMaxInterleave = 8U;
  static constexpr uint32_t kMaxHoldSpan = 1024U;
  static constexpr std::size_t kMaxRepairPool = 256U;
  static constexpr std::size_t kMaxPendingRepairs = 512U;
  static constexpr std::size_t kMaxPendingSmall = 256U;
  static constexpr uint32_t kHardMaxSymbolSize = 2048U;

  static constexpr uint32_t kWireWin = 256U;
  static constexpr uint32_t kWireGrace = 32U;
  static constexpr uint32_t kSmallWin = 512U;

  struct InterleaveLane {
    std::vector<Packet> Batch;
    uint32_t StartSeq = 0;
    uint32_t TargetBatch = 0;
    TimePoint StartTime{};
    bool Active = false;
  };

  struct RsSrcSlot {
    uint32_t Seq = 0;
    bool Valid = false;
    bool Recovered = false;
    bool Delivered = false;
    TimePoint ArrivedAt{};
    std::vector<uint8_t> Payload; // Raw L3 payload bytes (capacity reused)
  };

  struct RsRepairSlot {
    uint32_t Bid = 0;
    uint8_t SrcCount = 0;
    uint8_t Stride = 1;
    uint16_t SymSize = 0;
    bool Valid = false;
    bool Completed = false;
    TimePoint Time{};
    std::vector<uint8_t> Data; // repairIdx * SymSize slots, recycled via _RepairBufPool
    std::array<uint8_t, 32> Mask{};
    std::array<uint8_t, 32> LastFailMask{};
    uint32_t LastFailMissing = 0;
  };

  struct QueuedPacket {
    Packet Pkt;
    TimePoint Enqueued{};
  };

  FecConfig _Cfg;
  bool _IsEncoder = false;
  std::shared_ptr<FecSession> _Session;
  std::unique_ptr<AdaptiveOverhead> _OwnedOverheadCtrl;
  std::optional<std::reference_wrapper<AdaptiveOverhead>> _OverheadCtrl;

  // ---- Encoder state ----
  uint32_t _RsSeq = 0;
  uint32_t _SmallSeq = 0;
  std::array<InterleaveLane, kMaxInterleave> _Lanes{};
  uint8_t _InterleaveStride = 1;
  uint8_t _InterleaveCursor = 0;

  std::optional<TimePoint> _LastOverheadUpdate;
  uint8_t _LastPeerLossGen = 0;
  float _LastFedPeerLoss = -1.0F;
  float _LastAppliedOverhead = 0.0F;

  std::deque<QueuedPacket> _PendingRepairs;
  std::optional<TimePoint> _LastRepairSend;
  std::deque<QueuedPacket> _PendingSmall;
  std::optional<TimePoint> _LastSmallSend;

  std::optional<TimePoint> _LastOutboundTime;
  std::optional<TimePoint> _LastControlNotifyTime;
  std::optional<TimePoint> _LastPingTime;
  std::optional<TimePoint> _LastStaleCheckTime;

  std::vector<std::vector<uint8_t>> _EncSrcBuf;
  std::vector<std::vector<uint8_t>> _EncRepBuf;

  // ---- Decoder state ----
  std::array<RsSrcSlot, kRsSrcSlots> _RsSrcs{};
  std::array<RsRepairSlot, kRsRepairSlots> _RsRepairs{};
  std::vector<uint32_t> _ActiveRepairSlots;
  std::vector<std::vector<uint8_t>> _RepairBufPool;
  std::optional<TimePoint> _LastCleanupTick;

  bool _DeliverInit = false;
  uint32_t _NextDeliverSeq = 0;
  uint32_t _HoldMaxSeq = 0;
  bool _GapActive = false;
  TimePoint _GapStartTime{};

  std::array<uint64_t, 4> _WireRxBits{};
  uint32_t _WireMaxSeq = 0;
  uint32_t _WireEvalSeq = 0;
  bool _WireInit = false;
  TimePoint _WireLastAdvance{};
  uint32_t _BackwardCandMaxSeq = 0;
  uint32_t _BackwardCandCount = 0;
  std::optional<TimePoint> _LastLossUpdate;
  uint32_t _WinTotal = 0;
  uint32_t _WinLost = 0;
  uint32_t _CurBurst = 0;
  uint32_t _WinBurstSum = 0;
  uint32_t _WinBurstCount = 0;
  uint32_t _WinMaxBurst = 0;

  uint32_t _SmallMaxSeq = 0;
  std::array<uint64_t, kSmallWin / 64U> _SmallSeenBits{};
  std::array<uint64_t, kSmallWin / 64U> _SmallCopy0Bits{};
  bool _SmallInit = false;
  std::optional<TimePoint> _SmallLastTime;
  uint32_t _SmallWinTotal = 0;
  uint32_t _SmallWinLost = 0;

  [[nodiscard]] static auto SeqDiff24(uint32_t lhs, uint32_t rhs) -> int32_t {
    auto diff = static_cast<int32_t>((lhs - rhs) & kSeqMask);
    if (diff >= 0x800000) {
      diff -= 0x1000000;
    }
    return diff;
  }

  [[nodiscard]] static auto SeqDiff20(uint32_t lhs, uint32_t rhs) -> int32_t {
    auto diff = static_cast<int32_t>((lhs - rhs) & kSmallSeqMask);
    if (diff >= 0x80000) {
      diff -= 0x100000;
    }
    return diff;
  }

  [[nodiscard]] auto GetWireBit(uint32_t seq) const -> bool {
    const uint32_t idx = seq & (kWireWin - 1U);
    return (_WireRxBits.at(idx >> 6U) & (uint64_t{1} << (idx & 63U))) != 0U;
  }
  void SetWireBit(uint32_t seq) {
    const uint32_t idx = seq & (kWireWin - 1U);
    _WireRxBits.at(idx >> 6U) |= (uint64_t{1} << (idx & 63U));
  }
  void ClearWireBit(uint32_t seq) {
    const uint32_t idx = seq & (kWireWin - 1U);
    _WireRxBits.at(idx >> 6U) &= ~(uint64_t{1} << (idx & 63U));
  }

  [[nodiscard]] auto GetSmallSeen(uint32_t sseq) const -> bool {
    const uint32_t idx = sseq & (kSmallWin - 1U);
    return (_SmallSeenBits.at(idx >> 6U) & (uint64_t{1} << (idx & 63U))) != 0U;
  }
  void SetSmallSeen(uint32_t sseq) {
    const uint32_t idx = sseq & (kSmallWin - 1U);
    _SmallSeenBits.at(idx >> 6U) |= (uint64_t{1} << (idx & 63U));
  }
  [[nodiscard]] auto GetSmallCopy0(uint32_t sseq) const -> bool {
    const uint32_t idx = sseq & (kSmallWin - 1U);
    return (_SmallCopy0Bits.at(idx >> 6U) & (uint64_t{1} << (idx & 63U))) != 0U;
  }
  void SetSmallCopy0(uint32_t sseq) {
    const uint32_t idx = sseq & (kSmallWin - 1U);
    _SmallCopy0Bits.at(idx >> 6U) |= (uint64_t{1} << (idx & 63U));
  }
  void ClearSmallSlot(uint32_t sseq) {
    const uint32_t idx = sseq & (kSmallWin - 1U);
    const uint64_t mask = ~(uint64_t{1} << (idx & 63U));
    _SmallSeenBits.at(idx >> 6U) &= mask;
    _SmallCopy0Bits.at(idx >> 6U) &= mask;
  }

  [[nodiscard]] auto CurrentFeedbackByte() const -> uint8_t;
  [[nodiscard]] auto EffectiveDecodeTimeoutMs() const -> uint32_t;

  void MaybeUpdateOverheadCtrl(TimePoint now);
  void EmitControlFrames(TimePoint now, std::vector<Packet>& out);
  static void DrainPacedQueue(std::deque<QueuedPacket>& queue, std::optional<TimePoint>& lastSend,
                              int64_t baseIntervalUs, uint32_t maxAgeMs, TimePoint now, std::vector<Packet>& out);

  void RecordWireSource(uint32_t seq, TimePoint now);
  void FinalizeWireSeq(uint32_t seq);
  void FlushIdleWireTracker(TimePoint now);
  void UpdateLossRate(TimePoint now);

  void ReleaseRepairSlot(uint32_t slotIdx);
  void TrackActiveSlot(uint32_t slotIdx);
  void UntrackActiveSlot(uint32_t slotIdx);

  void ResetLaneStagger(uint8_t startLane);
  static void EmitSlotPayload(RsSrcSlot& slot, std::vector<Packet>& out);
  void FlushReorderBuffer(TimePoint now, std::vector<Packet>& out);

  void EncodePacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now);
  void SendRsRepair(const std::vector<Packet>& batch, uint32_t batchStartSeq, uint8_t stride, TimePoint now);
  void DecodePacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now);
  void CleanupStaleBatches(TimePoint now, std::vector<Packet>& out);
  void RsTryRecover(uint32_t bid, uint32_t srcCount, uint8_t stride, TimePoint now, std::vector<Packet>& out);
};

} // namespace gh
