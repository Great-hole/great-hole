#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <gsl/pointers>

#include "FecConfig.hpp"
#include "FecSession.hpp"
#include "Packet.hpp"
#include "PacketOperator.hpp"

namespace gh {

// Cauchy GF(256) systematic Reed-Solomon FEC decoder implementing PacketOperator.
// Consumes PING/FEEDBACK control frames silently, tracks raw pre-recovery wire loss,
// delivers direct/recovered inner L3 packets, and manages reorder holdback and stale
// batch cleanup on OnTimer().
class RsDecoder final : public PacketOperator {
public:
  explicit RsDecoder(gsl::not_null<std::shared_ptr<FecSession>> session);
  ~RsDecoder() override = default;

  RsDecoder(const RsDecoder&) = delete;
  auto operator=(const RsDecoder&) -> RsDecoder& = delete;
  RsDecoder(RsDecoder&&) = delete;
  auto operator=(RsDecoder&&) -> RsDecoder& = delete;

  [[nodiscard]] auto Name() const -> std::string { return "rs-decoder"; }
  [[nodiscard]] auto OnPacket(Packet packet, TimePoint now) -> Output override;
  [[nodiscard]] auto OnTimer(TimePoint now) -> Output override;
  [[nodiscard]] auto GetSession() const -> gsl::not_null<std::shared_ptr<FecSession>> { return _Session; }

  [[nodiscard]] static auto MaxSymbolSize(const FecConfig& cfg) -> uint32_t { return ComputeMaxSymbolSize(cfg); }

private:
  static constexpr uint32_t kSeqMask = 0xFFFFFFU;
  static constexpr uint32_t kSmallSeqMask = 0xFFFFFU;
  static constexpr uint32_t kRsSrcSlots = 4096U;
  static constexpr uint32_t kRsRepairSlots = 4096U;
  static constexpr uint8_t kMaxInterleave = 8U;
  static constexpr uint32_t kMaxHoldSpan = 1024U;
  static constexpr std::size_t kMaxRepairPool = 256U;
  static constexpr uint32_t kWireWin = 256U;
  static constexpr uint32_t kWireGrace = 32U;
  static constexpr uint32_t kSmallWin = 512U;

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

  gsl::not_null<std::shared_ptr<FecSession>> _Session;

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

  [[nodiscard]] auto Config() const -> const FecConfig& { return _Session->GetConfig(); }
  [[nodiscard]] auto ComputeNextDeadline(TimePoint now) const -> std::optional<TimePoint>;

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

  void RecordWireSource(uint32_t seq, TimePoint now);
  void FinalizeWireSeq(uint32_t seq);
  void FlushIdleWireTracker(TimePoint now);
  void UpdateLossRate(TimePoint now);

  void ReleaseRepairSlot(uint32_t slotIdx);
  void TrackActiveSlot(uint32_t slotIdx);
  void UntrackActiveSlot(uint32_t slotIdx);

  static void EmitSlotPayload(RsSrcSlot& slot, std::vector<Packet>& out);
  void FlushReorderBuffer(TimePoint now, std::vector<Packet>& out);
  void DecodePacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now);
  void CleanupStaleBatches(TimePoint now, std::vector<Packet>& out);
  void RsTryRecover(uint32_t bid, uint32_t srcCount, uint8_t stride, TimePoint now, std::vector<Packet>& out);
};

} // namespace gh
