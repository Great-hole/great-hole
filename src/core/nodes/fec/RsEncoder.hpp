#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <gsl/pointers>

#include "AdaptiveOverhead.hpp"
#include "FecConfig.hpp"
#include "FecSession.hpp"
#include "Packet.hpp"
#include "PacketOperator.hpp"

namespace gh {

// Cauchy GF(256) systematic Reed-Solomon FEC encoder implementing PacketOperator.
// Emits systematic source/small frames immediately on OnPacket() and drains timeout
// batch flushes, paced repairs, and PING/FEEDBACK control frames on OnTimer().
class RsEncoder final : public PacketOperator {
public:
  RsEncoder(gsl::not_null<std::shared_ptr<FecSession>> session,
            gsl::not_null<std::shared_ptr<AdaptiveOverhead>> overheadCtrl);
  ~RsEncoder() override = default;

  RsEncoder(const RsEncoder&) = delete;
  auto operator=(const RsEncoder&) -> RsEncoder& = delete;
  RsEncoder(RsEncoder&&) = delete;
  auto operator=(RsEncoder&&) -> RsEncoder& = delete;

  [[nodiscard]] auto Name() const -> std::string { return "rs-encoder"; }
  [[nodiscard]] auto OnPacket(Packet packet, TimePoint now) -> Output override;
  [[nodiscard]] auto OnTimer(TimePoint now) -> Output override;
  [[nodiscard]] auto MaxBatch() const -> std::size_t { return Config().MaxBatch; }
  [[nodiscard]] auto GetSession() const -> gsl::not_null<std::shared_ptr<FecSession>> { return _Session; }

  [[nodiscard]] static auto MaxSymbolSize(const FecConfig& cfg) -> uint32_t { return ComputeMaxSymbolSize(cfg); }

private:
  static constexpr uint32_t kSeqMask = 0xFFFFFFU;
  static constexpr uint32_t kSmallSeqMask = 0xFFFFFU;
  static constexpr uint8_t kMaxInterleave = 8U;
  static constexpr std::size_t kMaxPendingRepairs = 512U;
  static constexpr std::size_t kMaxPendingSmall = 256U;

  struct InterleaveLane {
    std::vector<Packet> Batch;
    uint32_t StartSeq = 0;
    uint32_t TargetBatch = 0;
    TimePoint StartTime{};
    bool Active = false;
  };

  struct QueuedPacket {
    Packet Pkt;
    TimePoint Enqueued{};
  };

  gsl::not_null<std::shared_ptr<FecSession>> _Session;
  gsl::not_null<std::shared_ptr<AdaptiveOverhead>> _OverheadCtrl;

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

  [[nodiscard]] auto Config() const -> const FecConfig& { return _Session->GetConfig(); }
  [[nodiscard]] auto ComputeNextDeadline(TimePoint now) const -> std::optional<TimePoint>;
  [[nodiscard]] auto CurrentFeedbackByte() const -> uint8_t;

  void ResetLaneStagger(uint8_t startLane);
  void MaybeUpdateOverheadCtrl(TimePoint now);
  void EmitControlFrames(TimePoint now, std::vector<Packet>& out);
  static void DrainPacedQueue(std::deque<QueuedPacket>& queue, std::optional<TimePoint>& lastSend,
                              int64_t baseIntervalUs, uint32_t maxAgeMs, TimePoint now, std::vector<Packet>& out);

  void EncodePacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now);
  void SendRsRepair(const std::vector<Packet>& batch, uint32_t batchStartSeq, uint8_t stride, TimePoint now);
};

} // namespace gh
