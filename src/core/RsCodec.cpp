#include "RsCodec.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <variant>
#include <vector>

#include <boost/log/trivial.hpp>

#include "AdaptiveOverhead.hpp"
#include "FecCodec.hpp"
#include "FecConfig.hpp"
#include "FecProtocol.hpp"
#include "Packet.hpp"
#include "RS256.hpp"

namespace gh {

auto FecCodec::Create(const FecConfig& cfg, bool isEncoder, std::shared_ptr<FecSession> session,
                      std::optional<std::reference_wrapper<AdaptiveOverhead>> overheadCtrl)
    -> std::unique_ptr<FecCodec> {
  return std::make_unique<RsCodec>(cfg, isEncoder, std::move(session), overheadCtrl);
}

RsCodec::RsCodec(FecConfig cfg, bool isEncoder, std::shared_ptr<FecSession> session,
                 std::optional<std::reference_wrapper<AdaptiveOverhead>> overheadCtrl)
    : _Cfg(std::move(cfg)), _IsEncoder(isEncoder), _Session(std::move(session)), _OverheadCtrl(overheadCtrl),
      _LastAppliedOverhead(_Cfg.Overhead) {
  if (_IsEncoder && !_OverheadCtrl.has_value()) {
    _OwnedOverheadCtrl =
        AdaptiveOverhead::Create(_Cfg.Algo, _Cfg.Overhead, _Cfg.MaxOverhead, _Cfg.SafetyMargin, _Cfg.LossAlpha);
    _OverheadCtrl = std::ref(*_OwnedOverheadCtrl);
  }
  _InterleaveStride = std::clamp<uint8_t>(_Cfg.InterleaveDepth, 1U, kMaxInterleave);
  ResetLaneStagger(0);
  _ActiveRepairSlots.reserve(64);
  _RepairBufPool.reserve(kMaxRepairPool);
}

void RsCodec::ResetLaneStagger(uint8_t startLane) {
  const uint32_t maxBatch = std::clamp<uint32_t>(_Cfg.MaxBatch, 1U, 254U);
  for (uint8_t offset = 0; offset < _InterleaveStride; ++offset) {
    const auto laneIdx = static_cast<uint8_t>((startLane + offset) % _InterleaveStride);
    if (_InterleaveStride == 1U) {
      _Lanes.at(laneIdx).TargetBatch = maxBatch;
    } else {
      const auto target = static_cast<uint32_t>(
          std::ceil(static_cast<double>(maxBatch) * static_cast<double>(offset + 1U) / _InterleaveStride));
      _Lanes.at(laneIdx).TargetBatch = std::clamp<uint32_t>(target, 1U, maxBatch);
    }
  }
}

auto RsCodec::MaxSymbolSize(const FecConfig& cfg) -> uint32_t {
  uint32_t symSize = cfg.SymbolSize;
  if (symSize == 0U) {
    symSize = (cfg.Mtu > 48U) ? (cfg.Mtu - 48U) : 64U;
    symSize = std::max<uint32_t>(symSize, 64U);
  }
  return std::clamp<uint32_t>(symSize, 4U, kHardMaxSymbolSize);
}

auto RsCodec::CurrentFeedbackByte() const -> uint8_t {
  if (!_Session) {
    return 0U;
  }
  return EncodeFeedbackLossByte(_Session->GetLocalLossRate());
}

auto RsCodec::EffectiveDecodeTimeoutMs() const -> uint32_t {
  uint32_t baseMs = std::max<uint32_t>(_Cfg.DecodeTimeoutMs, 20U);
  if (_Session) {
    const uint64_t rttUs = _Session->GetRttEwmaUs();
    if (rttUs > 0U) {
      const auto rttScaledMs = static_cast<uint32_t>(std::min<uint64_t>(((rttUs * 3U) / 1000U) + 40U, 2000U));
      baseMs = std::max(baseMs, rttScaledMs);
    }
  }
  return baseMs;
}

void RsCodec::OnPacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now) {
  if (_IsEncoder) {
    EncodePacket(std::move(pkt), out, now);
    if (!out.empty()) {
      _LastOutboundTime = now;
    }
  } else {
    DecodePacket(std::move(pkt), out, now);
  }
}

void RsCodec::DrainPacedQueue(std::deque<QueuedPacket>& queue, std::optional<TimePoint>& lastSend,
                              int64_t baseIntervalUs, uint32_t maxAgeMs, TimePoint now, std::vector<Packet>& out) {
  const auto maxAge = std::chrono::milliseconds(maxAgeMs);
  while (!queue.empty() && (now - queue.front().Enqueued) > maxAge) {
    queue.pop_front();
  }
  if (queue.empty()) {
    return;
  }

  const std::size_t qsz = queue.size();
  int64_t intervalUs = baseIntervalUs;
  if (qsz > 4U) {
    intervalUs = std::max<int64_t>(50, (baseIntervalUs * 4) / static_cast<int64_t>(qsz));
  }
  const bool ready =
      !lastSend.has_value() ||
      (std::chrono::duration_cast<std::chrono::microseconds>(now - lastSend.value()).count() >= intervalUs);
  if (!ready) {
    return;
  }

  const std::size_t drainCount = (qsz > 32U) ? std::min<std::size_t>(qsz / 8U, 16U) : 1U;
  for (std::size_t idx = 0; idx < drainCount && !queue.empty(); ++idx) {
    out.push_back(std::move(queue.front().Pkt));
    queue.pop_front();
  }
  lastSend = now;
}

void RsCodec::EmitControlFrames(TimePoint now, std::vector<Packet>& out) {
  if (!_Session) {
    return;
  }

  const uint8_t fbByte = CurrentFeedbackByte();
  const auto burstX10 = static_cast<uint8_t>(std::clamp(std::lround(_Session->GetLocalBurstLen() * 10.0F), 10L, 250L));
  const uint8_t lossGen = _Session->GetLocalLossGen();

  uint64_t echoUs = 0;
  if (_Session->ConsumePendingEcho(echoUs)) {
    out.push_back(BuildFecFeedbackPacket(fbByte, true, echoUs, burstX10, lossGen));
    _Session->AddEncControl();
    _LastControlNotifyTime = now;
    _LastOutboundTime = now;
  } else {
    const bool notifyRateReady =
        !_LastControlNotifyTime.has_value() ||
        std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastControlNotifyTime.value()).count() >= 100;
    const bool quietTimeoutDue =
        (_Cfg.FeedbackTimeoutMs > 0U) && _LastOutboundTime.has_value() &&
        std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastOutboundTime.value()).count() >=
            static_cast<int64_t>(_Cfg.FeedbackTimeoutMs);
    if ((notifyRateReady && _Session->ConsumePendingLossNotify()) || quietTimeoutDue) {
      out.push_back(BuildFecFeedbackPacket(fbByte, false, 0U, burstX10, lossGen));
      _Session->AddEncControl();
      _LastControlNotifyTime = now;
      _LastOutboundTime = now;
    }
  }

  if (_Cfg.PingIntervalMs > 0U) {
    const bool pingDue = !_LastPingTime.has_value() ||
                         std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastPingTime.value()).count() >=
                             static_cast<int64_t>(_Cfg.PingIntervalMs);
    if (pingDue) {
      const auto nowUs =
          static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count());
      _Session->RecordPingSent(nowUs);
      out.push_back(BuildFecPingPacket(fbByte, nowUs));
      _Session->AddEncControl();
      _LastPingTime = now;
      _LastOutboundTime = now;
    }
  }

  if (_Cfg.FeedbackStaleMs > 0U && _Session->HasPeerFeedback()) {
    const auto staleMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(now - _Session->GetLastPeerFeedbackTime()).count();
    if (staleMs >= static_cast<int64_t>(_Cfg.FeedbackStaleMs)) {
      const bool shouldCount =
          !_LastStaleCheckTime.has_value() ||
          std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastStaleCheckTime.value()).count() >=
              static_cast<int64_t>(_Cfg.FeedbackStaleMs);
      if (shouldCount) {
        _LastStaleCheckTime = now;
        _Session->AddFeedbackStaleTimeout();
      }
    }
  }
}

void RsCodec::Tick(std::vector<Packet>& out, TimePoint now) {
  if (_IsEncoder) {
    const std::size_t prevOutSize = out.size();
    const auto batchTimeout = std::chrono::milliseconds(_Cfg.TimeoutMs);
    const uint32_t maxBatch = std::clamp<uint32_t>(_Cfg.MaxBatch, 1U, 254U);
    for (uint8_t laneIdx = 0; laneIdx < _InterleaveStride; ++laneIdx) {
      auto& lane = _Lanes.at(laneIdx);
      if (lane.Active && (now - lane.StartTime) >= batchTimeout) {
        if (_Session) {
          _Session->AddBatchFlushTimeout();
        }
        SendRsRepair(lane.Batch, lane.StartSeq, _InterleaveStride, now);
        lane.Batch.clear();
        lane.Active = false;
        lane.TargetBatch = maxBatch;
      }
    }
    const uint32_t repairMaxAge = std::max<uint32_t>(EffectiveDecodeTimeoutMs() / 2U, 150U);
    DrainPacedQueue(_PendingRepairs, _LastRepairSend, 1000, repairMaxAge, now, out);
    DrainPacedQueue(_PendingSmall, _LastSmallSend, 2000, 120, now, out);
    EmitControlFrames(now, out);
    if (out.size() > prevOutSize) {
      _LastOutboundTime = now;
    }
  } else {
    if (!_LastCleanupTick.has_value() ||
        std::chrono::duration_cast<std::chrono::microseconds>(now - _LastCleanupTick.value()).count() >= 1000) {
      _LastCleanupTick = now;
      FlushIdleWireTracker(now);
      UpdateLossRate(now);
      CleanupStaleBatches(now, out);
      if (_Cfg.ReorderHoldMs > 0U) {
        FlushReorderBuffer(now, out);
      }
    }
  }
}

void RsCodec::MaybeUpdateOverheadCtrl(TimePoint now) {
  if (!_OverheadCtrl.has_value() || !_Session || !_Session->HasPeerFeedback()) {
    return;
  }

  if (_Cfg.FeedbackStaleMs > 0U) {
    const auto staleMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(now - _Session->GetLastPeerFeedbackTime()).count();
    if (staleMs >= static_cast<int64_t>(_Cfg.FeedbackStaleMs)) {
      return;
    }
  }

  const float sample = _Session->GetPeerLossRate();
  const int64_t sinceMs =
      !_LastOverheadUpdate.has_value()
          ? 10000
          : std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastOverheadUpdate.value()).count();
  const bool firstSample = (_LastFedPeerLoss < 0.0F);
  const bool rising = firstSample || (sample > _LastFedPeerLoss + 0.005F);
  const uint8_t curGen = _Session->GetPeerLossGen();
  const bool genChanged = (curGen != _LastPeerLossGen);
  const bool sharpRise = firstSample || ((sample - _LastFedPeerLoss) >= 0.02F);

  const bool shouldUpdate = rising ? (sharpRise || genChanged || sinceMs >= 50) : (sinceMs >= 500);
  if (shouldUpdate) {
    _OverheadCtrl->get().Update(sample);
    _LastOverheadUpdate = now;
    _LastPeerLossGen = curGen;
    _LastFedPeerLoss = sample;
  }
}

void RsCodec::FinalizeWireSeq(uint32_t seq) {
  const bool received = GetWireBit(seq);
  ++_WinTotal;
  if (!received) {
    ++_WinLost;
    ++_CurBurst;
    _WinMaxBurst = std::max(_WinMaxBurst, _CurBurst);
    if (_Session) {
      _Session->AddDecMissingWire();
    }
  } else if (_CurBurst > 0U) {
    _WinBurstSum += _CurBurst;
    ++_WinBurstCount;
    _CurBurst = 0;
  }
  _WireEvalSeq = (seq + 1U) & kSeqMask;
}

void RsCodec::RecordWireSource(uint32_t seq, TimePoint now) {
  if (!_WireInit) {
    _WireInit = true;
    _WireMaxSeq = seq;
    _WireEvalSeq = seq;
    _WireLastAdvance = now;
    _BackwardCandCount = 0;
    _WireRxBits.fill(0);
    SetWireBit(seq);
    return;
  }

  const int32_t diff = SeqDiff24(seq, _WireMaxSeq);
  if (diff > 4096) {
    _WireMaxSeq = seq;
    _WireEvalSeq = seq;
    _WireLastAdvance = now;
    _BackwardCandCount = 0;
    _WireRxBits.fill(0);
    SetWireBit(seq);
    _CurBurst = 0;
    return;
  }
  if (diff < -4096) {
    const auto idleMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - _WireLastAdvance).count();
    if (idleMs < 1500) {
      if (_BackwardCandCount > 0U) {
        const int32_t candStep = SeqDiff24(seq, _BackwardCandMaxSeq);
        if (candStep > 0 && candStep <= 64) {
          _BackwardCandMaxSeq = seq;
          ++_BackwardCandCount;
        } else if (candStep != 0) {
          _BackwardCandMaxSeq = seq;
          _BackwardCandCount = 1U;
        }
      } else {
        _BackwardCandMaxSeq = seq;
        _BackwardCandCount = 1U;
      }
      if (_BackwardCandCount < 16U) {
        // Ignore stale packet from a lagging multi-connection subflow so _WireMaxSeq is not pulled backwards.
        return;
      }
    }
    _WireMaxSeq = seq;
    _WireEvalSeq = seq;
    _WireLastAdvance = now;
    _BackwardCandCount = 0;
    _WireRxBits.fill(0);
    SetWireBit(seq);
    _CurBurst = 0;
    return;
  }
  _BackwardCandCount = 0;
  if (diff > 0) {
    if (static_cast<uint32_t>(diff) >= kWireWin - kWireGrace) {
      while (SeqDiff24(_WireMaxSeq, _WireEvalSeq) >= 0) {
        FinalizeWireSeq(_WireEvalSeq);
      }
      const auto gap = static_cast<uint32_t>(diff - 1);
      if (gap > 0U) {
        _WinTotal += gap;
        _WinLost += gap;
        _CurBurst += gap;
        _WinMaxBurst = std::max(_WinMaxBurst, _CurBurst);
        if (_Session) {
          _Session->AddDecMissingWire(gap);
        }
      }
      _WireRxBits.fill(0);
      SetWireBit(seq);
      _WireMaxSeq = seq;
      _WireEvalSeq = seq;
    } else {
      for (uint32_t cur = (_WireMaxSeq + 1U) & kSeqMask;; cur = (cur + 1U) & kSeqMask) {
        ClearWireBit(cur);
        if (cur == seq) {
          break;
        }
      }
      SetWireBit(seq);
      _WireMaxSeq = seq;
      while (SeqDiff24(_WireMaxSeq, _WireEvalSeq) > static_cast<int32_t>(kWireGrace)) {
        FinalizeWireSeq(_WireEvalSeq);
      }
    }
    _WireLastAdvance = now;
  } else if (SeqDiff24(seq, _WireEvalSeq) >= 0) {
    SetWireBit(seq);
  }
}

void RsCodec::FlushIdleWireTracker(TimePoint now) {
  if (!_WireInit || SeqDiff24(_WireMaxSeq, _WireEvalSeq) < 0) {
    return;
  }
  if (std::chrono::duration_cast<std::chrono::milliseconds>(now - _WireLastAdvance).count() < 120) {
    return;
  }
  while (SeqDiff24(_WireMaxSeq, _WireEvalSeq) >= 0) {
    FinalizeWireSeq(_WireEvalSeq);
  }
}

void RsCodec::UpdateLossRate(TimePoint now) {
  if (!_Session) {
    return;
  }

  const uint32_t cfgGroups = (_Cfg.LossWindowGroups > 0U) ? _Cfg.LossWindowGroups : 50U;
  const uint32_t sampleWin = std::clamp(cfgGroups * 4U, 40U, 200U);
  const int64_t elapsedMs =
      !_LastLossUpdate.has_value()
          ? 1000
          : std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastLossUpdate.value()).count();

  const float curRaw = (_WinTotal > 0U) ? (static_cast<float>(_WinLost) / static_cast<float>(_WinTotal)) : 0.0F;
  const float prevLoss = _Session->GetLocalLossRate();
  const bool earlySpike = (elapsedMs >= 150) && (_WinTotal >= 60U) && (curRaw >= 0.06F) && (curRaw > prevLoss + 0.04F);
  const bool rsReady = (_WinTotal >= sampleWin) || earlySpike || (elapsedMs >= 500 && _WinTotal >= 15U) ||
                       (elapsedMs >= 1000 && _WinTotal >= 5U);

  if (rsReady) {
    uint32_t burstSum = _WinBurstSum;
    uint32_t burstCnt = _WinBurstCount;
    if (_CurBurst > 0U) {
      burstSum += _CurBurst;
      ++burstCnt;
    }
    float winBurst = 1.0F;
    if (burstCnt > 0U) {
      const float avgBurst = static_cast<float>(burstSum) / static_cast<float>(burstCnt);
      winBurst = std::clamp(avgBurst, 1.0F, 3.0F);
    }

    const float prevBurst = _Session->GetLocalBurstLen();
    float nextBurst = 1.0F;
    if (curRaw < 0.005F) {
      nextBurst = (0.95F * prevBurst) + 0.05F;
    } else {
      const float burstAlpha = (winBurst > prevBurst) ? 0.45F : 0.15F;
      nextBurst = (burstAlpha * winBurst) + ((1.0F - burstAlpha) * prevBurst);
    }
    const bool notifySpike = (curRaw - prevLoss) >= 0.03F;
    _Session->PublishLocalLoss(curRaw, nextBurst, notifySpike);

    _WinTotal = 0;
    _WinLost = 0;
    _WinBurstSum = 0;
    _WinBurstCount = 0;
    _WinMaxBurst = 0;
    _SmallWinTotal = 0;
    _SmallWinLost = 0;
    _LastLossUpdate = now;
    return;
  }

  if (_WinTotal == 0U && elapsedMs >= 1000 && _SmallWinTotal >= 20U) {
    const float smallLoss = static_cast<float>(_SmallWinLost) / static_cast<float>(_SmallWinTotal);
    const bool notifySpike = (smallLoss - prevLoss) >= 0.03F;
    _Session->PublishLocalLoss(smallLoss, _Session->GetLocalBurstLen(), notifySpike);
    _SmallWinTotal = 0;
    _SmallWinLost = 0;
    _LastLossUpdate = now;
  }
}

void RsCodec::ReleaseRepairSlot(uint32_t slotIdx) {
  auto& rep = _RsRepairs.at(slotIdx);
  if (!rep.Data.empty()) {
    if (_RepairBufPool.size() < kMaxRepairPool) {
      rep.Data.clear();
      _RepairBufPool.push_back(std::move(rep.Data));
    } else {
      std::vector<uint8_t>().swap(rep.Data);
    }
  }
  rep.Valid = false;
  rep.Completed = false;
  rep.SymSize = 0;
  rep.Mask.fill(0);
  rep.LastFailMask.fill(0);
  rep.LastFailMissing = 0;
  UntrackActiveSlot(slotIdx);
}

void RsCodec::TrackActiveSlot(uint32_t slotIdx) {
  if (std::ranges::find(_ActiveRepairSlots, slotIdx) == _ActiveRepairSlots.end()) {
    _ActiveRepairSlots.push_back(slotIdx);
  }
}

void RsCodec::UntrackActiveSlot(uint32_t slotIdx) {
  auto iter = std::ranges::find(_ActiveRepairSlots, slotIdx);
  if (iter != _ActiveRepairSlots.end()) {
    *iter = _ActiveRepairSlots.back();
    _ActiveRepairSlots.pop_back();
  }
}

void RsCodec::EncodePacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now) {
  const uint32_t maxSymSize = MaxSymbolSize(_Cfg);
  const std::size_t payloadLen = pkt.DataSize();
  if (payloadLen == 0U || payloadLen > 65535U) {
    return;
  }
  const uint8_t fbByte = CurrentFeedbackByte();

  // Small packets (< 256B) or packets exceeding RS symbol capacity: direct small-frame emission
  // with copy 0 synchronous and extra copies paced out over Tick().
  if (payloadLen + 2U > maxSymSize || payloadLen < 256U) {
    if (_Session) {
      _Session->AddEncSmall();
    }
    MaybeUpdateOverheadCtrl(now);
    float adaptiveRatio = _Cfg.RepeatRatio;
    if (_Cfg.LossDeadband >= 0.0F && _Session && _Session->GetPeerLossRate() <= _Cfg.LossDeadband) {
      adaptiveRatio = _Cfg.RepeatRatioMin;
    } else if (_OverheadCtrl.has_value()) {
      auto& ctrl = _OverheadCtrl->get();
      float curOh = std::clamp(ctrl.GetOverhead(), _Cfg.Overhead, _Cfg.MaxOverhead);
      const float effLoss = ctrl.GetEffectiveLoss();
      if (effLoss > 0.001F) {
        const float peerBurst = _Session ? _Session->GetPeerBurstLen() : 1.0F;
        const uint32_t refRepairs =
            AdaptiveOverhead::ComputeFiniteBlockRepairs(10U, effLoss, peerBurst, _Cfg.Overhead, _Cfg.MaxOverhead);
        curOh = std::clamp(std::max(curOh, static_cast<float>(refRepairs) / 10.0F), _Cfg.Overhead, _Cfg.MaxOverhead);
      }
      const float denom = std::max(_Cfg.MaxOverhead - _Cfg.SafetyMargin, 0.01F);
      const float frac = std::clamp((curOh - _Cfg.SafetyMargin) / denom, 0.0F, 1.0F);
      adaptiveRatio = _Cfg.RepeatRatioMin + (_Cfg.RepeatRatioMax - _Cfg.RepeatRatioMin) * frac;
    }
    const uint32_t copies = std::min<uint32_t>(static_cast<uint32_t>(std::ceil(adaptiveRatio)) + 1U, 15U);
    const uint32_t sseq = (++_SmallSeq) & kSmallSeqMask;
    const auto srcData = pkt.Data();
    for (uint32_t copyIdx = 0; copyIdx < copies; ++copyIdx) {
      Packet smallPkt = BuildFecSmallPacket(fbByte, sseq, static_cast<uint8_t>(copyIdx), srcData);
      if (copyIdx == 0U) {
        out.push_back(std::move(smallPkt));
      } else {
        if (_PendingSmall.size() >= kMaxPendingSmall) {
          _PendingSmall.pop_front();
        }
        _PendingSmall.push_back(QueuedPacket{.Pkt = std::move(smallPkt), .Enqueued = now});
      }
    }
    return;
  }

  // Systematic RS source shard: emitted immediately without batching latency or wire zero-padding.
  const uint32_t seq = (++_RsSeq) & kSeqMask;
  if (_Session) {
    _Session->AddEncSource();
  }
  out.push_back(BuildFecSourcePacket(fbByte, seq, pkt.Data()));

  const uint8_t laneIdx = _InterleaveCursor;
  _InterleaveCursor = static_cast<uint8_t>((_InterleaveCursor + 1U) % _InterleaveStride);
  auto& lane = _Lanes.at(laneIdx);
  if (!lane.Active) {
    if (_InterleaveStride > 1U) {
      bool anyActive = false;
      for (uint8_t idx = 0; idx < _InterleaveStride; ++idx) {
        if (_Lanes.at(idx).Active) {
          anyActive = true;
          break;
        }
      }
      if (!anyActive) {
        ResetLaneStagger(laneIdx);
      }
    }
    lane.Active = true;
    lane.StartSeq = seq;
    lane.StartTime = now;
  }
  lane.Batch.push_back(std::move(pkt));
  const bool full = lane.Batch.size() >= lane.TargetBatch;
  const bool timedOut = (now - lane.StartTime) >= std::chrono::milliseconds(_Cfg.TimeoutMs);
  if (full || timedOut) {
    if (_Session) {
      if (full) {
        _Session->AddBatchFlushFull();
      } else {
        _Session->AddBatchFlushTimeout();
      }
    }
    SendRsRepair(lane.Batch, lane.StartSeq, _InterleaveStride, now);
    lane.Batch.clear();
    lane.Active = false;
    lane.TargetBatch = std::clamp<uint32_t>(_Cfg.MaxBatch, 1U, 254U);
  }
}

void RsCodec::SendRsRepair(const std::vector<Packet>& batch, uint32_t batchStartSeq, uint8_t stride, TimePoint now) {
  const auto srcCount = static_cast<uint32_t>(batch.size());
  if (srcCount == 0U || srcCount >= 255U) {
    return;
  }
  const uint8_t clampedStride = std::clamp<uint8_t>(stride, 1U, kMaxInterleave);

  MaybeUpdateOverheadCtrl(now);

  if (_Cfg.LossDeadband >= 0.0F && _Session && _Session->GetPeerLossRate() <= _Cfg.LossDeadband) {
    if (_Session) {
      _Session->AddDeadbandSuppression();
    }
    return;
  }

  const float ctrlOh = _OverheadCtrl.has_value() ? _OverheadCtrl->get().GetOverhead() : _Cfg.Overhead;
  const float clampedOh = std::clamp(ctrlOh, _Cfg.Overhead, _Cfg.MaxOverhead);
  auto repairCount = static_cast<uint32_t>(std::ceil(static_cast<double>(srcCount) * clampedOh - 1e-5));
  bool hitMax = false;

  if (_OverheadCtrl.has_value()) {
    const float effLoss = _OverheadCtrl->get().GetEffectiveLoss();
    if (effLoss > 0.001F) {
      const float peerBurst = _Session ? _Session->GetPeerBurstLen() : 1.0F;
      const float effBurst = 1.0F + (peerBurst - 1.0F) / static_cast<float>(clampedStride);
      const uint32_t finiteRepairs = AdaptiveOverhead::ComputeFiniteBlockRepairs(
          srcCount, effLoss, effBurst, _Cfg.Overhead, _Cfg.MaxOverhead, 0.01F, hitMax);
      repairCount = std::max(repairCount, finiteRepairs);
    }
  }

  const auto maxCfgRepairs = static_cast<uint32_t>(std::ceil(static_cast<double>(srcCount) * _Cfg.MaxOverhead - 1e-5));
  const uint32_t capRepairs = std::min<uint32_t>(maxCfgRepairs, 255U - srcCount);
  if (repairCount > capRepairs) {
    repairCount = capRepairs;
    hitMax = true;
  }
  if (repairCount == 0U) {
    return;
  }

  // Self-describing tight symbol size for this batch: max(payloadLen) + 2 length prefix bytes.
  uint32_t batchSymSize = 4U;
  for (const auto& srcPkt : batch) {
    batchSymSize = std::max(batchSymSize, static_cast<uint32_t>(srcPkt.DataSize() + 2U));
  }
  batchSymSize = std::min(batchSymSize, MaxSymbolSize(_Cfg));

  _LastAppliedOverhead = static_cast<float>(repairCount) / static_cast<float>(srcCount);
  if (_Session) {
    _Session->SetAppliedOverhead(_LastAppliedOverhead);
    _Session->AddEncRepair(repairCount);
    if (hitMax) {
      _Session->AddOverheadMaxHit();
    }
  }

  _EncSrcBuf.resize(srcCount);
  for (uint32_t idx = 0; idx < srcCount; ++idx) {
    auto& dst = _EncSrcBuf[idx];
    dst.assign(batchSymSize, 0);
    const auto data = batch[idx].Data();
    const auto copyLen = std::min<std::size_t>(data.size(), batchSymSize - 2U);
    dst[0] = static_cast<uint8_t>((copyLen >> 8U) & 0xFFU);
    dst[1] = static_cast<uint8_t>(copyLen & 0xFFU);
    std::ranges::copy(data.first(copyLen), dst.begin() + 2);
  }
  RS256::EncodeRepair(_EncSrcBuf, batchSymSize, RS256::BuildCoeffs(srcCount, repairCount), _EncRepBuf);

  const uint32_t bid = batchStartSeq & kSeqMask;
  const uint8_t fbByte = CurrentFeedbackByte();
  for (uint32_t repIdx = 0; repIdx < repairCount; ++repIdx) {
    Packet repPkt =
        BuildFecRepairPacket(fbByte, bid, static_cast<uint8_t>(srcCount), static_cast<uint8_t>(repIdx), clampedStride,
                             std::span<const uint8_t>(_EncRepBuf[repIdx]).first(batchSymSize));
    if (_PendingRepairs.size() >= kMaxPendingRepairs) {
      _PendingRepairs.pop_front();
    }
    _PendingRepairs.push_back(QueuedPacket{.Pkt = std::move(repPkt), .Enqueued = now});
  }
}

void RsCodec::DecodePacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now) {
  const auto parsedOpt = ParseFecFrame(pkt.Data());
  if (!parsedOpt.has_value()) {
    return;
  }
  const auto& parsed = parsedOpt.value();

  if (_Session && parsed.FeedbackLossByte <= kFecMaxFeedbackByte) {
    _Session->RecordPeerFeedbackByte(DecodeFeedbackLossByte(parsed.FeedbackLossByte), now);
  }

  if (parsed.Type == FecFrameType::kPing) {
    const auto& ping = std::get<FecPingFrameView>(parsed.Body);
    if (_Session) {
      _Session->AddDecControl();
      _Session->QueueFeedbackEcho(ping.TimestampUs);
    }
    return;
  }

  if (parsed.Type == FecFrameType::kFeedback) {
    const auto& feedback = std::get<FecFeedbackFrameView>(parsed.Body);
    if (_Session) {
      _Session->AddDecControl();
      if (feedback.HasEcho) {
        _Session->RecordPingEchoReply(feedback.EchoTimestampUs, now);
      }
      const float burstLen = std::max(1.0F, static_cast<float>(feedback.BurstLenX10) / 10.0F);
      _Session->RecordPeerExtendedFeedback(burstLen, feedback.LossGen);
    }
    return;
  }

  if (parsed.Type == FecFrameType::kRepair) {
    const auto& repView = std::get<FecRepairFrameView>(parsed.Body);
    const uint32_t bid = repView.BatchId & kSeqMask;
    const uint8_t srcCount = repView.SrcCount;
    const uint8_t repIdx = repView.RepairIdx;
    const uint8_t stride = std::clamp<uint8_t>(repView.Stride, 1U, kMaxInterleave);
    const uint16_t symSize = repView.SymbolSize;
    if (srcCount == 0U || static_cast<uint32_t>(srcCount) + repIdx >= 256U) {
      return;
    }
    if (symSize < 2U || symSize > MaxSymbolSize(_Cfg)) {
      return;
    }

    const uint32_t slotIdx = bid & (kRsRepairSlots - 1U);
    auto& rep = _RsRepairs.at(slotIdx);
    if (rep.Valid && rep.Bid == bid && rep.Completed) {
      return;
    }
    if (!rep.Valid || rep.Bid != bid || rep.SymSize != symSize) {
      if (rep.Valid && !rep.Completed && _Session) {
        _Session->AddRecoverAbandoned();
      }
      if (rep.Data.capacity() == 0U && !_RepairBufPool.empty()) {
        rep.Data = std::move(_RepairBufPool.back());
        _RepairBufPool.pop_back();
      }
      rep.Bid = bid;
      rep.SrcCount = srcCount;
      rep.Stride = stride;
      rep.SymSize = symSize;
      rep.Valid = true;
      rep.Completed = false;
      rep.Data.clear();
      rep.Mask.fill(0);
      rep.LastFailMask.fill(0);
      rep.LastFailMissing = 0;
      rep.Time = now;
      TrackActiveSlot(slotIdx);
    }
    const std::size_t byteOffset = static_cast<std::size_t>(repIdx) * symSize;
    if (rep.Data.size() < byteOffset + symSize) {
      rep.Data.resize(byteOffset + symSize, 0);
    }
    std::ranges::copy(repView.RepairSymbol, std::span<uint8_t>(rep.Data).subspan(byteOffset, symSize).begin());
    rep.Mask.at(repIdx >> 3U) |= static_cast<uint8_t>(1U << (repIdx & 7U));
    rep.SrcCount = srcCount;
    rep.Stride = stride;
    rep.Time = now;
    RsTryRecover(bid, srcCount, stride, now, out);
    return;
  }

  if (parsed.Type == FecFrameType::kSmall) {
    const auto& smallView = std::get<FecSmallFrameView>(parsed.Body);
    if (_Session) {
      _Session->AddDecSmall();
    }
    const uint32_t sseq = smallView.SmallSeq & kSmallSeqMask;
    const uint8_t copyIdx = smallView.CopyIdx;

    bool isDup = false;
    const bool idleResync =
        _SmallInit && _SmallLastTime.has_value() &&
        (std::chrono::duration_cast<std::chrono::milliseconds>(now - _SmallLastTime.value()).count() >= 2000);
    if (!_SmallInit || idleResync) {
      _SmallInit = true;
      _SmallMaxSeq = sseq;
      _SmallSeenBits.fill(0);
      _SmallCopy0Bits.fill(0);
      SetSmallSeen(sseq);
      if (copyIdx == 0U) {
        SetSmallCopy0(sseq);
      }
    } else {
      const int32_t diff = SeqDiff20(sseq, _SmallMaxSeq);
      if (diff > 0) {
        if (static_cast<uint32_t>(diff) >= kSmallWin) {
          if (diff < 4096) {
            for (std::size_t wordIdx = 0; wordIdx < _SmallSeenBits.size(); ++wordIdx) {
              uint64_t seen = _SmallSeenBits.at(wordIdx);
              const uint64_t copy0 = _SmallCopy0Bits.at(wordIdx);
              while (seen != 0U) {
                const int bitIdx = std::countr_zero(seen);
                ++_SmallWinTotal;
                if ((copy0 & (uint64_t{1} << static_cast<uint32_t>(bitIdx))) == 0U) {
                  ++_SmallWinLost;
                }
                seen &= (seen - 1U);
              }
            }
          }
          _SmallMaxSeq = sseq;
          _SmallSeenBits.fill(0);
          _SmallCopy0Bits.fill(0);
          SetSmallSeen(sseq);
          if (copyIdx == 0U) {
            SetSmallCopy0(sseq);
          }
        } else {
          for (uint32_t step = 1; step <= static_cast<uint32_t>(diff); ++step) {
            const uint32_t evicted = (_SmallMaxSeq + step) & kSmallSeqMask;
            if (GetSmallSeen(evicted)) {
              ++_SmallWinTotal;
              if (!GetSmallCopy0(evicted)) {
                ++_SmallWinLost;
              }
            }
            ClearSmallSlot(evicted);
          }
          _SmallMaxSeq = sseq;
          SetSmallSeen(sseq);
          if (copyIdx == 0U) {
            SetSmallCopy0(sseq);
          }
        }
      } else {
        const auto age = static_cast<uint32_t>(-diff);
        if (age < kSmallWin) {
          if (copyIdx == 0U) {
            SetSmallCopy0(sseq);
          }
          if (GetSmallSeen(sseq)) {
            isDup = true;
          } else {
            SetSmallSeen(sseq);
          }
        } else if (copyIdx == 0U || age >= 4096U) {
          _SmallMaxSeq = sseq;
          _SmallSeenBits.fill(0);
          _SmallCopy0Bits.fill(0);
          SetSmallSeen(sseq);
          if (copyIdx == 0U) {
            SetSmallCopy0(sseq);
          }
        } else {
          isDup = true;
        }
      }
    }
    _SmallLastTime = now;
    if (isDup) {
      if (_Session) {
        _Session->AddDecDuplicate();
      }
      return;
    }
    Packet outPkt(smallView.Payload.size());
    std::ranges::copy(smallView.Payload, outPkt.Data().begin());
    out.push_back(std::move(outPkt));
    return;
  }

  // FecFrameType::kSource
  const auto& srcView = std::get<FecSourceFrameView>(parsed.Body);
  const uint32_t maxSymSize = MaxSymbolSize(_Cfg);
  if (static_cast<uint32_t>(srcView.PayloadLen) + 2U > maxSymSize) {
    return;
  }
  const uint32_t seq = srcView.Seq & kSeqMask;

  // Record raw wire arrival BEFORE any recovery/dedup logic so loss feedback is never masked.
  RecordWireSource(seq, now);
  if (_Session) {
    _Session->AddDecSource();
  }

  auto& slot = _RsSrcs.at(seq & (kRsSrcSlots - 1U));
  const auto dupFreshWindow = std::chrono::milliseconds(std::max<uint32_t>(EffectiveDecodeTimeoutMs() * 2U, 2000U));
  const bool slotIsFresh = (now - slot.ArrivedAt) < dupFreshWindow;
  if (slot.Valid && slot.Seq == seq && slotIsFresh) {
    if (_Session) {
      if (slot.Recovered) {
        _Session->AddReorderEarly();
      } else {
        _Session->AddDecDuplicate();
      }
    }
    return;
  }

  slot.Seq = seq;
  slot.Valid = true;
  slot.Recovered = false;
  slot.Delivered = false;
  slot.ArrivedAt = now;
  slot.Payload.assign(srcView.Payload.begin(), srcView.Payload.end());

  if (_Cfg.ReorderHoldMs == 0U) {
    EmitSlotPayload(slot, out);
  } else if (!_DeliverInit) {
    _DeliverInit = true;
    _NextDeliverSeq = seq;
    _HoldMaxSeq = seq;
    _GapActive = false;
    FlushReorderBuffer(now, out);
  } else {
    const int32_t diff = SeqDiff24(seq, _NextDeliverSeq);
    const bool wireResynced = (SeqDiff24(seq, _WireMaxSeq) >= -64);
    if (diff > 2048 || (diff < -4096 && wireResynced)) {
      if (_GapActive && SeqDiff24(_HoldMaxSeq, _NextDeliverSeq) >= 0) {
        const uint32_t oldSpan =
            std::min<uint32_t>(static_cast<uint32_t>(SeqDiff24(_HoldMaxSeq, _NextDeliverSeq)), kMaxHoldSpan);
        for (uint32_t offset = 0; offset <= oldSpan; ++offset) {
          const uint32_t heldSeq = (_NextDeliverSeq + offset) & kSeqMask;
          auto& oldSlot = _RsSrcs.at(heldSeq & (kRsSrcSlots - 1U));
          if (oldSlot.Valid && oldSlot.Seq == heldSeq && !oldSlot.Delivered) {
            EmitSlotPayload(oldSlot, out);
          }
        }
      }
      _NextDeliverSeq = seq;
      _HoldMaxSeq = seq;
      _GapActive = false;
      FlushReorderBuffer(now, out);
    } else if (diff < 0) {
      EmitSlotPayload(slot, out);
    } else {
      if (SeqDiff24(seq, _HoldMaxSeq) > 0) {
        _HoldMaxSeq = seq;
      }
      FlushReorderBuffer(now, out);
    }
  }

  for (std::size_t idx = 0; idx < _ActiveRepairSlots.size();) {
    const uint32_t ridx = _ActiveRepairSlots[idx];
    const auto& rep = _RsRepairs.at(ridx);
    if (!rep.Valid || rep.Completed) {
      UntrackActiveSlot(ridx);
      continue;
    }
    const int32_t off = SeqDiff24(seq, rep.Bid);
    const int32_t step = std::max<int32_t>(rep.Stride, 1);
    if (off >= 0 && (off % step) == 0 && (off / step) < static_cast<int32_t>(rep.SrcCount)) {
      const uint32_t bid = rep.Bid;
      const uint8_t srcCount = rep.SrcCount;
      const uint8_t stride = rep.Stride;
      RsTryRecover(bid, srcCount, stride, now, out);
      if (idx < _ActiveRepairSlots.size() && _ActiveRepairSlots[idx] == ridx) {
        ++idx;
      }
    } else {
      ++idx;
    }
  }

  UpdateLossRate(now);
}

void RsCodec::EmitSlotPayload(RsSrcSlot& slot, std::vector<Packet>& out) {
  if (slot.Delivered || !slot.Valid) {
    return;
  }
  slot.Delivered = true;
  Packet outPkt(slot.Payload.size());
  std::ranges::copy(slot.Payload, outPkt.Data().begin());
  out.push_back(std::move(outPkt));
}

void RsCodec::FlushReorderBuffer(TimePoint now, std::vector<Packet>& out) {
  if (!_DeliverInit) {
    return;
  }

  auto drainContiguous = [&]() {
    while (true) {
      auto& slot = _RsSrcs.at(_NextDeliverSeq & (kRsSrcSlots - 1U));
      if (slot.Valid && slot.Seq == _NextDeliverSeq) {
        if (!slot.Delivered) {
          EmitSlotPayload(slot, out);
        }
        _NextDeliverSeq = (_NextDeliverSeq + 1U) & kSeqMask;
      } else {
        break;
      }
    }
  };

  const auto holdLimit = std::chrono::milliseconds(_Cfg.ReorderHoldMs);

  while (true) {
    drainContiguous();

    if (SeqDiff24(_HoldMaxSeq, _NextDeliverSeq) < 0) {
      _GapActive = false;
      return;
    }

    bool foundHeld = false;
    TimePoint earliestArrived = now;
    const auto span = static_cast<uint32_t>(SeqDiff24(_HoldMaxSeq, _NextDeliverSeq));
    for (uint32_t offset = 1; offset <= span && offset <= kMaxHoldSpan + 16U; ++offset) {
      const uint32_t cand = (_NextDeliverSeq + offset) & kSeqMask;
      const auto& candSlot = _RsSrcs.at(cand & (kRsSrcSlots - 1U));
      if (candSlot.Valid && candSlot.Seq == cand && !candSlot.Delivered) {
        foundHeld = true;
        earliestArrived = candSlot.ArrivedAt;
        break;
      }
    }
    if (!foundHeld) {
      _NextDeliverSeq = (_HoldMaxSeq + 1U) & kSeqMask;
      _GapActive = false;
      return;
    }

    _GapActive = true;
    _GapStartTime = earliestArrived;

    const bool overSpan = (span >= kMaxHoldSpan);
    const bool timedOut = (now - _GapStartTime) >= holdLimit;
    if (!overSpan && !timedOut) {
      return;
    }

    _NextDeliverSeq = (_NextDeliverSeq + 1U) & kSeqMask;
  }
}

void RsCodec::CleanupStaleBatches(TimePoint now, std::vector<Packet>& out) {
  const auto timeout = std::chrono::milliseconds(EffectiveDecodeTimeoutMs());
  for (std::size_t idx = 0; idx < _ActiveRepairSlots.size();) {
    const uint32_t slotIdx = _ActiveRepairSlots[idx];
    auto& rep = _RsRepairs.at(slotIdx);
    if (!rep.Valid || rep.Completed) {
      ReleaseRepairSlot(slotIdx);
      continue;
    }
    if ((now - rep.Time) <= timeout) {
      const uint32_t bid = rep.Bid;
      const uint8_t srcCount = rep.SrcCount;
      const uint8_t stride = rep.Stride;
      RsTryRecover(bid, srcCount, stride, now, out);
      if (idx < _ActiveRepairSlots.size() && _ActiveRepairSlots[idx] == slotIdx) {
        ++idx;
      }
      continue;
    }
    if (_Session) {
      _Session->AddDecodeTimeoutCleanup();
      _Session->AddRecoverAbandoned();
    }
    ReleaseRepairSlot(slotIdx);
  }
}

void RsCodec::RsTryRecover(uint32_t bid, uint32_t srcCount, uint8_t stride, TimePoint now, std::vector<Packet>& out) {
  const uint32_t slotIdx = bid & (kRsRepairSlots - 1U);
  auto& rep = _RsRepairs.at(slotIdx);
  if (!rep.Valid || rep.Bid != bid || rep.Completed) {
    return;
  }
  if (srcCount == 0U || srcCount > 255U || rep.SymSize < 2U) {
    return;
  }
  const uint32_t symSize = rep.SymSize;
  const uint32_t step = std::clamp<uint32_t>(stride, 1U, kMaxInterleave);

  std::vector<uint32_t> missingOffsets;
  missingOffsets.reserve(srcCount);
  for (uint32_t idx = 0; idx < srcCount; ++idx) {
    const uint32_t seq = (bid + idx * step) & kSeqMask;
    const auto& slot = _RsSrcs.at(seq & (kRsSrcSlots - 1U));
    if (!(slot.Valid && slot.Seq == seq)) {
      missingOffsets.push_back(idx);
    } else if (slot.Payload.size() + 2U > symSize) {
      return;
    }
  }
  if (missingOffsets.empty()) {
    rep.Completed = true;
    if (!rep.Data.empty()) {
      if (_RepairBufPool.size() < kMaxRepairPool) {
        rep.Data.clear();
        _RepairBufPool.push_back(std::move(rep.Data));
      } else {
        std::vector<uint8_t>().swap(rep.Data);
      }
    }
    UntrackActiveSlot(slotIdx);
    return;
  }

  std::size_t repairsAvailable = 0;
  for (const uint8_t maskByte : rep.Mask) {
    repairsAvailable += static_cast<std::size_t>(std::popcount(maskByte));
  }
  if (missingOffsets.size() > repairsAvailable) {
    return;
  }

  if (rep.LastFailMissing == missingOffsets.size() && rep.LastFailMask == rep.Mask) {
    return;
  }

  if (_Session) {
    _Session->AddRecoverAttempt();
  }

  std::vector<std::vector<uint8_t>> known;
  std::vector<std::vector<uint8_t>> rows;
  known.reserve(srcCount);
  rows.reserve(srcCount);
  for (uint32_t idx = 0; idx < srcCount; ++idx) {
    const uint32_t seq = (bid + idx * step) & kSeqMask;
    const auto& slot = _RsSrcs.at(seq & (kRsSrcSlots - 1U));
    if (!(slot.Valid && slot.Seq == seq)) {
      continue;
    }
    std::vector<uint8_t> paddedSym(symSize, 0);
    const std::size_t len = slot.Payload.size();
    paddedSym[0] = static_cast<uint8_t>((len >> 8U) & 0xFFU);
    paddedSym[1] = static_cast<uint8_t>(len & 0xFFU);
    std::ranges::copy(slot.Payload, paddedSym.begin() + 2);
    known.push_back(std::move(paddedSym));

    std::vector<uint8_t> unitRow(srcCount, 0);
    unitRow[idx] = 1U;
    rows.push_back(std::move(unitRow));
  }

  const auto repSpan = std::span<const uint8_t>(rep.Data);
  for (uint32_t repIdx = 0; repIdx < rep.Mask.size() * 8U && known.size() < srcCount; ++repIdx) {
    if ((rep.Mask.at(repIdx >> 3U) & (1U << (repIdx & 7U))) == 0U) {
      continue;
    }
    const std::size_t off = static_cast<std::size_t>(repIdx) * symSize;
    if (off + symSize > repSpan.size()) {
      continue;
    }
    const auto sub = repSpan.subspan(off, symSize);
    known.emplace_back(sub.begin(), sub.end());
    rows.push_back(RS256::RepairRow(srcCount, repIdx));
  }
  if (known.size() < srcCount) {
    return;
  }

  std::vector<std::vector<uint8_t>> recoveredSyms;
  if (!RS256::Decode(known, symSize, rows, recoveredSyms)) {
    rep.LastFailMissing = static_cast<uint32_t>(missingOffsets.size());
    rep.LastFailMask = rep.Mask;
    BOOST_LOG_TRIVIAL(warning) << "RsCodec recover failed for batch " << bid;
    if (_Session) {
      _Session->AddRecoverFailed();
    }
    return;
  }

  if (_Session) {
    _Session->AddRecoverSuccess(static_cast<uint32_t>(missingOffsets.size()));
  }
  bool needReorderFlush = false;
  for (const uint32_t missingIdx : missingOffsets) {
    const auto& recSym = recoveredSyms[missingIdx];
    if (recSym.size() < 2U) {
      continue;
    }
    const uint16_t recLen =
        static_cast<uint16_t>((static_cast<uint16_t>(recSym[0]) << 8U) | static_cast<uint16_t>(recSym[1]));
    if (static_cast<std::size_t>(recLen) + 2U > recSym.size()) {
      continue;
    }
    const uint32_t seq = (bid + missingIdx * step) & kSeqMask;
    auto& slot = _RsSrcs.at(seq & (kRsSrcSlots - 1U));
    slot.Seq = seq;
    slot.Valid = true;
    slot.Recovered = true;
    slot.Delivered = false;
    slot.ArrivedAt = now;
    const auto payloadSub = std::span<const uint8_t>(recSym).subspan(2, recLen);
    slot.Payload.assign(payloadSub.begin(), payloadSub.end());

    if (_Cfg.ReorderHoldMs == 0U) {
      EmitSlotPayload(slot, out);
    } else if (!_DeliverInit || SeqDiff24(seq, _NextDeliverSeq) < 0) {
      EmitSlotPayload(slot, out);
    } else {
      if (SeqDiff24(seq, _HoldMaxSeq) > 0) {
        _HoldMaxSeq = seq;
      }
      needReorderFlush = true;
    }
  }
  if (needReorderFlush) {
    FlushReorderBuffer(now, out);
  }
  rep.Completed = true;
  if (!rep.Data.empty()) {
    if (_RepairBufPool.size() < kMaxRepairPool) {
      rep.Data.clear();
      _RepairBufPool.push_back(std::move(rep.Data));
    } else {
      std::vector<uint8_t>().swap(rep.Data);
    }
  }
  UntrackActiveSlot(slotIdx);
}

} // namespace gh
