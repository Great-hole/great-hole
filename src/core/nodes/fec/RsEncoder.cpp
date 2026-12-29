#include "RsEncoder.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "AdaptiveOverhead.hpp"
#include "FecConfig.hpp"
#include "FecProtocol.hpp"
#include "FecSession.hpp"
#include "Packet.hpp"
#include "RS256.hpp"

namespace gh {

RsEncoder::RsEncoder(gsl::not_null<std::shared_ptr<FecSession>> session,
                     gsl::not_null<std::shared_ptr<AdaptiveOverhead>> overheadCtrl)
    : _Session(std::move(session)), _OverheadCtrl(std::move(overheadCtrl)),
      _LastAppliedOverhead(_Session->GetConfig().Overhead) {
  _InterleaveStride = std::clamp<uint8_t>(Config().InterleaveDepth, 1U, kMaxInterleave);
  ResetLaneStagger(0);
}

auto RsEncoder::OnPacket(Packet packet, TimePoint now) -> Output {
  Output out;
  EncodePacket(std::move(packet), out.Packets, now);
  if (!out.Packets.empty()) {
    _LastOutboundTime = now;
  }
  out.NextDeadline = ComputeNextDeadline(now);
  return out;
}

auto RsEncoder::OnTimer(TimePoint now) -> Output {
  Output out;
  const std::size_t prevOutSize = out.Packets.size();
  const auto batchTimeout = std::chrono::milliseconds(Config().TimeoutMs);
  const uint32_t maxBatch = std::clamp<uint32_t>(Config().MaxBatch, 1U, 254U);
  for (uint8_t laneIdx = 0; laneIdx < _InterleaveStride; ++laneIdx) {
    auto& lane = _Lanes.at(laneIdx);
    if (lane.Active && (now - lane.StartTime) >= batchTimeout) {
      _Session->AddBatchFlushTimeout();
      SendRsRepair(lane.Batch, lane.StartSeq, _InterleaveStride, now);
      lane.Batch.clear();
      lane.Active = false;
      lane.TargetBatch = maxBatch;
    }
  }
  const uint32_t repairMaxAge = std::max<uint32_t>(_Session->EffectiveDecodeTimeoutMs() / 2U, 150U);
  DrainPacedQueue(_PendingRepairs, _LastRepairSend, 1000, repairMaxAge, now, out.Packets);
  DrainPacedQueue(_PendingSmall, _LastSmallSend, 2000, 120, now, out.Packets);
  EmitControlFrames(now, out.Packets);
  if (out.Packets.size() > prevOutSize) {
    _LastOutboundTime = now;
  }
  out.NextDeadline = ComputeNextDeadline(now);
  return out;
}

auto RsEncoder::ComputeNextDeadline(TimePoint now) const -> std::optional<TimePoint> {
  std::optional<TimePoint> earliest;
  auto updateMin = [&](TimePoint tp) {
    if (!earliest.has_value() || tp < *earliest) {
      earliest = tp;
    }
  };

  if (_Session->HasPendingEcho()) {
    return now;
  }
  if (_Session->HasPendingLossNotify()) {
    updateMin(_LastControlNotifyTime.has_value() ? (*_LastControlNotifyTime + std::chrono::milliseconds(100)) : now);
  }

  const auto batchTimeout = std::chrono::milliseconds(Config().TimeoutMs);
  for (uint8_t laneIdx = 0; laneIdx < _InterleaveStride; ++laneIdx) {
    const auto& lane = _Lanes.at(laneIdx);
    if (lane.Active) {
      updateMin(lane.StartTime + batchTimeout);
    }
  }

  if (!_PendingRepairs.empty()) {
    updateMin(_LastRepairSend.has_value() ? (*_LastRepairSend + std::chrono::microseconds(1000)) : now);
  }
  if (!_PendingSmall.empty()) {
    updateMin(_LastSmallSend.has_value() ? (*_LastSmallSend + std::chrono::microseconds(2000)) : now);
  }

  if (Config().PingIntervalMs > 0U) {
    updateMin(_LastPingTime.has_value() ? (*_LastPingTime + std::chrono::milliseconds(Config().PingIntervalMs)) : now);
  }
  if (Config().FeedbackTimeoutMs > 0U && _LastOutboundTime.has_value()) {
    updateMin(*_LastOutboundTime + std::chrono::milliseconds(Config().FeedbackTimeoutMs));
  }
  return earliest;
}

void RsEncoder::ResetLaneStagger(uint8_t startLane) {
  const uint32_t maxBatch = std::clamp<uint32_t>(Config().MaxBatch, 1U, 254U);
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

auto RsEncoder::CurrentFeedbackByte() const -> uint8_t {
  return EncodeFeedbackLossByte(_Session->GetLocalLossRate());
}

void RsEncoder::DrainPacedQueue(std::deque<QueuedPacket>& queue, std::optional<TimePoint>& lastSend,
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

void RsEncoder::EmitControlFrames(TimePoint now, std::vector<Packet>& out) {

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
        (Config().FeedbackTimeoutMs > 0U) && _LastOutboundTime.has_value() &&
        std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastOutboundTime.value()).count() >=
            static_cast<int64_t>(Config().FeedbackTimeoutMs);
    if ((notifyRateReady && _Session->ConsumePendingLossNotify()) || quietTimeoutDue) {
      out.push_back(BuildFecFeedbackPacket(fbByte, false, 0U, burstX10, lossGen));
      _Session->AddEncControl();
      _LastControlNotifyTime = now;
      _LastOutboundTime = now;
    }
  }

  if (Config().PingIntervalMs > 0U) {
    const bool pingDue = !_LastPingTime.has_value() ||
                         std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastPingTime.value()).count() >=
                             static_cast<int64_t>(Config().PingIntervalMs);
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

  if (Config().FeedbackStaleMs > 0U && _Session->HasPeerFeedback()) {
    const auto staleMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(now - _Session->GetLastPeerFeedbackTime()).count();
    if (staleMs >= static_cast<int64_t>(Config().FeedbackStaleMs)) {
      const bool shouldCount =
          !_LastStaleCheckTime.has_value() ||
          std::chrono::duration_cast<std::chrono::milliseconds>(now - _LastStaleCheckTime.value()).count() >=
              static_cast<int64_t>(Config().FeedbackStaleMs);
      if (shouldCount) {
        _LastStaleCheckTime = now;
        _Session->AddFeedbackStaleTimeout();
      }
    }
  }
}

void RsEncoder::MaybeUpdateOverheadCtrl(TimePoint now) {
  if (!_Session->HasPeerFeedback()) {
    return;
  }

  if (Config().FeedbackStaleMs > 0U) {
    const auto staleMs =
        std::chrono::duration_cast<std::chrono::milliseconds>(now - _Session->GetLastPeerFeedbackTime()).count();
    if (staleMs >= static_cast<int64_t>(Config().FeedbackStaleMs)) {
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
    _OverheadCtrl->Update(sample);
    _LastOverheadUpdate = now;
    _LastPeerLossGen = curGen;
    _LastFedPeerLoss = sample;
  }
}

void RsEncoder::EncodePacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now) {
  const uint32_t maxSymSize = MaxSymbolSize(Config());
  const std::size_t payloadLen = pkt.DataSize();
  if (payloadLen == 0U || payloadLen > 65535U) {
    return;
  }
  const uint8_t fbByte = CurrentFeedbackByte();

  // Small packets (< 256B) or packets exceeding RS symbol capacity: direct small-frame emission
  // with copy 0 synchronous and extra copies paced out over Tick().
  if (payloadLen + 2U > maxSymSize || payloadLen < 256U) {
    _Session->AddEncSmall();
    MaybeUpdateOverheadCtrl(now);
    float adaptiveRatio = Config().RepeatRatio;
    if (Config().LossDeadband >= 0.0F && _Session->GetPeerLossRate() <= Config().LossDeadband) {
      adaptiveRatio = Config().RepeatRatioMin;
    } else {
      float curOh = std::clamp(_OverheadCtrl->GetOverhead(), Config().Overhead, Config().MaxOverhead);
      const float effLoss = _OverheadCtrl->GetEffectiveLoss();
      if (effLoss > 0.001F) {
        const float peerBurst = _Session->GetPeerBurstLen();
        const uint32_t refRepairs =
            AdaptiveOverhead::ComputeFiniteBlockRepairs(10U, effLoss, peerBurst, Config().Overhead, Config().MaxOverhead);
        curOh = std::clamp(std::max(curOh, static_cast<float>(refRepairs) / 10.0F), Config().Overhead, Config().MaxOverhead);
      }
      const float denom = std::max(Config().MaxOverhead - Config().SafetyMargin, 0.01F);
      const float frac = std::clamp((curOh - Config().SafetyMargin) / denom, 0.0F, 1.0F);
      adaptiveRatio = Config().RepeatRatioMin + (Config().RepeatRatioMax - Config().RepeatRatioMin) * frac;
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
  _Session->AddEncSource();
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
  const bool timedOut = (now - lane.StartTime) >= std::chrono::milliseconds(Config().TimeoutMs);
  if (full || timedOut) {
    if (full) {
      _Session->AddBatchFlushFull();
    } else {
      _Session->AddBatchFlushTimeout();
    }
    SendRsRepair(lane.Batch, lane.StartSeq, _InterleaveStride, now);
    lane.Batch.clear();
    lane.Active = false;
    lane.TargetBatch = std::clamp<uint32_t>(Config().MaxBatch, 1U, 254U);
  }
}

void RsEncoder::SendRsRepair(const std::vector<Packet>& batch, uint32_t batchStartSeq, uint8_t stride, TimePoint now) {
  const auto srcCount = static_cast<uint32_t>(batch.size());
  if (srcCount == 0U || srcCount >= 255U) {
    return;
  }
  const uint8_t clampedStride = std::clamp<uint8_t>(stride, 1U, kMaxInterleave);

  MaybeUpdateOverheadCtrl(now);

  if (Config().LossDeadband >= 0.0F && _Session->GetPeerLossRate() <= Config().LossDeadband) {
    _Session->AddDeadbandSuppression();
    return;
  }

  const float ctrlOh = _OverheadCtrl->GetOverhead();
  const float clampedOh = std::clamp(ctrlOh, Config().Overhead, Config().MaxOverhead);
  auto repairCount = static_cast<uint32_t>(std::ceil(static_cast<double>(srcCount) * clampedOh - 1e-5));
  bool hitMax = false;

  const float effLoss = _OverheadCtrl->GetEffectiveLoss();
  if (effLoss > 0.001F) {
    const float peerBurst = _Session->GetPeerBurstLen();
    const float effBurst = 1.0F + (peerBurst - 1.0F) / static_cast<float>(clampedStride);
    const uint32_t finiteRepairs = AdaptiveOverhead::ComputeFiniteBlockRepairs(
        srcCount, effLoss, effBurst, Config().Overhead, Config().MaxOverhead, 0.01F, hitMax);
    repairCount = std::max(repairCount, finiteRepairs);
  }

  const auto maxCfgRepairs = static_cast<uint32_t>(std::ceil(static_cast<double>(srcCount) * Config().MaxOverhead - 1e-5));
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
  batchSymSize = std::min(batchSymSize, MaxSymbolSize(Config()));

  _LastAppliedOverhead = static_cast<float>(repairCount) / static_cast<float>(srcCount);
  _Session->SetAppliedOverhead(_LastAppliedOverhead);
  _Session->AddEncRepair(repairCount);
  if (hitMax) {
    _Session->AddOverheadMaxHit();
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

} // namespace gh
