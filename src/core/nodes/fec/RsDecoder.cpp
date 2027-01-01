#include "RsDecoder.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "FecConfig.hpp"
#include "FecProtocol.hpp"
#include "FecSession.hpp"
#include "Packet.hpp"
#include "RS256.hpp"

namespace gh {

RsDecoder::RsDecoder(gsl::not_null<std::shared_ptr<FecSession>> session)
    : _Session(std::move(session)), _RsSrcs(kRsSrcSlots), _RsRepairs(kRsRepairSlots) {
  _ActiveRepairSlots.reserve(64);
  _RepairBufPool.reserve(kMaxRepairPool);
}

auto RsDecoder::OnPacket(Packet packet, TimePoint now) -> Output {
  Output out;
  DecodePacket(std::move(packet), out.Packets, now);
  out.NextDeadline = ComputeNextDeadline(now);
  return out;
}

auto RsDecoder::OnTimer(TimePoint now) -> Output {
  Output out;
  if (!_LastCleanupTick.has_value() ||
      std::chrono::duration_cast<std::chrono::microseconds>(now - _LastCleanupTick.value()).count() >= 1000) {
    _LastCleanupTick = now;
    FlushIdleWireTracker(now);
    UpdateLossRate(now);
    CleanupStaleBatches(now, out.Packets);
    if (Config().ReorderHoldMs > 0U) {
      FlushReorderBuffer(now, out.Packets);
    }
  }
  out.NextDeadline = ComputeNextDeadline(now);
  return out;
}

auto RsDecoder::ComputeNextDeadline(TimePoint now) const -> std::optional<TimePoint> {
  const bool hasPendingWireEval = _WireInit && (_WireEvalSeq != ((_WireMaxSeq + 1U) & kSeqMask));
  if (!_ActiveRepairSlots.empty() || _GapActive || hasPendingWireEval) {
    return now + std::chrono::milliseconds(2);
  }
  return std::nullopt;
}

void RsDecoder::FinalizeWireSeq(uint32_t seq) {
  const bool received = GetWireBit(seq);
  ++_WinTotal;
  if (!received) {
    ++_WinLost;
    ++_CurBurst;
    _WinMaxBurst = std::max(_WinMaxBurst, _CurBurst);
    _Session->AddDecMissingWire();
  } else if (_CurBurst > 0U) {
    _WinBurstSum += _CurBurst;
    ++_WinBurstCount;
    _CurBurst = 0;
  }
  _WireEvalSeq = (seq + 1U) & kSeqMask;
}

void RsDecoder::RecordWireSource(uint32_t seq, TimePoint now) {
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
        _Session->AddDecMissingWire(gap);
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

void RsDecoder::FlushIdleWireTracker(TimePoint now) {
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

void RsDecoder::UpdateLossRate(TimePoint now) {

  const uint32_t cfgGroups = (Config().LossWindowGroups > 0U) ? Config().LossWindowGroups : 50U;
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

void RsDecoder::ReleaseRepairSlot(uint32_t slotIdx) {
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

void RsDecoder::TrackActiveSlot(uint32_t slotIdx) {
  if (std::ranges::find(_ActiveRepairSlots, slotIdx) == _ActiveRepairSlots.end()) {
    _ActiveRepairSlots.push_back(slotIdx);
  }
}

void RsDecoder::UntrackActiveSlot(uint32_t slotIdx) {
  auto iter = std::ranges::find(_ActiveRepairSlots, slotIdx);
  if (iter != _ActiveRepairSlots.end()) {
    *iter = _ActiveRepairSlots.back();
    _ActiveRepairSlots.pop_back();
  }
}

void RsDecoder::DecodePacket(Packet&& pkt, std::vector<Packet>& out, TimePoint now) {
  const auto parsedOpt = ParseFecFrame(pkt.Data());
  if (!parsedOpt.has_value()) {
    return;
  }
  const auto& parsed = parsedOpt.value();

  if (parsed.FeedbackLossByte <= kFecMaxFeedbackByte) {
    _Session->RecordPeerFeedbackByte(DecodeFeedbackLossByte(parsed.FeedbackLossByte), now);
  }

  if (parsed.Type == FecFrameType::kPing) {
    const auto& ping = std::get<FecPingFrameView>(parsed.Body);
    _Session->AddDecControl();
    _Session->QueueFeedbackEcho(ping.TimestampUs);
    return;
  }

  if (parsed.Type == FecFrameType::kFeedback) {
    const auto& feedback = std::get<FecFeedbackFrameView>(parsed.Body);
    _Session->AddDecControl();
    if (feedback.HasEcho) {
      _Session->RecordPingEchoReply(feedback.EchoTimestampUs, now);
    }
    const float burstLen = std::max(1.0F, static_cast<float>(feedback.BurstLenX10) / 10.0F);
    _Session->RecordPeerExtendedFeedback(burstLen, feedback.LossGen);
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
    if (symSize < 2U || symSize > MaxSymbolSize(Config())) {
      return;
    }

    const uint32_t slotIdx = bid & (kRsRepairSlots - 1U);
    auto& rep = _RsRepairs.at(slotIdx);
    if (rep.Valid && rep.Bid == bid && rep.Completed) {
      return;
    }
    if (!rep.Valid || rep.Bid != bid || rep.SymSize != symSize) {
      if (rep.Valid && !rep.Completed) {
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
    _Session->AddDecSmall();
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
      _Session->AddDecDuplicate();
      return;
    }
    Packet outPkt(smallView.Payload.size());
    std::ranges::copy(smallView.Payload, outPkt.Data().begin());
    out.push_back(std::move(outPkt));
    return;
  }

  // FecFrameType::kSource
  const auto& srcView = std::get<FecSourceFrameView>(parsed.Body);
  const uint32_t maxSymSize = MaxSymbolSize(Config());
  if (static_cast<uint32_t>(srcView.PayloadLen) + 2U > maxSymSize) {
    return;
  }
  const uint32_t seq = srcView.Seq & kSeqMask;

  // Record raw wire arrival BEFORE any recovery/dedup logic so loss feedback is never masked.
  RecordWireSource(seq, now);
  _Session->AddDecSource();

  auto& slot = _RsSrcs.at(seq & (kRsSrcSlots - 1U));
  const auto dupFreshWindow = std::chrono::milliseconds(std::max<uint32_t>(_Session->EffectiveDecodeTimeoutMs() * 2U, 2000U));
  const bool slotIsFresh = (now - slot.ArrivedAt) < dupFreshWindow;
  if (slot.Valid && slot.Seq == seq && slotIsFresh) {
    if (slot.Recovered) {
      _Session->AddReorderEarly();
    } else {
      _Session->AddDecDuplicate();
    }
    return;
  }

  slot.Seq = seq;
  slot.Valid = true;
  slot.Recovered = false;
  slot.Delivered = false;
  slot.ArrivedAt = now;
  slot.Payload.assign(srcView.Payload.begin(), srcView.Payload.end());

  if (Config().ReorderHoldMs == 0U) {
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

void RsDecoder::EmitSlotPayload(RsSrcSlot& slot, std::vector<Packet>& out) {
  if (slot.Delivered || !slot.Valid) {
    return;
  }
  slot.Delivered = true;
  Packet outPkt(slot.Payload.size());
  std::ranges::copy(slot.Payload, outPkt.Data().begin());
  out.push_back(std::move(outPkt));
}

void RsDecoder::FlushReorderBuffer(TimePoint now, std::vector<Packet>& out) {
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

  const auto holdLimit = std::chrono::milliseconds(Config().ReorderHoldMs);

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

void RsDecoder::CleanupStaleBatches(TimePoint now, std::vector<Packet>& out) {
  const auto timeout = std::chrono::milliseconds(_Session->EffectiveDecodeTimeoutMs());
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
    _Session->AddDecodeTimeoutCleanup();
    _Session->AddRecoverAbandoned();
    ReleaseRepairSlot(slotIdx);
  }
}

void RsDecoder::RsTryRecover(uint32_t bid, uint32_t srcCount, uint8_t stride, TimePoint now, std::vector<Packet>& out) {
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

  _Session->AddRecoverAttempt();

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
    BOOST_LOG_TRIVIAL(warning) << "RsDecoder recover failed for batch " << bid;
    _Session->AddRecoverFailed();
    return;
  }

  _Session->AddRecoverSuccess(static_cast<uint32_t>(missingOffsets.size()));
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

    if (Config().ReorderHoldMs == 0U) {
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
