#include "FecSession.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <utility>

#include "PacketOperatorNode.hpp"

namespace gh {

FecSession::FecSession(FecConfig cfg) : _Config(std::move(cfg)) { _Metrics.AppliedOverhead = _Config.Overhead; }

void FecSession::PublishLocalLoss(float rawLossRate, float burstLen, bool notifyPeer) {
  _Metrics.MeasuredWireLossRate = rawLossRate;
  _Metrics.MeasuredBurstLen = burstLen;
  ++_LatestLossGen;
  if (notifyPeer) {
    _PendingLossNotify = true;
    WakeEncoder();
  }
}

void FecSession::RecordPeerFeedbackByte(float lossRate, TimePoint now) {
  _Metrics.PeerLossRate = lossRate;
  _LastPeerFeedbackTime = now;
  _HasPeerFeedback = true;
}

void FecSession::RecordPeerExtendedFeedback(float burstLen, uint8_t lossGen) {
  _Metrics.PeerBurstLen = burstLen;
  _PeerLossGen = lossGen;
}

void FecSession::SetPeerFeedbackForTest(float lossRate, float burstLen, uint8_t lossGen, TimePoint now) {
  RecordPeerFeedbackByte(lossRate, now);
  RecordPeerExtendedFeedback(burstLen, lossGen);
}

void FecSession::QueueFeedbackEcho(uint64_t pingTimestampUs) {
  _PendingEchoTimestampUs = pingTimestampUs;
  _HasPendingEcho = true;
  WakeEncoder();
}

auto FecSession::ConsumePendingEcho(uint64_t& outEchoUs) -> bool {
  if (!_HasPendingEcho) {
    return false;
  }
  _HasPendingEcho = false;
  outEchoUs = _PendingEchoTimestampUs;
  return true;
}

auto FecSession::ConsumePendingLossNotify() -> bool {
  if (!_PendingLossNotify) {
    return false;
  }
  _PendingLossNotify = false;
  return true;
}

void FecSession::RecordPingSent(uint64_t sentTimestampUs) {
  if (_AwaitingPingReply) {
    ++_Metrics.ConsecutivePingLost;
  }
  _AwaitingPingReply = true;
  _LastPingSentUs = sentTimestampUs;
}

void FecSession::RecordPingEchoReply(uint64_t echoTimestampUs, TimePoint now) {
  const auto nowUs =
      static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count());
  if (nowUs >= echoTimestampUs) {
    const uint64_t sampleUs = nowUs - echoTimestampUs;
    const uint64_t prevUs = _Metrics.RttEwmaUs;
    _Metrics.RttEwmaUs = (prevUs == 0U) ? sampleUs : ((prevUs * 7U + sampleUs) / 8U);
  }
  _AwaitingPingReply = false;
  _Metrics.ConsecutivePingLost = 0;
}

auto FecSession::EffectiveDecodeTimeoutMs() const -> uint32_t {
  uint32_t baseMs = std::max<uint32_t>(_Config.DecodeTimeoutMs, 20U);
  const uint64_t rttUs = _Metrics.RttEwmaUs;
  if (rttUs > 0U) {
    const auto rttScaledMs = static_cast<uint32_t>(std::min<uint64_t>(((rttUs * 3U) / 1000U) + 40U, 2000U));
    baseMs = std::max(baseMs, rttScaledMs);
  }
  return baseMs;
}

void FecSession::WakeEncoder() {
  if (auto locked = _EncoderNode.lock()) {
    locked->Wake();
  }
}

} // namespace gh
