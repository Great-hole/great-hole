#pragma once

#include <algorithm>
#include <cstdint>
#include <string>

namespace gh {

constexpr uint32_t kFecHardMaxSymbolSize = 2048U;

struct FecConfig {
  std::string Codec = "rs";
  uint32_t TimeoutMs = 4;            // Maximum batch accumulation window (ms)
  float Overhead = 0.15F;            // Minimum / initial repair redundancy ratio
  float MaxOverhead = 0.50F;         // Adaptive repair redundancy ceiling
  float RepeatRatio = 4.0F;          // Initial small-packet repeat ratio (copies = 1 + ceil(ratio))
  float RepeatRatioMin = 1.0F;       // Minimum small-packet repeat ratio
  float RepeatRatioMax = 5.0F;       // Maximum small-packet repeat ratio
  uint32_t SymbolSize = 0;           // Max RS symbol size in bytes (0 = auto from Mtu)
  uint32_t Mtu = 1500;               // Transport MTU for auto symbol sizing
  uint32_t MaxBatch = 200;           // Maximum source shards per RS batch (1..254)
  uint8_t InterleaveDepth = 1;       // Interleaved RS lanes 1..8 (1 = disabled)
  uint32_t ReorderHoldMs = 0;        // Bounded gap holdback in ms (0 = immediate delivery)
  uint32_t PingIntervalMs = 1000;    // Control PING interval in ms (0 = disabled)
  uint32_t FeedbackTimeoutMs = 2000; // Max silence before standalone FEEDBACK frame (ms)
  uint32_t FeedbackStaleMs = 10000;  // Peer feedback staleness window (ms)
  uint32_t PingLossThreshold = 5;    // Consecutive unanswered PING threshold
  uint32_t DecodeTimeoutMs = 200;    // Incomplete batch retention window (ms)

  // Adaptive overhead controller configuration
  uint8_t Algo = 1;               // OverheadAlgo index 0..7 (1 = EWMA+Static, 6 = BurstAware)
  uint32_t LossWindowGroups = 50; // Groups per raw wire loss update
  float LossAlpha = 0.1F;         // EWMA smoothing factor
  float SafetyMargin = 0.01F;     // Minimum safety margin above estimated loss
  float LossDeadband = -1.0F;     // <0 = disabled; >=0: suppress repairs while peer loss <= deadband
};

[[nodiscard]] inline auto ComputeMaxSymbolSize(const FecConfig& cfg) -> uint32_t {
  uint32_t symSize = cfg.SymbolSize;
  if (symSize == 0U) {
    symSize = (cfg.Mtu > 48U) ? (cfg.Mtu - 48U) : 64U;
    symSize = std::max<uint32_t>(symSize, 64U);
  }
  return std::clamp<uint32_t>(symSize, 4U, kFecHardMaxSymbolSize);
}

} // namespace gh
