#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace gh {

enum class FlowAffinity : uint8_t {
  kFiveTuple = 0,
  kLeastUnsent = 1,
  kRoundRobin = 2,
};

[[nodiscard]] auto ParseFlowAffinity(std::string_view text) -> FlowAffinity;

struct FlowClassification {
  uint32_t Hash = 0;
  uint8_t L4Proto = 0;
  bool IsPriority = false;
  bool IsValidIp = false;
};

// Classifies inner tunnel packets for multi-connection scheduling:
// - Validates exact IPv4 TotalLength and IPv6 PayloadLength so FEC or arbitrary binary frames
//   whose leading nibble happens to be 4 or 6 are never misclassified as raw IP packets.
// - Extracts 5-tuple hash for IPv4/IPv6 TCP/UDP and priority flag for small control packets.
[[nodiscard]] auto ClassifyTunnelPacket(std::span<const uint8_t> pkt) noexcept -> FlowClassification;

// 512-packet burst striper for non-IP / FEC frames across parallel transport connections.
// Rotates target connection every kBurstPackets so multi-connection pools achieve full aggregate
// BDP without per-packet reorder thrashing.
class NonIpBurstStriper final {
public:
  static constexpr uint32_t kDefaultBurstPackets = 512;

  explicit NonIpBurstStriper(uint32_t burstPackets = kDefaultBurstPackets) noexcept : _BurstPackets(burstPackets) {}

  [[nodiscard]] auto NextSlotIndex(std::size_t readyCount) noexcept -> std::size_t {
    if (readyCount <= 1U) {
      return 0U;
    }
    const std::size_t slot = _CurrentSlot % readyCount;
    ++_CountInBurst;
    if (_CountInBurst >= _BurstPackets) {
      _CountInBurst = 0;
      _CurrentSlot = (_CurrentSlot + 1U) % readyCount;
    }
    return slot;
  }

private:
  uint32_t _BurstPackets = kDefaultBurstPackets;
  uint32_t _CountInBurst = 0;
  std::size_t _CurrentSlot = 0;
};

} // namespace gh
