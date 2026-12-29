#pragma once

#include <chrono>
#include <cstddef>
#include <optional>
#include <vector>

#include "Packet.hpp"

namespace gh {

// Pure synchronous, time-aware 1 -> 0..N packet algorithm interface.
// Implementations must never suspend (no co_await) and never own timers or read
// steady_clock::now() directly; time is injected via `now` so algorithms remain
// deterministic and trivially unit-testable.
class PacketOperator {
public:
  using TimePoint = std::chrono::steady_clock::time_point;
  using PacketList = std::vector<Packet>;

  struct Output {
    PacketList Packets;
    std::optional<TimePoint> NextDeadline; // std::nullopt = idle (no timer armed)
  };

  PacketOperator() = default;
  virtual ~PacketOperator() = default;

  PacketOperator(const PacketOperator&) = delete;
  auto operator=(const PacketOperator&) -> PacketOperator& = delete;
  PacketOperator(PacketOperator&&) = delete;
  auto operator=(PacketOperator&&) -> PacketOperator& = delete;

  // Process one incoming packet at `now`, returning 0..N emitted packets and the next deadline.
  [[nodiscard]] virtual auto OnPacket(Packet packet, TimePoint now) -> Output = 0;

  // Advance time-dependent state (batch flushes, pacing, reorder holdback, probes, RTOs).
  // Also invoked once on worker startup and immediately upon PacketOperatorNode::Wake().
  [[nodiscard]] virtual auto OnTimer(TimePoint now) -> Output = 0;

  // Optional hook notified when PipelineGraph resolves downstream packet headroom requirements,
  // allowing the operator to allocate emitted packets with headroom directly (avoiding copies).
  virtual void SetOutputHeadroom(std::size_t /*headroom*/) {}
};

} // namespace gh
