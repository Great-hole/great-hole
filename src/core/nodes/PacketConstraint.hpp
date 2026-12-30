#pragma once

#include <algorithm>
#include <cstddef>

#include "ErrorCode.hpp"
#include "Packet.hpp"
#include "PipelineConstraint.hpp"

namespace gh {

// Edge-boundary headroom contract for a directed Packet edge (u -> v), measured
// after producer framing/stripping and before consumer framing.
struct PacketConstraint {
  // Minimum FrontSpace() required by downstream consumers at this edge boundary.
  std::size_t RequiredHeadroom = 0;

  // Minimum FrontSpace() inherently guaranteed by the producer at this edge boundary
  // with zero extra reservation (e.g., bytes freed by stripping a mux header via PopFront).
  std::size_t GuaranteedHeadroom = 0;

  [[nodiscard]] constexpr auto ExtraReservationNeeded() const -> std::size_t {
    return RequiredHeadroom > GuaranteedHeadroom ? RequiredHeadroom - GuaranteedHeadroom : 0;
  }
};

template <> struct MessageTraits<Packet> {
  using Constraint = PacketConstraint;
  static constexpr const char* kTypeName = "Packet";

  static auto MergeForward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {
        .RequiredHeadroom = std::max(lhs.RequiredHeadroom, rhs.RequiredHeadroom),
        .GuaranteedHeadroom = std::min(lhs.GuaranteedHeadroom, rhs.GuaranteedHeadroom),
    };
  }

  static auto MergeBackward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {
        .RequiredHeadroom = std::max(lhs.RequiredHeadroom, rhs.RequiredHeadroom),
        .GuaranteedHeadroom = std::min(lhs.GuaranteedHeadroom, rhs.GuaranteedHeadroom),
    };
  }

  static auto Resolve(const Constraint& forward, const Constraint& backward) -> Constraint {
    return {
        .RequiredHeadroom = std::max(forward.RequiredHeadroom, backward.RequiredHeadroom),
        .GuaranteedHeadroom = forward.GuaranteedHeadroom,
    };
  }

  static auto IsSatisfiable(const Constraint& /*constraint*/) -> ErrorCode { return ErrorCode{}; }

  static auto CheckMessage(const Constraint& constraint, const Packet& packet) -> ErrorCode {
    if (packet.FrontSpace() < constraint.RequiredHeadroom) {
      return Error(AppErrorCategory::kInvalidPacketReserved);
    }
    return ErrorCode{};
  }

  static void EnsureMessage(const Constraint& constraint, Packet& packet) {
    packet.EnsureFrontSpace(constraint.RequiredHeadroom);
  }

  static auto Clone(const Packet& src) -> Packet {
    Packet copy(src._Length, src._Offset);
    auto srcSpan = src.Data();
    auto dstSpan = copy.Data();
    std::ranges::copy(srcSpan, dstSpan.begin());
    if (src.HasMark()) {
      copy.SetMark(src._Mark);
    }
    return copy;
  }
};

} // namespace gh
