#pragma once

#include <algorithm>
#include <cstddef>
#include <limits>
#include <utility>

#include "ErrorCode.hpp"
#include "Packet.hpp"
#include "PipelineConstraint.hpp"

namespace gh {

struct PacketConstraint {
  std::size_t RequiredHeadroom = 0;
  std::size_t AvailableHeadroom = std::numeric_limits<std::size_t>::max();
};

template <> struct MessageTraits<Packet> {
  using Constraint = PacketConstraint;
  static constexpr const char* kTypeName = "Packet";

  static auto MergeForward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {
        .RequiredHeadroom = std::max(lhs.RequiredHeadroom, rhs.RequiredHeadroom),
        .AvailableHeadroom = std::min(lhs.AvailableHeadroom, rhs.AvailableHeadroom),
    };
  }

  static auto MergeBackward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {
        .RequiredHeadroom = std::max(lhs.RequiredHeadroom, rhs.RequiredHeadroom),
        .AvailableHeadroom = std::min(lhs.AvailableHeadroom, rhs.AvailableHeadroom),
    };
  }

  static auto IsSatisfiable(const Constraint& constraint) -> ErrorCode {
    if (constraint.AvailableHeadroom < constraint.RequiredHeadroom) {
      return Error(AppErrorCategory::kInvalidPacketReserved);
    }
    return ErrorCode{};
  }

  static auto CheckMessage(const Constraint& constraint, const Packet& packet) -> ErrorCode {
    if (packet.FrontSpace() < constraint.RequiredHeadroom) {
      return Error(AppErrorCategory::kInvalidPacketReserved);
    }
    return ErrorCode{};
  }

  static void EnsureMessage(const Constraint& constraint, Packet& packet) {
    if (constraint.RequiredHeadroom == 0 || packet.FrontSpace() >= constraint.RequiredHeadroom) {
      return;
    }
    Packet padded(packet.DataSize(), constraint.RequiredHeadroom);
    std::ranges::copy(packet.Data(), padded.Data().begin());
    if (packet.HasMark()) {
      padded.SetMark(packet._Mark);
    }
    packet = std::move(padded);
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
