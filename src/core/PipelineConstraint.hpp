#pragma once

#include <algorithm>
#include <any>
#include <cstddef>
#include <expected>
#include <functional>
#include <limits>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <typeindex>
#include <utility>

#include "ErrorCode.hpp"
#include "Packet.hpp"

namespace gh {

template <typename Msg> struct MessageTraits;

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


struct PacketBatchConstraint {
  PacketConstraint PerPacket;
  std::size_t MaxBatchSize = 0;
};

template <> struct MessageTraits<std::span<Packet>> {
  using Constraint = PacketBatchConstraint;
  static constexpr const char* kTypeName = "Span<Packet>";

  static auto MergeForward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {
        .PerPacket = MessageTraits<Packet>::MergeForward(lhs.PerPacket, rhs.PerPacket),
        .MaxBatchSize = (lhs.MaxBatchSize == 0) ? rhs.MaxBatchSize
                        : (rhs.MaxBatchSize == 0) ? lhs.MaxBatchSize
                                                  : std::min(lhs.MaxBatchSize, rhs.MaxBatchSize),
    };
  }

  static auto MergeBackward(const Constraint& lhs, const Constraint& rhs) -> Constraint {
    return {
        .PerPacket = MessageTraits<Packet>::MergeBackward(lhs.PerPacket, rhs.PerPacket),
        .MaxBatchSize = (lhs.MaxBatchSize == 0) ? rhs.MaxBatchSize
                        : (rhs.MaxBatchSize == 0) ? lhs.MaxBatchSize
                                                  : std::min(lhs.MaxBatchSize, rhs.MaxBatchSize),
    };
  }

  static auto IsSatisfiable(const Constraint& constraint) -> ErrorCode {
    return MessageTraits<Packet>::IsSatisfiable(constraint.PerPacket);
  }

  static auto CheckMessage(const Constraint& constraint, const std::span<Packet>& batch) -> ErrorCode {
    if (constraint.MaxBatchSize != 0 && batch.size() > constraint.MaxBatchSize) {
      return std::make_error_code(std::errc::invalid_argument);
    }
    for (const auto& pkt : batch) {
      if (auto err = MessageTraits<Packet>::CheckMessage(constraint.PerPacket, pkt); err) {
        return err;
      }
    }
    return ErrorCode{};
  }
};

// Type-erased constraint wrapper used internally by PipelineGraph's DAG solver.
// Node authors interact with strongly typed MessageTraits<Msg>::Constraint instead.
class ConstraintBox {
public:
  template <typename Msg> static auto Make(typename MessageTraits<Msg>::Constraint value) -> ConstraintBox {
    using Constraint = typename MessageTraits<Msg>::Constraint;
    ConstraintBox box;
    box._Type = std::type_index(typeid(Msg));
    box._TypeName = MessageTraits<Msg>::kTypeName;
    box._Value = std::move(value);
    box._MergeForward = [](const std::any& lhs, const std::any& rhs) -> std::any {
      return MessageTraits<Msg>::MergeForward(std::any_cast<const Constraint&>(lhs),
                                              std::any_cast<const Constraint&>(rhs));
    };
    box._MergeBackward = [](const std::any& lhs, const std::any& rhs) -> std::any {
      return MessageTraits<Msg>::MergeBackward(std::any_cast<const Constraint&>(lhs),
                                               std::any_cast<const Constraint&>(rhs));
    };
    box._IsSatisfiable = [](const std::any& val) -> ErrorCode {
      return MessageTraits<Msg>::IsSatisfiable(std::any_cast<const Constraint&>(val));
    };
    return box;
  }

  template <typename Msg> static auto MakeDefault() -> ConstraintBox {
    return Make<Msg>(typename MessageTraits<Msg>::Constraint{});
  }

  [[nodiscard]] auto GetType() const -> std::type_index { return _Type; }
  [[nodiscard]] auto GetTypeName() const -> std::string_view { return _TypeName; }

  template <typename Msg> [[nodiscard]] auto TryGet() const -> const typename MessageTraits<Msg>::Constraint* {
    if (_Type != std::type_index(typeid(Msg))) {
      return nullptr;
    }
    return std::any_cast<typename MessageTraits<Msg>::Constraint>(&_Value);
  }

  template <typename Msg> [[nodiscard]] auto Get() const -> const typename MessageTraits<Msg>::Constraint& {
    if (_Type != std::type_index(typeid(Msg))) {
      throw std::runtime_error("ConstraintBox message type mismatch");
    }
    return std::any_cast<const typename MessageTraits<Msg>::Constraint&>(_Value);
  }

  [[nodiscard]] auto MergeForward(const ConstraintBox& other) const -> std::expected<ConstraintBox, ErrorCode> {
    if (_Type != other._Type) {
      return std::unexpected(std::make_error_code(std::errc::invalid_argument));
    }
    ConstraintBox merged = *this;
    merged._Value = _MergeForward(_Value, other._Value);
    return merged;
  }

  [[nodiscard]] auto MergeBackward(const ConstraintBox& other) const -> std::expected<ConstraintBox, ErrorCode> {
    if (_Type != other._Type) {
      return std::unexpected(std::make_error_code(std::errc::invalid_argument));
    }
    ConstraintBox merged = *this;
    merged._Value = _MergeBackward(_Value, other._Value);
    return merged;
  }

  [[nodiscard]] auto IsSatisfiable() const -> ErrorCode { return _IsSatisfiable ? _IsSatisfiable(_Value) : ErrorCode{}; }

private:
  ConstraintBox() = default;

  std::type_index _Type{typeid(void)};
  std::string_view _TypeName;
  std::any _Value;
  std::function<std::any(const std::any&, const std::any&)> _MergeForward;
  std::function<std::any(const std::any&, const std::any&)> _MergeBackward;
  std::function<ErrorCode(const std::any&)> _IsSatisfiable;
};

} // namespace gh
