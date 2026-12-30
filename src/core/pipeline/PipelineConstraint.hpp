#pragma once

#include <any>
#include <expected>
#include <functional>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <typeindex>
#include <utility>

#include "ErrorCode.hpp"

namespace gh {

template <typename Msg> struct MessageTraits;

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
    box._Resolve = [](const std::any& forward, const std::any& backward) -> std::any {
      return MessageTraits<Msg>::Resolve(std::any_cast<const Constraint&>(forward),
                                         std::any_cast<const Constraint&>(backward));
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

  [[nodiscard]] auto Resolve(const ConstraintBox& backward) const -> std::expected<ConstraintBox, ErrorCode> {
    if (_Type != backward._Type) {
      return std::unexpected(std::make_error_code(std::errc::invalid_argument));
    }
    ConstraintBox resolved = *this;
    resolved._Value = _Resolve(_Value, backward._Value);
    return resolved;
  }

  [[nodiscard]] auto IsSatisfiable() const -> ErrorCode { return _IsSatisfiable ? _IsSatisfiable(_Value) : ErrorCode{}; }

private:
  ConstraintBox() = default;

  std::type_index _Type{typeid(void)};
  std::string_view _TypeName;
  std::any _Value;
  std::function<std::any(const std::any&, const std::any&)> _MergeForward;
  std::function<std::any(const std::any&, const std::any&)> _MergeBackward;
  std::function<std::any(const std::any&, const std::any&)> _Resolve;
  std::function<ErrorCode(const std::any&)> _IsSatisfiable;
};

} // namespace gh
