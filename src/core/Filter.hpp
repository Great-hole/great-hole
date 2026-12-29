#pragma once

#include <cstddef>
#include <system_error>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Packet.hpp"

namespace gh {

class Filter {
public:
  virtual ~Filter() = 0;
  virtual auto Pipe(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<std::error_code> = 0;

  virtual auto PipeReverse(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<std::error_code> {
    return Pipe(packet, cancel);
  }

  [[nodiscard]] virtual auto GetRequiredHeadroom(bool /*reverse*/ = false) const -> std::size_t { return 0; }
};

} // namespace gh
