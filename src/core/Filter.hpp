#pragma once

#include <cstddef>
#include <memory>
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
  // Returns an isolated stateful clone sharing immutable keys/options, or nullptr if stateless.
  [[nodiscard]] virtual auto Clone() const -> std::shared_ptr<Filter> { return nullptr; }
};

} // namespace gh
