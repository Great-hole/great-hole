#pragma once

#include <stdexcept>
#include <vector>

#include "Filter.hpp"
#include "Packet.hpp"

namespace gh {

class FilterXor : public Filter {
public:
  explicit FilterXor(std::vector<char> key) : _Key(std::move(key)) {
    if (_Key.empty()) {
      throw std::invalid_argument("FilterXor key must not be empty");
    }
  }

  auto Pipe(Packet& p, Cancel& c) -> Omni::Fiber::Coroutine<std::error_code> override {
    for (std::size_t i = 0; i < p._Length; ++i) {
      p._Data.data()[p._Offset + i] ^= _Key[i % _Key.size()];
    }
    co_return std::error_code{};
  }

private:
  std::vector<char> _Key;
};

} // namespace gh
