#include "MultiConnScheduler.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace gh {

namespace {

[[nodiscard]] auto Mix64(uint64_t val) noexcept -> uint64_t {
  val = (val ^ (val >> 30U)) * 0xbf58476d1ce4e5b9ULL;
  val = (val ^ (val >> 27U)) * 0x94d049bb133111ebULL;
  return val ^ (val >> 31U);
}

[[nodiscard]] auto ReadU16BE(std::span<const uint8_t> buf, std::size_t offset) noexcept -> uint16_t {
  return static_cast<uint16_t>((static_cast<uint16_t>(buf[offset]) << 8U) | static_cast<uint16_t>(buf[offset + 1U]));
}

} // namespace

auto ParseFlowAffinity(std::string_view text) -> FlowAffinity {
  if (text == "5tuple" || text == "flow" || text == "sticky") {
    return FlowAffinity::kFiveTuple;
  }
  if (text == "least_unsent" || text == "least" || text == "least_inflight") {
    return FlowAffinity::kLeastUnsent;
  }
  if (text == "round_robin" || text == "rr") {
    return FlowAffinity::kRoundRobin;
  }
  throw std::invalid_argument("unknown flow affinity '" + std::string(text) + "'");
}

auto ClassifyTunnelPacket(std::span<const uint8_t> pkt) noexcept -> FlowClassification {
  FlowClassification res{};
  if (pkt.size() < 20U) {
    res.IsPriority = true;
    return res;
  }

  uint64_t hash = 0xcbf29ce484222325ULL;
  auto fold = [&hash](std::span<const uint8_t> bytes) noexcept {
    for (const uint8_t byte : bytes) {
      hash ^= byte;
      hash *= 0x100000001b3ULL;
    }
  };

  const uint8_t version = static_cast<uint8_t>(pkt[0] >> 4U);
  if (version == 4U) {
    const auto ihl = static_cast<std::size_t>(pkt[0] & 0x0FU) * 4U;
    const uint16_t totalLen = ReadU16BE(pkt, 2U);
    if (ihl >= 20U && pkt.size() >= ihl && totalLen == pkt.size()) {
      res.IsValidIp = true;
      res.L4Proto = pkt[9];
      fold(pkt.subspan(9U, 1U));
      fold(pkt.subspan(12U, 8U));
      if (pkt.size() >= ihl + 4U && (res.L4Proto == 6U || res.L4Proto == 17U)) {
        fold(pkt.subspan(ihl, 4U));
      }
      res.Hash = static_cast<uint32_t>(Mix64(hash));
      res.IsPriority = ((res.L4Proto == 1U || res.L4Proto == 6U) && pkt.size() <= 160U);
      return res;
    }
  } else if (version == 6U && pkt.size() >= 40U) {
    const uint16_t payloadLen = ReadU16BE(pkt, 4U);
    if (static_cast<std::size_t>(40U) + payloadLen == pkt.size()) {
      res.IsValidIp = true;
      res.L4Proto = pkt[6];
      fold(pkt.subspan(1U, 3U));
      fold(pkt.subspan(6U, 1U));
      fold(pkt.subspan(8U, 32U));
      if (pkt.size() >= 44U && (res.L4Proto == 6U || res.L4Proto == 17U)) {
        fold(pkt.subspan(40U, 4U));
      }
      res.Hash = static_cast<uint32_t>(Mix64(hash));
      res.IsPriority = ((res.L4Proto == 58U || res.L4Proto == 6U) && pkt.size() <= 160U);
      return res;
    }
  }

  return res;
}

} // namespace gh
