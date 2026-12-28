#include "WinDivertFakeTcpFilter.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/system/error_code.hpp>

namespace gh {

namespace {

[[nodiscard]] auto ParseCanonicalIpv4(const std::string& text, const char* fieldName)
    -> std::optional<boost::asio::ip::address_v4> {
  if (text.empty()) {
    return std::nullopt;
  }
  boost::system::error_code parseEc;
  const auto addr = boost::asio::ip::make_address_v4(text, parseEc);
  if (parseEc) {
    throw std::invalid_argument(std::string("WinDivertFakeTcpCarrier: invalid IPv4 ") + fieldName + ": " + text);
  }
  return addr;
}

[[nodiscard]] constexpr auto ReadU16BE(std::span<const uint8_t> src) noexcept -> uint16_t {
  return static_cast<uint16_t>((static_cast<uint16_t>(src[0]) << 8U) | static_cast<uint16_t>(src[1]));
}

[[nodiscard]] constexpr auto ReadU32BE(std::span<const uint8_t> src) noexcept -> uint32_t {
  return (static_cast<uint32_t>(src[0]) << 24U) | (static_cast<uint32_t>(src[1]) << 16U) |
         (static_cast<uint32_t>(src[2]) << 8U) | static_cast<uint32_t>(src[3]);
}

} // namespace

auto BuildWinDivertFakeTcpFilter(const WinDivertFakeTcpCarrierConfig& cfg) -> std::string {
  if (cfg.LocalPortMin == 0U || cfg.LocalPortMax == 0U || cfg.LocalPortMin > cfg.LocalPortMax) {
    throw std::invalid_argument("WinDivertFakeTcpCarrier: invalid LocalPortMin/LocalPortMax range");
  }

  const auto localAddr = ParseCanonicalIpv4(cfg.LocalIp, "LocalIp");
  const auto remoteAddr = ParseCanonicalIpv4(cfg.RemoteIp, "RemoteIp");

  std::string expr = "inbound and !impostor and ip and tcp";
  if (localAddr.has_value()) {
    expr += std::format(" and ip.DstAddr == {}", localAddr->to_string());
  }
  if (cfg.LocalPortMin == cfg.LocalPortMax) {
    expr += std::format(" and tcp.DstPort == {}", cfg.LocalPortMin);
  } else {
    expr += std::format(" and (tcp.DstPort >= {} and tcp.DstPort <= {})", cfg.LocalPortMin, cfg.LocalPortMax);
  }
  if (remoteAddr.has_value()) {
    expr += std::format(" and ip.SrcAddr == {}", remoteAddr->to_string());
  }
  if (cfg.RemotePort > 0U) {
    expr += std::format(" and tcp.SrcPort == {}", cfg.RemotePort);
  }
  return expr;
}

auto ExtractOutboundIpv4TcpDestination(std::span<const uint8_t> rawPacket, uint32_t& dstIpNetworkOrderOut) noexcept
    -> bool {
  if (rawPacket.size() < 40U) {
    return false;
  }
  const uint8_t verIhl = rawPacket[0];
  if ((verIhl >> 4U) != 4U) {
    return false;
  }
  const auto ihl = static_cast<std::size_t>(verIhl & 0x0FU) * 4U;
  if (ihl < 20U || rawPacket.size() < ihl + 20U) {
    return false;
  }
  if (rawPacket[9] != 6U) { // IPPROTO_TCP
    return false;
  }
  const uint16_t totalLen = ReadU16BE(rawPacket.subspan(2U, 2U));
  if (static_cast<std::size_t>(totalLen) != rawPacket.size()) {
    return false;
  }
  std::memcpy(&dstIpNetworkOrderOut, rawPacket.subspan(16U, 4U).data(), sizeof(uint32_t));
  return true;
}

auto MatchesInboundFakeTcpFilter(const WinDivertFakeTcpCarrierConfig& cfg, std::span<const uint8_t> rawPacket) -> bool {
  if (cfg.LocalPortMin == 0U || cfg.LocalPortMax == 0U || cfg.LocalPortMin > cfg.LocalPortMax) {
    return false;
  }
  if (rawPacket.size() < 40U) {
    return false;
  }
  const uint8_t verIhl = rawPacket[0];
  if ((verIhl >> 4U) != 4U || rawPacket[9] != 6U) {
    return false;
  }
  const auto ihl = static_cast<std::size_t>(verIhl & 0x0FU) * 4U;
  if (ihl < 20U || rawPacket.size() < ihl + 20U) {
    return false;
  }
  const uint16_t totalLen = ReadU16BE(rawPacket.subspan(2U, 2U));
  if (totalLen < ihl + 20U || static_cast<std::size_t>(totalLen) > rawPacket.size()) {
    return false;
  }

  const uint32_t srcIp = ReadU32BE(rawPacket.subspan(12U, 4U));
  const uint32_t dstIp = ReadU32BE(rawPacket.subspan(16U, 4U));
  const uint16_t srcPort = ReadU16BE(rawPacket.subspan(ihl, 2U));
  const uint16_t dstPort = ReadU16BE(rawPacket.subspan(ihl + 2U, 2U));

  if (dstPort < cfg.LocalPortMin || dstPort > cfg.LocalPortMax) {
    return false;
  }
  if (cfg.RemotePort > 0U && srcPort != cfg.RemotePort) {
    return false;
  }

  const auto localAddr = ParseCanonicalIpv4(cfg.LocalIp, "LocalIp");
  if (localAddr.has_value() && dstIp != localAddr->to_uint()) {
    return false;
  }
  const auto remoteAddr = ParseCanonicalIpv4(cfg.RemoteIp, "RemoteIp");
  if (remoteAddr.has_value() && srcIp != remoteAddr->to_uint()) {
    return false;
  }
  return true;
}

} // namespace gh
