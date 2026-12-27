#pragma once

#include <cstdint>
#include <span>
#include <string>

namespace gh {

struct WinDivertFakeTcpCarrierConfig {
  // Optional local IPv4 address filter (e.g. "192.0.2.10"). Empty = match any local IPv4 address.
  std::string LocalIp;
  // Inclusive local TCP destination port range intercepted & swallowed from Windows TCP stack
  // so Windows kernel never emits unsolicited RSTs on FakeTcp flows.
  // For server passive mode on a single port P, set LocalPortMin = LocalPortMax = P.
  uint16_t LocalPortMin = 32768;
  uint16_t LocalPortMax = 60999;

  // Optional remote peer IPv4 address & TCP source port filter (recommended for client mode).
  // Empty / 0 = accept inbound FakeTcp segments from any remote IPv4 peer (server mode).
  std::string RemoteIp;
  uint16_t RemotePort = 0;

  // Negative WinDivert priority intercepts inbound segments early before host firewall/stack.
  int16_t Priority = -500;

  // 0 = resolve automatically per destination IPv4 via Windows GetBestInterfaceEx (cached);
  // >0 = pin egress WINDIVERT_ADDRESS::Network.IfIdx explicitly.
  uint32_t ExplicitInterfaceIndex = 0;
  uint32_t SubInterfaceIndex = 0;
};

// Validates config and builds an injection-safe WinDivert filter expression capturing inbound
// non-impostor IPv4+TCP segments addressed to the configured FakeTcp port/peer scope.
// Throws std::invalid_argument if LocalIp/RemoteIp is invalid IPv4 or port bounds are invalid.
[[nodiscard]] auto BuildWinDivertFakeTcpFilter(const WinDivertFakeTcpCarrierConfig& cfg) -> std::string;

// Validates a raw outbound IPv4+TCP packet (version == 4, IHL >= 20, protocol == 6, exact total
// length) and writes the destination IPv4 address in network byte order (suitable for
// sockaddr_in::sin_addr.s_addr / GetBestInterfaceEx) to dstIpNetworkOrderOut.
[[nodiscard]] auto ExtractOutboundIpv4TcpDestination(std::span<const uint8_t> rawPacket,
                                                     uint32_t& dstIpNetworkOrderOut) noexcept -> bool;

// Defense-in-depth packet-level verifier checking that an inbound raw IPv4+TCP packet matches cfg.
[[nodiscard]] auto MatchesInboundFakeTcpFilter(const WinDivertFakeTcpCarrierConfig& cfg,
                                               std::span<const uint8_t> rawPacket) -> bool;

} // namespace gh
