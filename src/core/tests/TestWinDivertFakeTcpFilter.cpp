#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>

#include <gtest/gtest.h>

#include "WinDivertFakeTcpFilter.hpp"

namespace {

using namespace gh;

auto MakeRawIpv4TcpPacket(uint32_t srcIpHost, uint32_t dstIpHost, uint16_t srcPort, uint16_t dstPort)
    -> std::array<uint8_t, 44> {
  std::array<uint8_t, 44> pkt{};
  pkt[0] = 0x45U; // IPv4, IHL = 20
  pkt[2] = 0x00U;
  pkt[3] = 44U; // Total length = 44
  pkt[8] = 64U;
  pkt[9] = 6U; // IPPROTO_TCP
  pkt[12] = static_cast<uint8_t>((srcIpHost >> 24U) & 0xFFU);
  pkt[13] = static_cast<uint8_t>((srcIpHost >> 16U) & 0xFFU);
  pkt[14] = static_cast<uint8_t>((srcIpHost >> 8U) & 0xFFU);
  pkt[15] = static_cast<uint8_t>(srcIpHost & 0xFFU);
  pkt[16] = static_cast<uint8_t>((dstIpHost >> 24U) & 0xFFU);
  pkt[17] = static_cast<uint8_t>((dstIpHost >> 16U) & 0xFFU);
  pkt[18] = static_cast<uint8_t>((dstIpHost >> 8U) & 0xFFU);
  pkt[19] = static_cast<uint8_t>(dstIpHost & 0xFFU);
  pkt[20] = static_cast<uint8_t>((srcPort >> 8U) & 0xFFU);
  pkt[21] = static_cast<uint8_t>(srcPort & 0xFFU);
  pkt[22] = static_cast<uint8_t>((dstPort >> 8U) & 0xFFU);
  pkt[23] = static_cast<uint8_t>(dstPort & 0xFFU);
  pkt[32] = 0x50U; // TCP data offset = 20
  return pkt;
}

TEST(WinDivertFakeTcpFilterTest, ClientAndServerFilterExpressionsAndValidation) {
  WinDivertFakeTcpCarrierConfig clientCfg{};
  clientCfg.LocalIp = "192.0.2.10";
  clientCfg.LocalPortMin = 32768;
  clientCfg.LocalPortMax = 60999;
  clientCfg.RemoteIp = "198.51.100.1";
  clientCfg.RemotePort = 8443;

  EXPECT_EQ(BuildWinDivertFakeTcpFilter(clientCfg),
            "inbound and !impostor and ip and tcp and ip.DstAddr == 192.0.2.10 and "
            "(tcp.DstPort >= 32768 and tcp.DstPort <= 60999) and ip.SrcAddr == 198.51.100.1 and tcp.SrcPort == 8443");

  WinDivertFakeTcpCarrierConfig serverCfg{};
  serverCfg.LocalPortMin = 8443;
  serverCfg.LocalPortMax = 8443;
  EXPECT_EQ(BuildWinDivertFakeTcpFilter(serverCfg), "inbound and !impostor and ip and tcp and tcp.DstPort == 8443");

  WinDivertFakeTcpCarrierConfig badPortCfg{};
  badPortCfg.LocalPortMin = 50000;
  badPortCfg.LocalPortMax = 40000;
  EXPECT_THROW((void)BuildWinDivertFakeTcpFilter(badPortCfg), std::invalid_argument);

  WinDivertFakeTcpCarrierConfig badIpCfg{};
  badIpCfg.RemoteIp = "not-an-ip; or true";
  EXPECT_THROW((void)BuildWinDivertFakeTcpFilter(badIpCfg), std::invalid_argument);
}

TEST(WinDivertFakeTcpFilterTest, OutboundDestinationExtractionAndInboundDefenseInDepthMatch) {
  const auto validPkt = MakeRawIpv4TcpPacket(0xC6336401U, 0xC000020AU, 8443U, 45000U);

  uint32_t dstNetOrder = 0;
  ASSERT_TRUE(ExtractOutboundIpv4TcpDestination(validPkt, dstNetOrder));
  const auto dstBytes = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(&dstNetOrder), 4U);
  EXPECT_EQ(dstBytes[0], 192U);
  EXPECT_EQ(dstBytes[1], 0U);
  EXPECT_EQ(dstBytes[2], 2U);
  EXPECT_EQ(dstBytes[3], 10U);

  WinDivertFakeTcpCarrierConfig cfg{};
  cfg.LocalIp = "192.0.2.10";
  cfg.LocalPortMin = 32768;
  cfg.LocalPortMax = 60999;
  cfg.RemoteIp = "198.51.100.1";
  cfg.RemotePort = 8443;

  EXPECT_TRUE(MatchesInboundFakeTcpFilter(cfg, validPkt));

  auto wrongPortPkt = validPkt;
  wrongPortPkt[22] = 0x01U;
  wrongPortPkt[23] = 0xBBU; // dstPort = 443 (HTTPS host traffic!)
  EXPECT_FALSE(MatchesInboundFakeTcpFilter(cfg, wrongPortPkt));

  auto udpPkt = validPkt;
  udpPkt[9] = 17U; // IPPROTO_UDP
  EXPECT_FALSE(ExtractOutboundIpv4TcpDestination(udpPkt, dstNetOrder));
  EXPECT_FALSE(MatchesInboundFakeTcpFilter(cfg, udpPkt));
}

} // namespace
