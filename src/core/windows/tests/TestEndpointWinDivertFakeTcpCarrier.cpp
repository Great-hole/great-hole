#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointWinDivertFakeTcpCarrier.hpp"
#include "FakeWinDivert.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "Packet.hpp"

namespace {

using namespace gh;

auto BuildTestIpv4TcpVec(uint32_t srcIpHost, uint32_t dstIpHost, uint16_t srcPort, uint16_t dstPort)
    -> std::vector<uint8_t> {
  std::vector<uint8_t> pkt(44, 0U);
  pkt[0] = 0x45U;
  pkt[3] = 44U;
  pkt[8] = 64U;
  pkt[9] = 6U;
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
  pkt[32] = 0x50U;
  return pkt;
}

TEST(WinDivertFakeTcpCarrierTest, InboundSwallowSuppressesKernelRstAndOutboundSetsImpostor) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  WinDivertFakeTcpCarrierConfig cfg{};
  cfg.LocalPortMin = 40000;
  cfg.LocalPortMax = 50000;
  cfg.RemoteIp = "198.51.100.1";
  cfg.RemotePort = 8443;
  cfg.ExplicitInterfaceIndex = 9;

  auto carrier = std::make_shared<WinDivertFakeTcpCarrier>(io.get_executor(), "ftcp_win", cfg);

  auto& controller = test::GetFakeWinDivertController();
  controller.Reset();

  HANDLE openedHandle = INVALID_HANDLE_VALUE;
  std::string capturedFilter;
  std::vector<WINDIVERT_ADDRESS> sentAddrs;

  controller.SetOpenCallback([&](HANDLE handle, const char* filter, WINDIVERT_LAYER layer) {
    openedHandle = handle;
    capturedFilter = filter != nullptr ? filter : "";
    EXPECT_EQ(layer, WINDIVERT_LAYER_NETWORK);
  });

  controller.SetSendCallback([&](HANDLE /*handle*/, const std::vector<uint8_t>& /*pkt*/,
                                 const WINDIVERT_ADDRESS& addr) { sentAddrs.push_back(addr); });

  manager.SpawnRoot("carrier_test", [&]() -> Omni::Fiber::Coroutine<void> {
    EXPECT_FALSE(co_await carrier->Start());
    EXPECT_NE(openedHandle, INVALID_HANDLE_VALUE);
    EXPECT_NE(capturedFilter.find("inbound and !impostor and ip and tcp"), std::string::npos);

    WINDIVERT_ADDRESS inAddr{};
    inAddr.Layer = WINDIVERT_LAYER_NETWORK;
    inAddr.Outbound = 0;
    inAddr.Network.IfIdx = 9;

    // 1) Push matching inbound SYN+ACK: must be swallowed (0 WinDivertSendEx calls!) and returned by Read()
    const auto inboundSynAck = BuildTestIpv4TcpVec(0xC6336401U, 0xC000020AU, 8443U, 45000U);
    controller.PushRecvPacket(openedHandle, inboundSynAck, inAddr);

    Cancel cancelObj;
    Packet rxPkt;
    EXPECT_FALSE(co_await carrier->Read(rxPkt, cancelObj));
    EXPECT_EQ(rxPkt.DataSize(), 44U);
    EXPECT_TRUE(sentAddrs.empty()); // Swallowed from Windows kernel TCP stack!

    // 2) Write outbound FakeTcp segment: must inject with Outbound == 1, Impostor == 1, IfIdx == 9
    const auto outboundSeg = BuildTestIpv4TcpVec(0xC000020AU, 0xC6336401U, 45000U, 8443U);
    Packet txPkt(outboundSeg.size());
    std::ranges::copy(outboundSeg, txPkt.Data().begin());
    EXPECT_FALSE(co_await carrier->Write(txPkt, cancelObj));
    EXPECT_EQ(sentAddrs.size(), 1U);
    if (!sentAddrs.empty()) {
      EXPECT_EQ(sentAddrs[0].Outbound, 1U);
      EXPECT_EQ(sentAddrs[0].Impostor, 1U);
      EXPECT_EQ(sentAddrs[0].Network.IfIdx, 9U);
    }

    EXPECT_FALSE(co_await carrier->Stop());
  });

  io.run();
}

} // namespace
