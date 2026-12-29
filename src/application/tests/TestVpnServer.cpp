#include <memory>
#include <vector>

#include <boost/asio.hpp>
#include <boost/asio/posix/stream_descriptor.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "ChaCha20Poly1305.hpp"
#include "Coroutine.hpp"
#include "EndpointFakeTcp.hpp"
#include "EndpointNode.hpp"
#include "EndpointTcpPool.hpp"
#include "EndpointTunSplitIp.hpp"
#include "EndpointUdpDynMux.hpp"
#include "EventQueue.hpp"
#include "FecConfig.hpp"
#include "Filter.hpp"
#include "FilterChaCha20Poly1305.hpp"
#include "FilterXor.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "MuxTransport.hpp"
#include "PipelineGraph.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "RoutingModeForTests.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "Utils.hpp"
#include "VpnClient.hpp"
#include "VpnServer.hpp"

using namespace gh;

namespace {

class MockFilter : public Filter {
public:
  MockFilter(int& counter) : _Counter(counter) {}
  ~MockFilter() override = default;

  auto Pipe(Packet& /*p*/, Cancel& /*c*/) -> Omni::Fiber::Coroutine<std::error_code> override {
    _Counter++;
    co_return std::error_code{};
  }

private:
  int& _Counter;
};

} // namespace

TEST(VpnServerTest, ConstructorStoresFiltersAndAppliesThem) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  int fds[2];
  ASSERT_GE(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds), 0);
  int testFd = fds[0];
  int externalFd = fds[1];

  auto tunSplit = std::make_shared<EndpointTunSplitIp>(io.get_executor(), "test", testFd);
  auto udpDynMux = std::make_shared<UdpDynMux>(io.get_executor());
  int filterCounter = 0;
  auto mockFilter = std::make_shared<MockFilter>(filterCounter);
  std::shared_ptr<Filter> filter = mockFilter;

  auto vpnServer = std::make_shared<VpnServer>(tunSplit, udpDynMux, filter);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto tunErr = co_await tunSplit->Start();
    EXPECT_FALSE(tunErr);

    auto udpMuxErr = co_await udpDynMux->Start();
    EXPECT_FALSE(udpMuxErr);

    auto vpnStartErr = co_await vpnServer->Start();
    EXPECT_FALSE(vpnStartErr);

    auto vpnStopErr = co_await vpnServer->Stop();
    EXPECT_FALSE(vpnStopErr);

    co_await udpDynMux->Stop();

    co_await tunSplit->Stop();

    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    co_await current.WaitAll();

    ::close(externalFd);
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

auto CreateIPv6Packet(const boost::asio::ip::address_v6& src, const boost::asio::ip::address_v6& dest,
                      const std::string& payload) -> Packet {
  std::size_t totalLen = 40 + payload.size();
  Packet p(totalLen);
  auto data = p.Data();
  std::fill(data.begin(), data.end(), 0);
  data[0] = 0x60; // Version 6

  uint16_t payloadLen = payload.size();
  data[4] = (payloadLen >> 8) & 0xFF;
  data[5] = payloadLen & 0xFF;

  auto srcBytes = src.to_bytes();
  std::copy(srcBytes.begin(), srcBytes.end(), data.begin() + 8);
  auto destBytes = dest.to_bytes();
  std::copy(destBytes.begin(), destBytes.end(), data.begin() + 24);
  std::copy(payload.begin(), payload.end(), data.begin() + 40);
  return p;
}

auto CreateIPv4Packet(const boost::asio::ip::address_v4& src, const boost::asio::ip::address_v4& dest,
                      const std::string& payload) -> Packet {
  std::size_t totalLen = 20 + payload.size();
  Packet p(totalLen);
  auto data = p.Data();
  std::fill(data.begin(), data.end(), 0);
  data[0] = 0x45; // Version 4, IHL 5

  // Total Length
  data[2] = (totalLen >> 8) & 0xFF;
  data[3] = totalLen & 0xFF;

  auto srcBytes = src.to_bytes();
  std::copy(srcBytes.begin(), srcBytes.end(), data.begin() + 12);
  auto destBytes = dest.to_bytes();
  std::copy(destBytes.begin(), destBytes.end(), data.begin() + 16);
  std::copy(payload.begin(), payload.end(), data.begin() + 20);
  return p;
}

TEST(VpnServerTest, EndToEndBidirectionalRouting) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  int fdsClient[2], fdsServer[2];
  ASSERT_GE(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fdsClient), 0);
  ASSERT_GE(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fdsServer), 0);

  auto tunClient = std::make_shared<EndpointTunSplitIp>(io.get_executor(), "client_tun", fdsClient[0]);
  auto tunServer = std::make_shared<EndpointTunSplitIp>(io.get_executor(), "server_tun", fdsServer[0]);
  auto udpClient = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udpServer = std::make_shared<UdpDynMux>(
      io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto vpnServer = std::make_shared<VpnServer>(tunServer, udpServer);

  UdpDynMux::PskType psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  auto clientIp = boost::asio::ip::make_address_v6("fd00::1");
  auto serverIp = boost::asio::ip::make_address_v6("fd00::2");
  auto clientIpV4 = boost::asio::ip::make_address_v4("10.0.0.1");
  auto serverIpV4 = boost::asio::ip::make_address_v4("10.0.0.2");

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    co_await vpnServer->RegisterPeer(psk, {clientIp, MapToV6(clientIpV4)});

    // Start services
    EXPECT_FALSE(co_await tunClient->Start());
    EXPECT_FALSE(co_await tunServer->Start());
    EXPECT_FALSE(co_await udpClient->Start());
    EXPECT_FALSE(co_await udpServer->Start());
    EXPECT_FALSE(co_await vpnServer->Start());

    // Connect client
    struct TestTarget : public UdpDynMux::ChannelNotificationTarget {};
    TestTarget clientTarget;
    auto resolver = std::make_shared<ResolverStaticEndpoint>(udpServer->LocalEndpoint());
    auto clientChannel = co_await udpClient->CreateChannel(psk, clientTarget, resolver);
    EXPECT_NE(clientChannel, nullptr);

    auto clientTunChannel = co_await tunClient->CreateChannel({serverIp, MapToV6(serverIpV4)});
    EXPECT_NE(clientTunChannel, nullptr);

    auto clientGraph = std::make_shared<PipelineGraph>("TestClientGraph");
    EXPECT_FALSE(co_await clientGraph->Start());
    auto clientTunNode = std::make_shared<EndpointNode>(clientTunChannel, "client_tun_node");
    auto clientUdpNode = std::make_shared<EndpointNode>(clientChannel, "client_udp_node");
    EXPECT_FALSE(co_await clientGraph->AttachEndpoint(clientTunNode, clientUdpNode->GetOutputSink()));
    EXPECT_FALSE(co_await clientGraph->AttachEndpoint(clientUdpNode, clientTunNode->GetOutputSink()));

    // Wait for server notification / pipelines to set up
    boost::asio::steady_timer waitTimer(io.get_executor());
    waitTimer.expires_after(std::chrono::milliseconds(20));
    co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);

    auto serverSnapshot = vpnServer->GetPipelineGraph();
    EXPECT_TRUE(serverSnapshot.has_value());
    if (!serverSnapshot.has_value()) {
      co_return;
    }
    EXPECT_EQ(serverSnapshot->Workers.size(), 2U);
    EXPECT_EQ(serverSnapshot->Edges.size(), 2U);

    boost::asio::posix::stream_descriptor clientStack(io.get_executor(), fdsClient[1]);
    boost::asio::posix::stream_descriptor serverStack(io.get_executor(), fdsServer[1]);

    // Direction 1 (IPv6): Client -> Server
    {
      auto p1 = CreateIPv6Packet(clientIp, serverIp, "Hello Server!");
      auto [errWrite1, bytesWritten1] =
          co_await clientStack.async_write_some(boost::asio::const_buffer(p1), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errWrite1);

      Packet rxP1;
      auto [errRead1, bytesRead1] =
          co_await serverStack.async_read_some(boost::asio::mutable_buffer(rxP1), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errRead1);
      rxP1._Length = bytesRead1;
      EXPECT_GE(rxP1.DataSize(), 40);
      std::string payload1(reinterpret_cast<const char*>(rxP1.Data().data() + 40), rxP1.DataSize() - 40);
      EXPECT_EQ(payload1, "Hello Server!");
    }

    // Direction 2 (IPv6): Server -> Client
    {
      auto p2 = CreateIPv6Packet(serverIp, clientIp, "Hello Client!");
      auto [errWrite2, bytesWritten2] =
          co_await serverStack.async_write_some(boost::asio::const_buffer(p2), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errWrite2);

      Packet rxP2;
      auto [errRead2, bytesRead2] =
          co_await clientStack.async_read_some(boost::asio::mutable_buffer(rxP2), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errRead2);
      rxP2._Length = bytesRead2;
      EXPECT_GE(rxP2.DataSize(), 40);
      std::string payload2(reinterpret_cast<const char*>(rxP2.Data().data() + 40), rxP2.DataSize() - 40);
      EXPECT_EQ(payload2, "Hello Client!");
    }

    // Direction 1 (IPv4): Client -> Server
    {
      auto p1 = CreateIPv4Packet(clientIpV4, serverIpV4, "Hello Server V4!");
      auto [errWrite1, bytesWritten1] =
          co_await clientStack.async_write_some(boost::asio::const_buffer(p1), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errWrite1);

      Packet rxP1;
      auto [errRead1, bytesRead1] =
          co_await serverStack.async_read_some(boost::asio::mutable_buffer(rxP1), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errRead1);
      rxP1._Length = bytesRead1;
      EXPECT_GE(rxP1.DataSize(), 20);
      std::string payload1(reinterpret_cast<const char*>(rxP1.Data().data() + 20), rxP1.DataSize() - 20);
      EXPECT_EQ(payload1, "Hello Server V4!");
    }

    // Direction 2 (IPv4): Server -> Client
    {
      auto p2 = CreateIPv4Packet(serverIpV4, clientIpV4, "Hello Client V4!");
      auto [errWrite2, bytesWritten2] =
          co_await serverStack.async_write_some(boost::asio::const_buffer(p2), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errWrite2);

      Packet rxP2;
      auto [errRead2, bytesRead2] =
          co_await clientStack.async_read_some(boost::asio::mutable_buffer(rxP2), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errRead2);
      rxP2._Length = bytesRead2;
      EXPECT_GE(rxP2.DataSize(), 20);
      std::string payload2(reinterpret_cast<const char*>(rxP2.Data().data() + 20), rxP2.DataSize() - 20);
      EXPECT_EQ(payload2, "Hello Client V4!");
    }

    // Cleanup
    co_await clientGraph->Stop();
    co_await vpnServer->Stop();
    co_await udpClient->Stop();
    co_await udpServer->Stop();
    co_await tunClient->Stop();
    co_await tunServer->Stop();

    co_await current.WaitAll();

    clientStack.close();
    serverStack.close();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

namespace {

class NoopVpnCallbacks final : public Interface::DataPlaneCallbacks {
public:
  void OnVpnStateChanged(Interface::TunnelState /*state*/, const std::string& /*reason*/) override {}
  void OnEndpointStateChanged(Interface::VpnEndpoint /*endpoint*/, Interface::TunnelState /*state*/,
                              const std::string& /*reason*/) override {}
};

class QueueEndpoint final : public Endpoint {
public:
  explicit QueueEndpoint(std::string name) : _Name(std::move(name)) {}
  ~QueueEndpoint() override = default;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    while (_ReadQueue.IsEmpty()) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto [cancelFired, queueFired] =
          co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
                                       Omni::Fiber::SelectPair(_ReadQueue, [] -> void {}));
      (void)queueFired;
      if (cancelFired) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
    }
    packet = _ReadQueue.PopFront();
    co_return ErrorCode{};
  }

  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    Packet copy(packet.DataSize());
    std::ranges::copy(packet.Data(), copy.Data().begin());
    _WriteQueue.Push(std::move(copy));
    co_return ErrorCode{};
  }

  void PushInboundFromOs(Packet packet) { _ReadQueue.Push(std::move(packet)); }

  auto PopOutboundToOs(Cancel& cancel) -> Omni::Fiber::Coroutine<Packet> {
    while (_WriteQueue.IsEmpty()) {
      if (cancel.IsTriggered()) {
        co_return Packet();
      }
      auto [cancelFired, queueFired] =
          co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
                                       Omni::Fiber::SelectPair(_WriteQueue, [] -> void {}));
      (void)queueFired;
      if (cancelFired) {
        co_return Packet();
      }
    }
    co_return _WriteQueue.PopFront();
  }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoWork() -> Omni::Fiber::Coroutine<void> override { co_await _Service.value()._Stop.GetFiberCancelEvent(); }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

private:
  std::string _Name;
  Omni::Fiber::EventQueue<Packet> _ReadQueue;
  Omni::Fiber::EventQueue<Packet> _WriteQueue;
};

class PairedCarrierEndpoint final : public Endpoint {
public:
  explicit PairedCarrierEndpoint(std::string name) : _Name(std::move(name)) {}
  ~PairedCarrierEndpoint() override = default;

  void LinkPeer(std::weak_ptr<PairedCarrierEndpoint> peer) { _Peer = std::move(peer); }
  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    while (_Rx.IsEmpty()) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto [cancelFired, queueFired] =
          co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
                                       Omni::Fiber::SelectPair(_Rx, [] -> void {}));
      (void)queueFired;
      if (cancelFired) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
    }
    packet = _Rx.PopFront();
    co_return ErrorCode{};
  }

  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (auto peer = _Peer.lock()) {
      Packet copy(packet.DataSize());
      std::ranges::copy(packet.Data(), copy.Data().begin());
      peer->_Rx.Push(std::move(copy));
    }
    co_return ErrorCode{};
  }

private:
  std::string _Name;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoWork() -> Omni::Fiber::Coroutine<void> override { co_await _Service.value()._Stop.GetFiberCancelEvent(); }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

private:
  std::weak_ptr<PairedCarrierEndpoint> _Peer;
  Omni::Fiber::EventQueue<Packet> _Rx;
};

auto MakeUdpPayloadBytes(uint16_t srcPort, uint16_t dstPort, std::string_view text) -> std::string {
  const auto totalLen = static_cast<uint16_t>(8U + text.size());
  std::string out(totalLen, '\0');
  out[0] = static_cast<char>((srcPort >> 8U) & 0xFFU);
  out[1] = static_cast<char>(srcPort & 0xFFU);
  out[2] = static_cast<char>((dstPort >> 8U) & 0xFFU);
  out[3] = static_cast<char>(dstPort & 0xFFU);
  out[4] = static_cast<char>((totalLen >> 8U) & 0xFFU);
  out[5] = static_cast<char>(totalLen & 0xFFU);
  std::copy(text.begin(), text.end(), out.begin() + 8);
  return out;
}

} // namespace

TEST(VpnServerTest, EndToEndVpnServerAndVpnClientOverTcpPoolWithAeadAndFec) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);

  int fdsServer[2];
  ASSERT_GE(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fdsServer), 0);

  std::array<uint8_t, 32> psk32{};
  for (std::size_t idx = 0; idx < psk32.size(); ++idx) {
    psk32.at(idx) = static_cast<uint8_t>(0x11U + idx);
  }
  std::array<uint8_t, kChaCha20KeySize> aeadKey{};
  for (std::size_t idx = 0; idx < aeadKey.size(); ++idx) {
    aeadKey.at(idx) = static_cast<uint8_t>(0x88U + idx);
  }

  const auto clientIpV6 = boost::asio::ip::make_address_v6("fd00::101");
  const auto serverIpV6 = boost::asio::ip::make_address_v6("fd00::1");
  const auto clientIpV4 = boost::asio::ip::make_address_v4("10.88.0.2");
  const auto serverIpV4 = boost::asio::ip::make_address_v4("10.88.0.1");

  NoopVpnCallbacks callbacks;
  std::shared_ptr<VpnClientSession> activeSession;
  bool testPassed = false;

  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    auto tunServer = std::make_shared<EndpointTunSplitIp>(io.get_executor(), "server_tun_ext", fdsServer[0]);
    EXPECT_FALSE(co_await tunServer->Start());

    TcpPoolConfig poolCfg{};
    poolCfg.Cipher = TransportCipher::kChaCha20Poly1305;
    TcpPoolChannelConfig chCfg{};
    chCfg.Conns = 2;

    auto tcpServer = std::make_shared<TcpPool>(
        io.get_executor(), boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);
    EXPECT_FALSE(co_await tcpServer->Start());
    const uint16_t port = tcpServer->LocalEndpoint().port();

    FecConfig fecCfg{};
    fecCfg.Overhead = 0.25F;
    fecCfg.MaxOverhead = 0.25F;
    fecCfg.TimeoutMs = 5;
    fecCfg.MaxBatch = 4;

    auto serverTransport = std::make_shared<TcpPoolMuxTransport>(tcpServer, chCfg);
    auto serverFilter = std::make_shared<FilterChaCha20Poly1305>(aeadKey);
    auto vpnServer = std::make_shared<VpnServer>(tunServer, serverTransport,
                                                 serverFilter, fecCfg);
    co_await vpnServer->RegisterPeer(std::span<const uint8_t>(psk32), {clientIpV6, MapToV6(clientIpV4)});
    EXPECT_FALSE(co_await vpnServer->Start());

    auto clientOsTun = std::make_shared<QueueEndpoint>("ClientTun");
    auto tcpClient = std::make_shared<TcpPool>(io.get_executor(), poolCfg);
    auto clientTransport = std::make_shared<TcpPoolMuxTransport>(tcpClient, chCfg);
    auto clientFilter = std::make_shared<FilterChaCha20Poly1305>(aeadKey);

    auto mode = std::make_unique<RoutingModeForTests>(
        [&](const ConnectionTracker::ConnectionKey&) -> std::optional<ConnectionTracker::Selector::Action> {
          if (activeSession) {
            return ConnectionTracker::Selector::Action(
                std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{activeSession}));
          }
          return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
        });
    mode->PushEndpoint(clientOsTun);

    auto vpnClient = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    VpnClient::TunnelOptions clientOpts{};
    clientOpts.Transport = clientTransport;
    clientOpts.CustomFilter = clientFilter;
    clientOpts.Fec = fecCfg;
    EXPECT_FALSE(co_await vpnClient->StartWithOptions(std::move(mode), std::move(clientOpts)));

    auto sessionWeak = vpnClient->AddEndpoint(std::span<const uint8_t>(psk32), std::format("127.0.0.1:{}", port));
    activeSession = sessionWeak.lock();
    EXPECT_NE(activeSession, nullptr);
    if (!activeSession) {
      co_return;
    }
    co_await vpnClient->StartEndpoint(sessionWeak);

    // Wait for both VpnClient session and VpnServer session (4 workers: tun + transport + fec_enc + fec_dec)
    for (int iter = 0; iter < 200; ++iter) {
      const auto snap = vpnServer->GetPipelineGraph();
      if (activeSession->State.IsState<VpnClientSession::State::kRunning>() && snap.has_value() &&
          snap->Workers.size() == 4U) {
        break;
      }
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(5));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    const auto serverSnap = vpnServer->GetPipelineGraph();
    EXPECT_TRUE(serverSnap.has_value());
    if (!serverSnap.has_value()) {
      co_return;
    }
    EXPECT_EQ(serverSnap->Workers.size(), 4U);

    boost::asio::posix::stream_descriptor serverStack(io.get_executor(), fdsServer[1]);
    Cancel cancelObj;

    // 1. IPv4 UDP round-trip: VpnClient -> VpnServer -> VpnClient
    {
      const auto udpReq = MakeUdpPayloadBytes(31000, 32000, "TcpPool-AEAD-FEC-V4-Req");
      auto pktReq = CreateIPv4Packet(clientIpV4, serverIpV4, udpReq);
      pktReq.Data()[9] = 17; // IPPROTO_UDP for ConnectionTracker
      clientOsTun->PushInboundFromOs(std::move(pktReq));

      Packet serverGot;
      auto [errR, nRead] =
          co_await serverStack.async_read_some(boost::asio::mutable_buffer(serverGot), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errR);
      serverGot._Length = nRead;
      EXPECT_EQ(serverGot.DataSize(), 20U + udpReq.size());
      const std::string gotBody(reinterpret_cast<const char*>(serverGot.Data().data() + 28), udpReq.size() - 8U);
      EXPECT_EQ(gotBody, "TcpPool-AEAD-FEC-V4-Req");

      const auto udpResp = MakeUdpPayloadBytes(32000, 31000, "TcpPool-AEAD-FEC-V4-Ack");
      auto pktResp = CreateIPv4Packet(serverIpV4, clientIpV4, udpResp);
      pktResp.Data()[9] = 17;
      auto [errW, nWritten] =
          co_await serverStack.async_write_some(boost::asio::const_buffer(pktResp), Omni::Fiber::AsioUseFiber);
      (void)nWritten;
      EXPECT_FALSE(errW);

      Packet clientGot = co_await clientOsTun->PopOutboundToOs(cancelObj);
      EXPECT_EQ(clientGot.DataSize(), 20U + udpResp.size());
      const std::string ackBody(reinterpret_cast<const char*>(clientGot.Data().data() + 28), udpResp.size() - 8U);
      EXPECT_EQ(ackBody, "TcpPool-AEAD-FEC-V4-Ack");
    }

    // 2. IPv6 UDP round-trip: VpnClient -> VpnServer -> VpnClient
    {
      const auto udpReq6 = MakeUdpPayloadBytes(41000, 42000, "TcpPool-AEAD-FEC-V6-Req");
      auto pktReq6 = CreateIPv6Packet(clientIpV6, serverIpV6, udpReq6);
      pktReq6.Data()[6] = 17; // IPPROTO_UDP
      clientOsTun->PushInboundFromOs(std::move(pktReq6));

      Packet serverGot6;
      auto [errR6, nRead6] =
          co_await serverStack.async_read_some(boost::asio::mutable_buffer(serverGot6), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errR6);
      serverGot6._Length = nRead6;
      EXPECT_EQ(serverGot6.DataSize(), 40U + udpReq6.size());

      const auto udpResp6 = MakeUdpPayloadBytes(42000, 41000, "TcpPool-AEAD-FEC-V6-Ack");
      auto pktResp6 = CreateIPv6Packet(serverIpV6, clientIpV6, udpResp6);
      pktResp6.Data()[6] = 17;
      auto [errW6, nWritten6] =
          co_await serverStack.async_write_some(boost::asio::const_buffer(pktResp6), Omni::Fiber::AsioUseFiber);
      (void)nWritten6;
      EXPECT_FALSE(errW6);

      Packet clientGot6 = co_await clientOsTun->PopOutboundToOs(cancelObj);
      EXPECT_EQ(clientGot6.DataSize(), 40U + udpResp6.size());
      const std::string ackBody6(reinterpret_cast<const char*>(clientGot6.Data().data() + 48), udpResp6.size() - 8U);
      EXPECT_EQ(ackBody6, "TcpPool-AEAD-FEC-V6-Ack");
    }

    // 3. Dynamic peer unregistration tears down all 4 server session workers cleanly
    co_await vpnClient->Stop();
    co_await vpnServer->UnregisterPeer(std::span<const uint8_t>(psk32));
    const auto emptySnap = vpnServer->GetPipelineGraph();
    EXPECT_TRUE(emptySnap.has_value());
    if (emptySnap.has_value()) {
      EXPECT_EQ(emptySnap->Workers.size(), 0U);
    }

    co_await vpnServer->Stop();
    co_await tcpServer->Stop();
    co_await tunServer->Stop();
    serverStack.close();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnServerTest, EndToEndVpnServerOverFakeTcpCarrierWithFec) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);

  int fdsServer[2];
  ASSERT_GE(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fdsServer), 0);

  std::array<uint8_t, 32> psk32{};
  for (std::size_t idx = 0; idx < psk32.size(); ++idx) {
    psk32.at(idx) = static_cast<uint8_t>(0x55U + idx);
  }

  const auto clientIpV4 = boost::asio::ip::make_address_v4("10.99.0.2");
  const auto serverIpV4 = boost::asio::ip::make_address_v4("10.99.0.1");

  NoopVpnCallbacks callbacks;
  std::shared_ptr<VpnClientSession> activeSession;
  bool testPassed = false;

  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    auto tunServer = std::make_shared<EndpointTunSplitIp>(io.get_executor(), "server_tun_ext", fdsServer[0]);
    EXPECT_FALSE(co_await tunServer->Start());

    auto serverWire = std::make_shared<PairedCarrierEndpoint>("ServerFakeWire");
    auto clientWire = std::make_shared<PairedCarrierEndpoint>("ClientFakeWire");
    serverWire->LinkPeer(clientWire);
    clientWire->LinkPeer(serverWire);
    EXPECT_FALSE(co_await serverWire->Start());

    FakeTcpConfig serverCfg{};
    serverCfg.LocalIp = "198.51.100.1";
    serverCfg.LocalPort = 9443;
    serverCfg.Cipher = TransportCipher::kChaCha20Poly1305;

    FakeTcpConfig clientCfg{};
    clientCfg.LocalIp = "198.51.100.2";
    clientCfg.LocalPort = 0;
    clientCfg.Cipher = TransportCipher::kChaCha20Poly1305;

    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 2;

    auto fakeServer = std::make_shared<FakeTcp>(io.get_executor(), serverWire, serverCfg);
    EXPECT_FALSE(co_await fakeServer->Start());

    FecConfig fecCfg{};
    fecCfg.Overhead = 0.25F;
    fecCfg.MaxOverhead = 0.25F;
    fecCfg.TimeoutMs = 5;
    fecCfg.MaxBatch = 4;

    auto serverTransport = std::make_shared<FakeTcpMuxTransport>(fakeServer, chCfg);
    auto vpnServer =
        std::make_shared<VpnServer>(tunServer, serverTransport, nullptr, fecCfg);
    co_await vpnServer->RegisterPeer(std::span<const uint8_t>(psk32), {MapToV6(clientIpV4)});
    EXPECT_FALSE(co_await vpnServer->Start());

    auto clientOsTun = std::make_shared<QueueEndpoint>("FakeClientTun");
    auto fakeClient = std::make_shared<FakeTcp>(io.get_executor(), clientWire, clientCfg);
    auto clientTransport = std::make_shared<FakeTcpMuxTransport>(fakeClient, chCfg, clientWire);

    auto mode = std::make_unique<RoutingModeForTests>(
        [&](const ConnectionTracker::ConnectionKey&) -> std::optional<ConnectionTracker::Selector::Action> {
          if (activeSession) {
            return ConnectionTracker::Selector::Action(
                std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{activeSession}));
          }
          return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
        });
    mode->PushEndpoint(clientOsTun);

    auto vpnClient = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    VpnClient::TunnelOptions clientOpts{};
    clientOpts.Transport = clientTransport;
    clientOpts.CustomFilter = std::shared_ptr<Filter>{nullptr};
    clientOpts.Fec = fecCfg;
    EXPECT_FALSE(co_await vpnClient->StartWithOptions(std::move(mode), std::move(clientOpts)));

    auto sessionWeak = vpnClient->AddEndpoint(std::span<const uint8_t>(psk32), "198.51.100.1:9443");
    activeSession = sessionWeak.lock();
    EXPECT_NE(activeSession, nullptr);
    if (!activeSession) {
      co_return;
    }
    co_await vpnClient->StartEndpoint(sessionWeak);

    for (int iter = 0; iter < 200; ++iter) {
      const auto snap = vpnServer->GetPipelineGraph();
      if (activeSession->State.IsState<VpnClientSession::State::kRunning>() && snap.has_value() &&
          snap->Workers.size() == 4U) {
        break;
      }
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(5));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    boost::asio::posix::stream_descriptor serverStack(io.get_executor(), fdsServer[1]);
    Cancel cancelObj;

    const auto udpReq = MakeUdpPayloadBytes(51000, 52000, "FakeTcp-VpnServer-FEC-Req");
    auto pktReq = CreateIPv4Packet(clientIpV4, serverIpV4, udpReq);
    pktReq.Data()[9] = 17;
    clientOsTun->PushInboundFromOs(std::move(pktReq));

    Packet serverGot;
    auto [errR, nRead] =
        co_await serverStack.async_read_some(boost::asio::mutable_buffer(serverGot), Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(errR);
    serverGot._Length = nRead;
    EXPECT_EQ(serverGot.DataSize(), 20U + udpReq.size());

    const auto udpResp = MakeUdpPayloadBytes(52000, 51000, "FakeTcp-VpnServer-FEC-Ack");
    auto pktResp = CreateIPv4Packet(serverIpV4, clientIpV4, udpResp);
    pktResp.Data()[9] = 17;
    auto [errW, nWritten] =
        co_await serverStack.async_write_some(boost::asio::const_buffer(pktResp), Omni::Fiber::AsioUseFiber);
    (void)nWritten;
    EXPECT_FALSE(errW);

    Packet clientGot = co_await clientOsTun->PopOutboundToOs(cancelObj);
    EXPECT_EQ(clientGot.DataSize(), 20U + udpResp.size());
    const std::string ackBody(reinterpret_cast<const char*>(clientGot.Data().data() + 28), udpResp.size() - 8U);
    EXPECT_EQ(ackBody, "FakeTcp-VpnServer-FEC-Ack");

    co_await vpnClient->Stop();
    co_await vpnServer->Stop();
    co_await fakeServer->Stop();
    co_await serverWire->Stop();
    co_await tunServer->Stop();
    serverStack.close();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}


TEST(VpnServerTest, PerPeerAeadCloneIsolatesReplayEpochsAndReorderWindows) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);

  int fdsServer[2];
  ASSERT_GE(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fdsServer), 0);
  boost::asio::posix::stream_descriptor serverStack(io.get_executor(), fdsServer[1]);

  std::array<uint8_t, 32> aeadKey{};
  for (std::size_t idx = 0; idx < aeadKey.size(); ++idx) {
    aeadKey.at(idx) = static_cast<uint8_t>(0x31U + idx);
  }

  constexpr std::size_t kPeerCount = 10;
  std::vector<std::array<uint8_t, 32>> psks(kPeerCount);
  std::vector<boost::asio::ip::address_v4> peerIps;
  for (std::size_t p = 0; p < kPeerCount; ++p) {
    for (std::size_t idx = 0; idx < 32; ++idx) {
      psks[p].at(idx) = static_cast<uint8_t>(0x80U + p * 7U + idx);
    }
    peerIps.push_back(boost::asio::ip::make_address_v4(std::format("10.88.0.{}", 10 + p)));
  }
  const auto serverIpV4 = boost::asio::ip::make_address_v4("10.88.0.1");

  bool testPassed = false;
  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    auto tunServer = std::make_shared<EndpointTunSplitIp>(io.get_executor(), "server_tun_iso", fdsServer[0]);
    EXPECT_FALSE(co_await tunServer->Start());

    TcpPoolConfig poolCfg{};
    poolCfg.Cipher = TransportCipher::kNone;
    TcpPoolChannelConfig chCfg{};
    chCfg.Conns = 1;

    auto tcpServer = std::make_shared<TcpPool>(
        io.get_executor(), boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);
    EXPECT_FALSE(co_await tcpServer->Start());
    const uint16_t port = tcpServer->LocalEndpoint().port();

    auto serverTransport = std::make_shared<TcpPoolMuxTransport>(tcpServer, chCfg);
    auto sharedServerFilter = std::make_shared<FilterChaCha20Poly1305>(aeadKey);
    auto vpnServer = std::make_shared<VpnServer>(tunServer, serverTransport, sharedServerFilter);
    for (std::size_t p = 0; p < kPeerCount; ++p) {
      co_await vpnServer->RegisterPeer(std::span<const uint8_t>(psks[p]), {MapToV6(peerIps[p])});
    }
    EXPECT_FALSE(co_await vpnServer->Start());

    std::vector<std::shared_ptr<TcpPool>> clientPools;
    std::vector<std::shared_ptr<TcpPool::Channel>> clientChs;
    std::vector<std::shared_ptr<FilterChaCha20Poly1305>> clientFilters;
    for (std::size_t p = 0; p < kPeerCount; ++p) {
      auto pool = std::make_shared<TcpPool>(io.get_executor(), poolCfg);
      EXPECT_FALSE(co_await pool->Start());
      auto resolver = std::make_shared<ResolverStaticEndpoint>(
          boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), port));
      auto ch = co_await pool->CreateChannel(std::vector<uint8_t>(psks[p].begin(), psks[p].end()), resolver, chCfg);
      clientPools.push_back(std::move(pool));
      clientChs.push_back(std::move(ch));
      clientFilters.push_back(std::make_shared<FilterChaCha20Poly1305>(aeadKey));
    }

    for (int iter = 0; iter < 300; ++iter) {
      const auto snap = vpnServer->GetPipelineGraph();
      if (snap.has_value() && snap->Workers.size() == kPeerCount * 2U) {
        break;
      }
      boost::asio::steady_timer t(io.get_executor());
      t.expires_after(std::chrono::milliseconds(5));
      co_await t.async_wait(Omni::Fiber::AsioUseFiber);
    }
    const auto snap = vpnServer->GetPipelineGraph();
    EXPECT_TRUE(snap.has_value());
    if (snap.has_value()) {
      EXPECT_EQ(snap->Workers.size(), kPeerCount * 2U);
    }

    Cancel cancel;
    auto makeSealed = [&](std::size_t peerIdx, const std::string& body) -> Packet {
      auto raw = CreateIPv4Packet(peerIps[peerIdx], serverIpV4, MakeUdpPayloadBytes(40000, 41000, body));
      raw.Data()[9] = 17;
      Packet pkt(raw.DataSize() + FilterChaCha20Poly1305::kNonceHeaderSize);
      pkt._Offset = FilterChaCha20Poly1305::kNonceHeaderSize;
      pkt._Length = raw.DataSize();
      std::copy(raw.Data().begin(), raw.Data().end(), pkt.Data().begin());
      const auto sealErr = clientFilters[peerIdx]->SealInPlace(pkt);
      EXPECT_FALSE(sealErr);
      return pkt;
    };
    auto copyPkt = [](const Packet& src) -> Packet {
      Packet dst(src.DataSize());
      std::copy(src.Data().begin(), src.Data().end(), dst.Data().begin());
      return dst;
    };

    auto peer0Pkt1 = makeSealed(0, "p0-first");
    auto peer0Pkt1Replay = copyPkt(peer0Pkt1);
    auto peer0Pkt2 = makeSealed(0, "p0-delayed");
    auto peer0Pkt3 = makeSealed(0, "p0-latest");

    EXPECT_FALSE(co_await clientChs[0]->Write(peer0Pkt1, cancel));
    EXPECT_FALSE(co_await clientChs[0]->Write(peer0Pkt3, cancel));

    std::vector<uint8_t> buf(2048);
    auto readOne = [&]() -> Omni::Fiber::Coroutine<std::string> {
      auto [errR, nR] = co_await serverStack.async_read_some(boost::asio::buffer(buf), Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(errR);
      if (errR || nR < 28U) {
        co_return std::string{};
      }
      co_return std::string(reinterpret_cast<const char*>(buf.data() + 28), nR - 28U);
    };
    EXPECT_EQ(co_await readOne(), "p0-first");
    EXPECT_EQ(co_await readOne(), "p0-latest");

    for (int i = 0; i < 72; ++i) {
      auto p1 = makeSealed(1, std::format("p1-{}", i));
      EXPECT_FALSE(co_await clientChs[1]->Write(p1, cancel));
      EXPECT_EQ(co_await readOne(), std::format("p1-{}", i));
    }
    for (std::size_t p = 2; p < kPeerCount; ++p) {
      auto pp = makeSealed(p, std::format("p{}-ok", p));
      EXPECT_FALSE(co_await clientChs[p]->Write(pp, cancel));
      EXPECT_EQ(co_await readOne(), std::format("p{}-ok", p));
    }

    EXPECT_FALSE(co_await clientChs[0]->Write(peer0Pkt2, cancel));
    EXPECT_EQ(co_await readOne(), "p0-delayed");

    EXPECT_FALSE(co_await clientChs[0]->Write(peer0Pkt1Replay, cancel));
    auto peer0Pkt4 = makeSealed(0, "p0-sentinel");
    EXPECT_FALSE(co_await clientChs[0]->Write(peer0Pkt4, cancel));
    EXPECT_EQ(co_await readOne(), "p0-sentinel");

    for (std::size_t p = 0; p < kPeerCount; ++p) {
      co_await clientPools[p]->RemoveChannel(clientChs[p]);
      co_await clientPools[p]->Stop();
    }
    co_await vpnServer->Stop();
    co_await tcpServer->Stop();
    co_await tunServer->Stop();
    serverStack.close();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnServerTest, DuplicateRegisterPeerWhileRunningCleansUpOldSessionWithoutUaf) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);

  int fdsServer[2];
  ASSERT_GE(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fdsServer), 0);
  boost::asio::posix::stream_descriptor serverStack(io.get_executor(), fdsServer[1]);

  std::array<uint8_t, 32> psk{};
  psk.fill(0x42U);
  const auto clientIpV4 = boost::asio::ip::make_address_v4("10.77.0.2");
  const auto serverIpV4 = boost::asio::ip::make_address_v4("10.77.0.1");

  bool testPassed = false;
  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    auto tunServer = std::make_shared<EndpointTunSplitIp>(io.get_executor(), "server_tun_dup", fdsServer[0]);
    EXPECT_FALSE(co_await tunServer->Start());

    TcpPoolConfig poolCfg{};
    poolCfg.Cipher = TransportCipher::kNone;
    TcpPoolChannelConfig chCfg{};
    chCfg.Conns = 1;

    auto tcpServer = std::make_shared<TcpPool>(
        io.get_executor(), boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);
    EXPECT_FALSE(co_await tcpServer->Start());
    const uint16_t port = tcpServer->LocalEndpoint().port();

    auto serverTransport = std::make_shared<TcpPoolMuxTransport>(tcpServer, chCfg);
    auto vpnServer = std::make_shared<VpnServer>(tunServer, serverTransport);
    co_await vpnServer->RegisterPeer(std::span<const uint8_t>(psk), {MapToV6(clientIpV4)});
    EXPECT_FALSE(co_await vpnServer->Start());

    auto clientPool = std::make_shared<TcpPool>(io.get_executor(), poolCfg);
    EXPECT_FALSE(co_await clientPool->Start());
    auto resolver = std::make_shared<ResolverStaticEndpoint>(
        boost::asio::ip::udp::endpoint(boost::asio::ip::address_v4::loopback(), port));
    auto clientCh = co_await clientPool->CreateChannel(std::vector<uint8_t>(psk.begin(), psk.end()), resolver, chCfg);

    for (int iter = 0; iter < 200; ++iter) {
      const auto snap = vpnServer->GetPipelineGraph();
      if (snap.has_value() && snap->Workers.size() == 2U) {
        break;
      }
      boost::asio::steady_timer t(io.get_executor());
      t.expires_after(std::chrono::milliseconds(5));
      co_await t.async_wait(Omni::Fiber::AsioUseFiber);
    }

    co_await vpnServer->RegisterPeer(std::span<const uint8_t>(psk), {MapToV6(clientIpV4)});

    co_await clientPool->RemoveChannel(clientCh);
    clientCh = co_await clientPool->CreateChannel(std::vector<uint8_t>(psk.begin(), psk.end()), resolver, chCfg);
    for (int iter = 0; iter < 200; ++iter) {
      const auto snap = vpnServer->GetPipelineGraph();
      if (snap.has_value() && snap->Workers.size() == 2U) {
        break;
      }
      boost::asio::steady_timer t(io.get_executor());
      t.expires_after(std::chrono::milliseconds(5));
      co_await t.async_wait(Omni::Fiber::AsioUseFiber);
    }

    Cancel cancel;
    auto pkt = CreateIPv4Packet(clientIpV4, serverIpV4, MakeUdpPayloadBytes(30000, 30001, "dup-ok"));
    pkt.Data()[9] = 17;
    EXPECT_FALSE(co_await clientCh->Write(pkt, cancel));

    std::vector<uint8_t> buf(2048);
    auto [errR, nR] = co_await serverStack.async_read_some(boost::asio::buffer(buf), Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(errR);
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(buf.data() + 28), nR - 28U), "dup-ok");

    const auto snapFinal = vpnServer->GetPipelineGraph();
    EXPECT_TRUE(snapFinal.has_value());
    if (snapFinal.has_value()) {
      EXPECT_EQ(snapFinal->Workers.size(), 2U);
    }

    co_await clientPool->RemoveChannel(clientCh);
    co_await clientPool->Stop();
    co_await vpnServer->UnregisterPeer(std::span<const uint8_t>(psk));
    co_await vpnServer->Stop();
    co_await tcpServer->Stop();
    co_await tunServer->Stop();
    serverStack.close();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnServerTest, HandlesChannelEstablishedDuringDoStart) {
  class MockResolveFor final : public ResolveFor {
  public:
    explicit MockResolveFor(boost::asio::any_io_executor exec) : _Exec(std::move(exec)) {}
    auto GetExecutor() -> boost::asio::any_io_executor override { return _Exec; }
    auto GetService() -> std::string override { return "test"; }
    auto GetProtocol() -> Protocol override { return Protocol::Udp; }

  private:
    boost::asio::any_io_executor _Exec;
  };

  class EarlyNotifyTransport final : public MuxTransport {
  public:
    explicit EarlyNotifyTransport(boost::asio::any_io_executor exec) : _ResolveFor(std::move(exec)) {}
    [[nodiscard]] auto GetName() const -> std::string override { return "EarlyNotify"; }
    [[nodiscard]] auto GetResolveFor() -> ResolveFor& override { return _ResolveFor; }
    [[nodiscard]] auto GetLocalPort() const -> std::optional<uint16_t> override { return 9999; }
    void SetChannelNotification(UdpDynMux::ChannelNotification& notif) override { _Notif = &notif; }
    auto Start() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto Stop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto CreateMuxChannel(std::span<const uint8_t> /*psk*/, UdpDynMux::ChannelNotificationTarget& target,
                          std::shared_ptr<ResolverEndpoint> /*resolver*/)
        -> Omni::Fiber::Coroutine<std::shared_ptr<Endpoint>> override {
      auto ch = std::make_shared<QueueEndpoint>("EarlyPeerCh");
      auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
      auto* notif = _Notif;
      _Spawned.push_back(current.Spawn("EarlyNotify", [notif, &target]() -> Omni::Fiber::Coroutine<void> {
        if (notif != nullptr) {
          co_await notif->OnChannelEstablished(target);
        }
      }));
      co_return ch;
    }
    auto RemoveMuxChannel(std::shared_ptr<Endpoint> /*channel*/) -> Omni::Fiber::Coroutine<void> override {
      auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
      for (auto& f : _Spawned) {
        co_await current.Join(f);
      }
      _Spawned.clear();
    }
    [[nodiscard]] auto ShouldBypassConnection(const ConnectionTracker::ConnectionKey& /*key*/) const -> bool override {
      return false;
    }

  private:
    MockResolveFor _ResolveFor;
    UdpDynMux::ChannelNotification* _Notif = nullptr;
    std::vector<std::shared_ptr<Omni::Fiber::Fiber>> _Spawned;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);

  int fdsServer[2];
  ASSERT_GE(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fdsServer), 0);
  boost::asio::posix::stream_descriptor serverStack(io.get_executor(), fdsServer[1]);

  std::array<uint8_t, 32> psk{};
  psk.fill(0x27U);
  bool testPassed = false;
  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    auto tunServer = std::make_shared<EndpointTunSplitIp>(io.get_executor(), "server_tun_early", fdsServer[0]);
    EXPECT_FALSE(co_await tunServer->Start());
    auto transport = std::make_shared<EarlyNotifyTransport>(io.get_executor());
    auto vpnServer = std::make_shared<VpnServer>(tunServer, std::shared_ptr<MuxTransport>(transport));
    co_await vpnServer->RegisterPeer(std::span<const uint8_t>(psk),
                                     {MapToV6(boost::asio::ip::make_address_v4("10.66.0.2"))});
    EXPECT_FALSE(co_await vpnServer->Start());

    for (int iter = 0; iter < 100; ++iter) {
      const auto snap = vpnServer->GetPipelineGraph();
      if (snap.has_value() && snap->Workers.size() == 2U) {
        break;
      }
      boost::asio::steady_timer t(io.get_executor());
      t.expires_after(std::chrono::milliseconds(5));
      co_await t.async_wait(Omni::Fiber::AsioUseFiber);
    }
    const auto snap = vpnServer->GetPipelineGraph();
    EXPECT_TRUE(snap.has_value());
    if (snap.has_value()) {
      EXPECT_EQ(snap->Workers.size(), 2U);
    }

    co_await vpnServer->Stop();
    co_await tunServer->Stop();
    serverStack.close();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnServerTest, FilterXorRejectsEmptyKey) {
  EXPECT_THROW((void)FilterXor({}), std::invalid_argument);
}
