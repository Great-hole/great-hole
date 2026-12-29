#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <format>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "ChaCha20Poly1305.hpp"
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointFakeTcp.hpp"
#include "EndpointNode.hpp"
#include "EndpointTcpPool.hpp"
#include "EventQueue.hpp"
#include "FecCodec.hpp"
#include "FecConfig.hpp"
#include "FecNodes.hpp"
#include "FilterChaCha20Poly1305.hpp"
#include "InterfaceCommonTypes.hpp"
#include "LossSimulator.hpp"
#include "Manager.hpp"
#include "MuxTransport.hpp"
#include "Packet.hpp"
#include "PipelineGraph.hpp"
#include "PipelineNode.hpp"
#include "RoutingModeForTests.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "VpnClient.hpp"

using namespace gh;

namespace {

class MockDataPlaneCallbacks final : public Interface::DataPlaneCallbacks {
public:
  void OnVpnStateChanged(Interface::TunnelState /*state*/, const std::string& /*error*/) override {}
  void OnEndpointStateChanged(Interface::VpnEndpoint /*endpoint*/, Interface::TunnelState /*state*/,
                              const std::string& /*error*/) override {}
};

class MockEndpoint final : public Endpoint {
public:
  [[nodiscard]] auto GetName() const -> std::string override { return "MockEndpoint"; }
  [[nodiscard]] auto GetLastReadOffset() const -> std::size_t { return _LastReadOffset; }

  auto Read(Packet& pkt, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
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
    _LastReadOffset = pkt._Offset;
    auto src = _ReadQueue.PopFront();
    if (pkt._Offset > 0 && src._Offset < pkt._Offset) {
      Packet padded(src.DataSize() + pkt._Offset);
      padded._Offset = pkt._Offset;
      padded._Length = src.DataSize();
      std::ranges::copy(src.Data(), padded.Data().begin());
      pkt = std::move(padded);
    } else {
      pkt = std::move(src);
    }
    co_return ErrorCode{};
  }

  auto Write(Packet& pkt, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    Packet copy(pkt.DataSize());
    std::ranges::copy(pkt.Data(), copy.Data().begin());
    _WriteQueue.Push(std::move(copy));
    co_return ErrorCode{};
  }

  void PushRead(Packet pkt) { _ReadQueue.Push(std::move(pkt)); }

  auto PopWrite(Cancel& cancel) -> Omni::Fiber::Coroutine<Packet> {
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
  std::size_t _LastReadOffset = 0;
  Omni::Fiber::EventQueue<Packet> _ReadQueue;
  Omni::Fiber::EventQueue<Packet> _WriteQueue;
};

auto CreateTestIPv4Packet(const boost::asio::ip::address_v4& src, const boost::asio::ip::address_v4& dst,
                          uint8_t protocol, const std::vector<uint8_t>& payload) -> Packet {
  const std::size_t totalLen = 20U + payload.size();
  Packet pkt(totalLen);
  auto data = pkt.Data();
  std::ranges::fill(data, 0);
  data[0] = 0x45;
  data[2] = static_cast<uint8_t>((totalLen >> 8U) & 0xFFU);
  data[3] = static_cast<uint8_t>(totalLen & 0xFFU);
  data[8] = 64;
  data[9] = protocol;
  const auto srcBytes = src.to_bytes();
  std::ranges::copy(srcBytes, data.begin() + 12);
  const auto dstBytes = dst.to_bytes();
  std::ranges::copy(dstBytes, data.begin() + 16);
  std::ranges::copy(payload, data.begin() + 20);
  return pkt;
}

auto CreateUdpPayload(uint16_t srcPort, uint16_t dstPort) -> std::vector<uint8_t> {
  constexpr uint16_t kLen = 8;
  std::vector<uint8_t> payload(kLen, 0);
  payload[0] = static_cast<uint8_t>((srcPort >> 8U) & 0xFFU);
  payload[1] = static_cast<uint8_t>(srcPort & 0xFFU);
  payload[2] = static_cast<uint8_t>((dstPort >> 8U) & 0xFFU);
  payload[3] = static_cast<uint8_t>(dstPort & 0xFFU);
  payload[4] = 0;
  payload[5] = kLen;
  return payload;
}

} // namespace

namespace {

class InMemoryWireEndpoint final : public Endpoint {
public:
  explicit InMemoryWireEndpoint(std::string name) : _Name(std::move(name)) {}
  ~InMemoryWireEndpoint() override = default;

  void ConnectPeer(std::weak_ptr<InMemoryWireEndpoint> peer) { _Peer = std::move(peer); }

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    while (_RxQueue.IsEmpty()) {
      if (cancel.IsTriggered()) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
      auto [cancelFired, queueFired] =
          co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), [] -> void {}),
                                       Omni::Fiber::SelectPair(_RxQueue, [] -> void {}));
      (void)queueFired;
      if (cancelFired) {
        co_return Error(AppErrorCategory::kOperationAborted);
      }
    }
    packet = _RxQueue.PopFront();
    co_return ErrorCode{};
  }

  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (auto peer = _Peer.lock()) {
      Packet copy(packet.DataSize());
      std::ranges::copy(packet.Data(), copy.Data().begin());
      peer->_RxQueue.Push(std::move(copy));
    }
    co_return ErrorCode{};
  }

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  auto DoWork() -> Omni::Fiber::Coroutine<void> override { co_await _Service.value()._Stop.GetFiberCancelEvent(); }
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

private:
  std::string _Name;
  std::weak_ptr<InMemoryWireEndpoint> _Peer;
  Omni::Fiber::EventQueue<Packet> _RxQueue;
};

} // namespace

TEST(VpnMuxTransportTest, TcpPoolMuxTransportWithAeadFecAndSelfLoopBypass) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);
  MockDataPlaneCallbacks callbacks;
  std::shared_ptr<VpnClientSession> resolvedSession;
  bool testPassed = false;

  std::array<uint8_t, 32> psk32{};
  for (std::size_t idx = 0; idx < psk32.size(); ++idx) {
    psk32.at(idx) = static_cast<uint8_t>(0x30U + idx);
  }
  std::array<uint8_t, kChaCha20KeySize> aeadKey{};
  for (std::size_t idx = 0; idx < aeadKey.size(); ++idx) {
    aeadKey.at(idx) = static_cast<uint8_t>(0xA0U + idx);
  }

  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    TcpPoolConfig poolCfg{};
    poolCfg.Cipher = TransportCipher::kChaCha20Poly1305;
    poolCfg.ObfuscateLength = true;

    auto tcpServer = std::make_shared<TcpPool>(
        io.get_executor(), boost::asio::ip::tcp::endpoint(boost::asio::ip::address_v6::any(), 0), poolCfg);
    EXPECT_FALSE(co_await tcpServer->Start());
    const uint16_t serverPort = tcpServer->LocalEndpoint().port();
    EXPECT_GT(serverPort, 0U);

    TcpPoolChannelConfig chCfg{};
    chCfg.Conns = 2;
    auto serverCh = co_await tcpServer->CreateChannel(std::vector<uint8_t>(psk32.begin(), psk32.end()), chCfg);
    EXPECT_NE(serverCh, nullptr);
    if (!serverCh) {
      co_return;
    }

    FecConfig fecCfg{};
    fecCfg.Algo = static_cast<uint8_t>(OverheadAlgo::kStatic);
    fecCfg.Overhead = 0.25F;
    fecCfg.MaxOverhead = 0.25F;
    fecCfg.TimeoutMs = 5;
    fecCfg.MaxBatch = 4;

    auto serverInner = std::make_shared<MockEndpoint>();
    EXPECT_FALSE(co_await serverInner->Start());
    auto serverAead = std::make_shared<FilterChaCha20Poly1305>(aeadKey);
    std::shared_ptr<Filter> serverFilter = serverAead;

    auto serverGraph = std::make_shared<PipelineGraph>("TcpPoolPeerGraph");
    EXPECT_FALSE(co_await serverGraph->Start());
    auto serverInnerNode = std::make_shared<EndpointNode>(serverInner, "server_inner");
    auto serverOuterNode = std::make_shared<EndpointNode>(serverCh, "server_outer");
    auto serverFecSession = std::make_shared<FecSession>(fecCfg);
    auto serverWireOut =
        std::make_shared<FilterNode>("server_filter_out", serverFilter, serverOuterNode->GetOutputSink(), false);
    auto serverFecEnc =
        std::make_shared<FecEncodeNode>("server_fec_enc", serverFecSession, io.get_executor(), serverWireOut);
    auto serverFecDec = std::make_shared<FecDecodeNode>("server_fec_dec", serverFecSession, io.get_executor(),
                                                        serverInnerNode->GetOutputSink());
    auto serverWireIn = std::make_shared<FilterNode>("server_filter_in", serverFilter, serverFecDec, true);

    EXPECT_FALSE(co_await serverGraph->AttachWorker(serverFecEnc));
    EXPECT_FALSE(co_await serverGraph->AttachWorker(serverFecDec));
    EXPECT_FALSE(co_await serverGraph->AttachEndpoint(serverInnerNode, std::static_pointer_cast<PipelineSink<Packet>>(serverFecEnc)));
    EXPECT_FALSE(co_await serverGraph->AttachEndpoint(serverOuterNode, serverWireIn));

    auto mockTun = std::make_shared<MockEndpoint>();
    auto tcpClient = std::make_shared<TcpPool>(io.get_executor(), poolCfg);
    auto clientTransport = std::make_shared<TcpPoolMuxTransport>(tcpClient, chCfg);
    auto clientAead = std::make_shared<FilterChaCha20Poly1305>(aeadKey);

    auto routingMode = std::make_unique<RoutingModeForTests>(
        [&](const ConnectionTracker::ConnectionKey&) -> std::optional<ConnectionTracker::Selector::Action> {
          if (resolvedSession) {
            return ConnectionTracker::Selector::Action(
                std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{resolvedSession}));
          }
          return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
        });
    routingMode->PushEndpoint(mockTun);

    auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    VpnClient::TunnelOptions opts{};
    opts.Transport = clientTransport;
    opts.CustomFilter = clientAead;
    opts.Fec = fecCfg;

    EXPECT_FALSE(co_await client->StartWithOptions(std::move(routingMode), std::move(opts)));

    const std::string serverAddr = std::format("127.0.0.1:{}", serverPort);
    auto sessionWeak = client->AddEndpoint(std::span<const uint8_t>(psk32), serverAddr);
    resolvedSession = sessionWeak.lock();
    EXPECT_NE(resolvedSession, nullptr);
    if (!resolvedSession) {
      co_return;
    }

    co_await client->StartEndpoint(sessionWeak);
    while (!resolvedSession->State.IsState<VpnClientSession::State::kRunning>()) {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(5));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    // Verify TCP self-loop bypass matches outer TcpPool destination while ignoring inner destinations
    const ConnectionTracker::Ip4TcpKey outerTcpFlow{
        .LocalAddress = boost::asio::ip::address_v4::loopback(),
        .RemoteAddress = boost::asio::ip::address_v4::loopback(),
        .LocalPort = 54321,
        .RemotePort = serverPort,
    };
    const auto outerAction = client->Resolve(outerTcpFlow);
    EXPECT_TRUE(outerAction.has_value());
    if (outerAction.has_value()) {
      EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(*outerAction));
    }

    const ConnectionTracker::Ip4TcpKey innerTcpFlow{
        .LocalAddress = boost::asio::ip::make_address_v4("10.0.0.1"),
        .RemoteAddress = boost::asio::ip::make_address_v4("10.0.0.2"),
        .LocalPort = 54321,
        .RemotePort = 443,
    };
    EXPECT_FALSE(client->Resolve(innerTcpFlow).has_value());

    // Graph must own OsEndpoint + SessionEndpoint + FecEnc + FecDec (4 workers)
    const auto clientSnap = client->GetPipelineGraph();
    EXPECT_TRUE(clientSnap.has_value());
    if (clientSnap.has_value()) {
      EXPECT_EQ(clientSnap->Workers.size(), 4U);
    }

    // Bidirectional inner IPv4 UDP packet round-trip
    Cancel cancelObj;
    const auto srcIp = boost::asio::ip::make_address_v4("10.10.0.1");
    const auto dstIp = boost::asio::ip::make_address_v4("10.10.0.2");
    auto outPkt = CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(12000, 13000));
    const auto expectedLen = outPkt.DataSize();
    mockTun->PushRead(std::move(outPkt));

    Packet serverRx = co_await serverInner->PopWrite(cancelObj);
    EXPECT_EQ(serverRx.DataSize(), expectedLen);

    auto replyPkt = CreateTestIPv4Packet(dstIp, srcIp, 17, CreateUdpPayload(13000, 12000));
    serverInner->PushRead(std::move(replyPkt));

    Packet clientRx = co_await mockTun->PopWrite(cancelObj);
    EXPECT_EQ(clientRx.DataSize(), expectedLen);

    const auto stats = VpnClient::GetTrafficStats(sessionWeak);
    EXPECT_TRUE(stats.has_value());
    if (stats.has_value()) {
      EXPECT_EQ(stats->State, Interface::TunnelState::Running);
      EXPECT_GE(stats->ForwardPackets, 1U);
      EXPECT_GE(stats->BackwardPackets, 1U);
    }

    co_await client->StopEndpoint(sessionWeak);
    EXPECT_TRUE(resolvedSession->State.IsState<VpnClientSession::State::kNone>());
    const auto afterStopSnap = client->GetPipelineGraph();
    EXPECT_TRUE(afterStopSnap.has_value());
    if (afterStopSnap.has_value()) {
      EXPECT_EQ(afterStopSnap->Workers.size(), 1U);
    }

    EXPECT_FALSE(co_await client->Stop());
    co_await serverGraph->Stop();
    co_await serverInner->Stop();
    co_await tcpServer->Stop();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(VpnMuxTransportTest, FakeTcpMuxTransportWithFecRecoversUnderPacketLoss) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);
  MockDataPlaneCallbacks callbacks;
  std::shared_ptr<VpnClientSession> resolvedSession;
  bool testPassed = false;

  std::array<uint8_t, 32> psk32{};
  for (std::size_t idx = 0; idx < psk32.size(); ++idx) {
    psk32.at(idx) = static_cast<uint8_t>(0x60U + idx);
  }

  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    auto clientWire = std::make_shared<InMemoryWireEndpoint>("FakeTcpClientWire");
    auto serverWire = std::make_shared<InMemoryWireEndpoint>("FakeTcpServerWire");
    clientWire->ConnectPeer(serverWire);
    serverWire->ConnectPeer(clientWire);
    EXPECT_FALSE(co_await serverWire->Start());

    FakeTcpConfig serverFakeCfg{};
    serverFakeCfg.LocalIp = "198.51.100.1";
    serverFakeCfg.LocalPort = 8443;
    serverFakeCfg.Cipher = TransportCipher::kChaCha20Poly1305;

    FakeTcpConfig clientFakeCfg{};
    clientFakeCfg.LocalIp = "198.51.100.2";
    clientFakeCfg.LocalPort = 0;
    clientFakeCfg.Cipher = TransportCipher::kChaCha20Poly1305;

    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 2;

    auto fakeServer = std::make_shared<FakeTcp>(io.get_executor(), serverWire, serverFakeCfg);
    EXPECT_FALSE(co_await fakeServer->Start());
    auto serverCh = co_await fakeServer->CreateChannel(std::vector<uint8_t>(psk32.begin(), psk32.end()), chCfg);
    EXPECT_NE(serverCh, nullptr);
    if (!serverCh) {
      co_return;
    }

    FecConfig fecCfg{};
    fecCfg.Algo = static_cast<uint8_t>(OverheadAlgo::kStatic);
    fecCfg.Overhead = 0.75F;
    fecCfg.MaxOverhead = 0.75F;
    fecCfg.TimeoutMs = 4;
    fecCfg.MaxBatch = 4;

    auto serverInner = std::make_shared<MockEndpoint>();
    EXPECT_FALSE(co_await serverInner->Start());
    auto serverGraph = std::make_shared<PipelineGraph>("FakeTcpPeerGraph");
    EXPECT_FALSE(co_await serverGraph->Start());
    auto serverInnerNode = std::make_shared<EndpointNode>(serverInner, "faketcp_server_inner");
    auto serverOuterNode = std::make_shared<EndpointNode>(serverCh, "faketcp_server_outer");
    auto serverFecSession = std::make_shared<FecSession>(fecCfg);
    auto serverFecEnc = std::make_shared<FecEncodeNode>("faketcp_server_fec_enc", serverFecSession, io.get_executor(),
                                                        serverOuterNode->GetOutputSink());
    auto serverFecDec = std::make_shared<FecDecodeNode>("faketcp_server_fec_dec", serverFecSession, io.get_executor(),
                                                        serverInnerNode->GetOutputSink());
    EXPECT_FALSE(co_await serverGraph->AttachWorker(serverFecEnc));
    EXPECT_FALSE(co_await serverGraph->AttachWorker(serverFecDec));
    EXPECT_FALSE(co_await serverGraph->AttachEndpoint(serverInnerNode, std::static_pointer_cast<PipelineSink<Packet>>(serverFecEnc)));
    EXPECT_FALSE(co_await serverGraph->AttachEndpoint(serverOuterNode, std::static_pointer_cast<PipelineSink<Packet>>(serverFecDec)));

    // Deterministic 1-in-5 outer FEC frame drop (20% loss, <= 1 drop per 4-packet RS batch)
    class EveryFifthDropPattern final : public LossPattern {
    public:
      [[nodiscard]] auto ShouldDrop(uint64_t packetSeq, double /*elapsedSeconds*/) -> bool override {
        return (packetSeq % 5ULL) == 2ULL;
      }
      [[nodiscard]] auto CurrentRate() const -> float override { return 0.20F; }
      [[nodiscard]] auto Name() const -> std::string override { return "EveryFifth"; }
    };
    auto lossFilter = std::make_shared<FilterLossSimulator>(std::make_unique<EveryFifthDropPattern>(), false);

    auto mockTun = std::make_shared<MockEndpoint>();
    auto fakeClient = std::make_shared<FakeTcp>(io.get_executor(), clientWire, clientFakeCfg);
    auto clientTransport = std::make_shared<FakeTcpMuxTransport>(fakeClient, chCfg, clientWire);

    auto routingMode = std::make_unique<RoutingModeForTests>(
        [&](const ConnectionTracker::ConnectionKey&) -> std::optional<ConnectionTracker::Selector::Action> {
          if (resolvedSession) {
            return ConnectionTracker::Selector::Action(
                std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{resolvedSession}));
          }
          return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
        });
    routingMode->PushEndpoint(mockTun);

    auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    VpnClient::TunnelOptions opts{};
    opts.Transport = clientTransport;
    opts.CustomFilter = lossFilter;
    opts.Fec = fecCfg;

    EXPECT_FALSE(co_await client->StartWithOptions(std::move(routingMode), std::move(opts)));

    auto sessionWeak = client->AddEndpoint(std::span<const uint8_t>(psk32), "198.51.100.1:8443");
    resolvedSession = sessionWeak.lock();
    EXPECT_NE(resolvedSession, nullptr);
    if (!resolvedSession) {
      co_return;
    }

    co_await client->StartEndpoint(sessionWeak);
    while (!resolvedSession->State.IsState<VpnClientSession::State::kRunning>()) {
      boost::asio::steady_timer waitTimer(io.get_executor());
      waitTimer.expires_after(std::chrono::milliseconds(5));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }

    // Verify FakeTcp outer peer flow is bypassed by VpnClient::Resolve
    const ConnectionTracker::Ip4TcpKey fakeOuterFlow{
        .LocalAddress = boost::asio::ip::make_address_v4("198.51.100.2"),
        .RemoteAddress = boost::asio::ip::make_address_v4("198.51.100.1"),
        .LocalPort = 40000,
        .RemotePort = 8443,
    };
    const auto bypassRes = client->Resolve(fakeOuterFlow);
    EXPECT_TRUE(bypassRes.has_value());
    if (bypassRes.has_value()) {
      EXPECT_TRUE(std::holds_alternative<Interface::ByPassRoute>(*bypassRes));
    }

    Cancel cancelObj;
    const auto srcIp = boost::asio::ip::make_address_v4("10.20.0.1");
    const auto dstIp = boost::asio::ip::make_address_v4("10.20.0.2");
    constexpr std::size_t kBurstCount = 12;
    for (std::size_t idx = 0; idx < kBurstCount; ++idx) {
      auto pkt = CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(static_cast<uint16_t>(20000 + idx), 21000));
      mockTun->PushRead(std::move(pkt));
    }

    for (std::size_t idx = 0; idx < kBurstCount; ++idx) {
      Packet got = co_await serverInner->PopWrite(cancelObj);
      EXPECT_EQ(got.DataSize(), 28U);
    }

    EXPECT_FALSE(co_await client->Stop());
    co_await serverGraph->Stop();
    co_await serverInner->Stop();
    co_await fakeServer->Stop();
    co_await serverWire->Stop();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}


TEST(MuxTransportAndFecTest, VpnClientCustomFilterOptionalDistinguishesNulloptFromExplicitNull) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);

  class CountingRoutingMode final : public RoutingModeForTests {
  public:
    CountingRoutingMode(int& count, std::shared_ptr<Filter> retFilter)
        : RoutingModeForTests(
              [](const ConnectionTracker::ConnectionKey&) -> std::optional<ConnectionTracker::Selector::Action> {
                return std::nullopt;
              }),
          _CreateFilterCount(count), _RetFilter(std::move(retFilter)) {}

    auto CreateFilter(std::vector<char> /*key*/) -> std::shared_ptr<Filter> override {
      ++_CreateFilterCount;
      return _RetFilter;
    }

  private:
    int& _CreateFilterCount;
    std::shared_ptr<Filter> _RetFilter;
  };

  bool testPassed = false;
  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    MockDataPlaneCallbacks callbacks;
    std::array<uint8_t, 32> key{};
    key.fill(0x5AU);
    auto defaultFilter = std::make_shared<FilterChaCha20Poly1305>(key);

    {
      int createCount = 0;
      auto mode = std::make_unique<CountingRoutingMode>(createCount, defaultFilter);
      mode->PushEndpoint(std::make_shared<MockEndpoint>());
      auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);
      VpnClient::TunnelOptions opts{};
      opts.CustomFilter = std::shared_ptr<Filter>{nullptr};
      EXPECT_FALSE(co_await client->StartWithOptions(std::move(mode), std::move(opts)));
      EXPECT_EQ(createCount, 0);
      EXPECT_FALSE(co_await client->Stop());
    }

    {
      int createCount = 0;
      auto mode = std::make_unique<CountingRoutingMode>(createCount, defaultFilter);
      mode->PushEndpoint(std::make_shared<MockEndpoint>());
      auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);
      VpnClient::TunnelOptions opts{};
      EXPECT_FALSE(opts.CustomFilter.has_value());
      EXPECT_FALSE(co_await client->StartWithOptions(std::move(mode), std::move(opts)));
      EXPECT_EQ(createCount, 1);
      EXPECT_FALSE(co_await client->Stop());
    }

    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}

TEST(MuxTransportAndFecTest, VpnClientUdpDynMuxFecAeadResolvesHeadroomAndClonesFilterPerSession) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);

  std::array<uint8_t, 16> psk1{};
  psk1.fill(0x11U);
  std::array<uint8_t, 16> psk2{};
  psk2.fill(0x22U);
  std::array<uint8_t, 32> aeadKey{};
  aeadKey.fill(0x73U);

  class ServerTarget final : public UdpDynMux::ChannelNotificationTarget {};
  class ServerNotif final : public UdpDynMux::ChannelNotification {
  public:
    auto OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
      co_return;
    }
    auto OnChannelClosed(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
      co_return;
    }
  };

  bool testPassed = false;
  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    ServerNotif serverNotif;
    auto serverMux = std::make_shared<UdpDynMux>(io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::any(), 0));
    serverMux->SetChannelNotification(serverNotif);
    EXPECT_FALSE(co_await serverMux->Start());
    const uint16_t srvPort = serverMux->LocalEndpoint().port();

    ServerTarget t1;
    ServerTarget t2;
    auto srvCh1 = co_await serverMux->CreateChannel(psk1, t1);
    auto srvCh2 = co_await serverMux->CreateChannel(psk2, t2);

    auto mockTun = std::make_shared<MockEndpoint>();
    auto clientMux = std::make_shared<UdpDynMux>(io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::any(), 0));
    auto clientTransport = std::make_shared<UdpDynMuxMuxTransport>(clientMux);

    std::shared_ptr<VpnClientSession> s1;
    std::shared_ptr<VpnClientSession> s2;
    auto mode = std::make_unique<RoutingModeForTests>(
        [&](const ConnectionTracker::ConnectionKey& key) -> std::optional<ConnectionTracker::Selector::Action> {
          if (const auto* udp = std::get_if<ConnectionTracker::Ip4UdpKey>(&key)) {
            if (udp->RemotePort == 51001 && s1) {
              return ConnectionTracker::Selector::Action(
                  std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{s1}));
            }
            if (udp->RemotePort == 51002 && s2) {
              return ConnectionTracker::Selector::Action(
                  std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{s2}));
            }
          }
          return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
        });
    mode->PushEndpoint(mockTun);

    FecConfig fecCfg{};
    fecCfg.Overhead = 0.25F;
    fecCfg.MaxOverhead = 0.25F;
    fecCfg.TimeoutMs = 5;
    fecCfg.MaxBatch = 4;

    MockDataPlaneCallbacks callbacks;
    auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    VpnClient::TunnelOptions opts{};
    opts.Transport = clientTransport;
    opts.CustomFilter = std::make_shared<FilterChaCha20Poly1305>(aeadKey);
    opts.Fec = fecCfg;
    EXPECT_FALSE(co_await client->StartWithOptions(std::move(mode), std::move(opts)));

    auto w1 = client->AddEndpoint(std::span<const uint8_t>(psk1), std::format("127.0.0.1:{}", srvPort));
    auto w2 = client->AddEndpoint(std::span<const uint8_t>(psk2), std::format("127.0.0.1:{}", srvPort));
    s1 = w1.lock();
    s2 = w2.lock();
    co_await client->StartEndpoint(w1);
    co_await client->StartEndpoint(w2);

    for (int iter = 0; iter < 300; ++iter) {
      if (s1->State.IsState<VpnClientSession::State::kRunning>() &&
          s2->State.IsState<VpnClientSession::State::kRunning>()) {
        break;
      }
      boost::asio::steady_timer t(io.get_executor());
      t.expires_after(std::chrono::milliseconds(5));
      co_await t.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_TRUE(s1->State.IsState<VpnClientSession::State::kRunning>());
    EXPECT_TRUE(s2->State.IsState<VpnClientSession::State::kRunning>());

    auto srcIp = boost::asio::ip::make_address_v4("10.30.0.2");
    auto dstIp = boost::asio::ip::make_address_v4("10.30.0.1");
    auto pkt1 = CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(41001, 51001));
    auto pkt2 = CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(41002, 51002));
    mockTun->PushRead(std::move(pkt1));
    mockTun->PushRead(std::move(pkt2));

    Cancel cancel;
    Packet rx1;
    Packet rx2;
    EXPECT_FALSE(co_await srvCh1->Read(rx1, cancel));
    EXPECT_FALSE(co_await srvCh2->Read(rx2, cancel));
    EXPECT_GE(rx1.DataSize(), FilterChaCha20Poly1305::kWireOverhead);
    EXPECT_GE(rx2.DataSize(), FilterChaCha20Poly1305::kWireOverhead);
    EXPECT_NE(std::vector<uint8_t>(rx1.Data().begin(), rx1.Data().begin() + 4),
              std::vector<uint8_t>(rx2.Data().begin(), rx2.Data().begin() + 4));

    FilterChaCha20Poly1305 dec1(aeadKey);
    FilterChaCha20Poly1305 dec2(aeadKey);
    EXPECT_FALSE(dec1.OpenInPlace(rx1));
    EXPECT_FALSE(dec2.OpenInPlace(rx2));

    EXPECT_FALSE(co_await client->Stop());
    co_await serverMux->RemoveChannel(srvCh1);
    co_await serverMux->RemoveChannel(srvCh2);
    co_await serverMux->Stop();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}


TEST(MuxTransportAndFecTest, VpnClientUdpDynMuxNoFecAeadResolvesOutboundHeadroomAfterSessionStart) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager fiberManager(executor);

  std::array<uint8_t, 16> psk{};
  psk.fill(0x33U);
  std::array<uint8_t, 32> aeadKey{};
  aeadKey.fill(0x91U);

  class ServerTarget final : public UdpDynMux::ChannelNotificationTarget {};
  class ServerNotif final : public UdpDynMux::ChannelNotification {
  public:
    auto OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
      co_return;
    }
    auto OnChannelClosed(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
      co_return;
    }
  };

  bool testPassed = false;
  fiberManager.SpawnRoot("TestRoot", [&]() -> Omni::Fiber::Coroutine<void> {
    ServerNotif serverNotif;
    auto serverMux = std::make_shared<UdpDynMux>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::any(), 0));
    serverMux->SetChannelNotification(serverNotif);
    EXPECT_FALSE(co_await serverMux->Start());
    const uint16_t srvPort = serverMux->LocalEndpoint().port();

    ServerTarget target;
    auto srvCh = co_await serverMux->CreateChannel(psk, target);

    auto mockTun = std::make_shared<MockEndpoint>();
    auto clientMux = std::make_shared<UdpDynMux>(io.get_executor());
    auto clientTransport = std::make_shared<UdpDynMuxMuxTransport>(clientMux);

    std::shared_ptr<VpnClientSession> session;
    auto mode = std::make_unique<RoutingModeForTests>(
        [&](const ConnectionTracker::ConnectionKey&) -> std::optional<ConnectionTracker::Selector::Action> {
          if (session) {
            return ConnectionTracker::Selector::Action(
                std::make_unique<VpnClient::Mark>(VpnClient::Mark::RouteVia{session}));
          }
          return ConnectionTracker::Selector::Action(std::make_unique<VpnClient::Mark>(VpnClient::Mark::Discard{}));
        });
    mode->PushEndpoint(mockTun);

    MockDataPlaneCallbacks callbacks;
    auto client = std::make_shared<VpnClient>(io.get_executor(), callbacks);
    VpnClient::TunnelOptions opts{};
    opts.Transport = clientTransport;
    opts.CustomFilter = std::make_shared<FilterChaCha20Poly1305>(aeadKey);
    // Explicitly no FEC so FilterFwd + UdpDynMux headroom propagates back into OsEndpoint.
    EXPECT_FALSE(co_await client->StartWithOptions(std::move(mode), std::move(opts)));

    auto w = client->AddEndpoint(std::span<const uint8_t>(psk), std::format("127.0.0.1:{}", srvPort));
    session = w.lock();
    co_await client->StartEndpoint(w);

    for (int iter = 0; iter < 300; ++iter) {
      if (session->State.IsState<VpnClientSession::State::kRunning>()) {
        break;
      }
      boost::asio::steady_timer t(io.get_executor());
      t.expires_after(std::chrono::milliseconds(5));
      co_await t.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_TRUE(session->State.IsState<VpnClientSession::State::kRunning>());

    auto srcIp = boost::asio::ip::make_address_v4("10.31.0.2");
    auto dstIp = boost::asio::ip::make_address_v4("10.31.0.1");
    // Packet 1 wakes the pre-established OsEndpoint Read(); Packet 2 runs after ResolveConstraints().
    mockTun->PushRead(CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(42001, 52001)));
    mockTun->PushRead(CreateTestIPv4Packet(srcIp, dstIp, 17, CreateUdpPayload(42002, 52002)));

    Cancel cancel;
    Packet rx;
    EXPECT_FALSE(co_await srvCh->Read(rx, cancel));
    EXPECT_GE(mockTun->GetLastReadOffset(), FilterChaCha20Poly1305::kNonceHeaderSize + 2U);

    FilterChaCha20Poly1305 dec(aeadKey);
    EXPECT_FALSE(dec.OpenInPlace(rx));

    EXPECT_FALSE(co_await client->Stop());
    co_await serverMux->RemoveChannel(srvCh);
    co_await serverMux->Stop();
    testPassed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(testPassed);
}
