#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <set>
#include <span>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "ChaCha20Poly1305.hpp"
#include "Coroutine.hpp"
#include "EndpointFakeTcp.hpp"
#include "EndpointNode.hpp"
#include "EndpointTcpPool.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "ErrorCode.hpp"
#include "Fiber.hpp"
#include "FilterChaCha20Poly1305.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "IPv4TcpPacket.hpp"
#include "Manager.hpp"
#include "Packet.hpp"
#include "PipelineGraph.hpp"
#include "PipelineNode.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "TransportAuth.hpp"

namespace {

using namespace gh;
using boost::asio::ip::tcp;
using boost::asio::ip::udp;

TEST(ChaCha20Poly1305Test, Rfc8439AeadAndRfc5869HkdfOfficialVectors) {
  // RFC 8439 Section 2.8.2 official AEAD test vector
  const std::array<uint8_t, 32> key = {
      0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
      0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
  };
  const std::array<uint8_t, 12> nonce = {
      0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
  };
  const std::array<uint8_t, 12> aad = {
      0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
  };
  const auto plain = TcpPoolProto::AsBytes(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be "
      "it.");

  std::vector<uint8_t> cipher(plain.size());
  std::array<uint8_t, 16> tag{};
  ChaCha20Poly1305Seal(key, nonce, aad, plain, cipher, tag);

  // Verify first 8 bytes of ciphertext & exact 16-byte Poly1305 tag from RFC 8439 Section 2.8.2
  const std::array<uint8_t, 8> expectedCipherPrefix = {0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb};
  const std::array<uint8_t, 16> expectedTag = {
      0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
  };
  EXPECT_TRUE(std::equal(expectedCipherPrefix.begin(), expectedCipherPrefix.end(), cipher.begin()));
  EXPECT_EQ(tag, expectedTag);

  std::vector<uint8_t> opened(plain.size());
  ASSERT_TRUE(ChaCha20Poly1305Open(key, nonce, aad, cipher, tag, opened));
  EXPECT_TRUE(std::equal(plain.begin(), plain.end(), opened.begin()));

  // Bit flip in AAD or ciphertext must reject authentication
  cipher[10] ^= 0x01U;
  EXPECT_FALSE(ChaCha20Poly1305Open(key, nonce, aad, cipher, tag, opened));

  // RFC 5869 Appendix A.1 HKDF-SHA256 official test vector
  const std::vector<uint8_t> ikm(22, 0x0bU);
  const std::array<uint8_t, 13> salt = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
  const std::array<char, 10> infoChars = {'\xf0', '\xf1', '\xf2', '\xf3', '\xf4',
                                          '\xf5', '\xf6', '\xf7', '\xf8', '\xf9'};
  std::array<uint8_t, 42> okm{};
  HkdfSha256(ikm, salt, std::string_view(infoChars.data(), infoChars.size()), okm);
  EXPECT_EQ(okm[0], 0x3cU);
  EXPECT_EQ(okm[1], 0xb2U);
  EXPECT_EQ(okm[2], 0x5fU);
  EXPECT_EQ(okm[41], 0x65U);
}

TEST(ChaCha20Poly1305Test, FilterBidirectionalSealOpenReplayAndTamperIsolation) {
  const std::vector<uint8_t> key(32, 0x4BU);
  auto txFilter = std::make_shared<FilterChaCha20Poly1305>(key);
  auto rxFilter = std::make_shared<FilterChaCha20Poly1305>(key);

  std::vector<Packet> delivered;
  auto sink = std::make_shared<TapNode<Packet>>(
      "sink",
      [&delivered](const Packet& pkt) {
        Packet copy(pkt.DataSize());
        std::ranges::copy(pkt.Data(), copy.Data().begin());
        delivered.push_back(std::move(copy));
      },
      nullptr);

  // Inbound FilterNode (reverse = true -> Open)
  auto inboundNode = std::make_shared<FilterNode>("in", rxFilter, sink, true);
  // Outbound FilterNode (reverse = false -> Seal)
  std::vector<uint8_t> lastWireBytes;
  auto wireCapture = std::make_shared<TapNode<Packet>>(
      "wire", [&lastWireBytes](const Packet& pkt) { lastWireBytes.assign(pkt.Data().begin(), pkt.Data().end()); },
      inboundNode);
  auto outboundNode =
      std::make_shared<FilterNode>("out", txFilter, wireCapture, false);

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool done = false;
  manager.SpawnRoot("filter_aead_test", [&]() -> Omni::Fiber::Coroutine<void> {
    Cancel cancelObj;
    Packet original(64);
    for (std::size_t idx = 0; idx < 64U; ++idx) {
      original.Data()[idx] = static_cast<uint8_t>(idx + 1U);
    }

    Packet sendCopy(64, FilterChaCha20Poly1305::kNonceHeaderSize);
    std::ranges::copy(original.Data(), sendCopy.Data().begin());
    EXPECT_FALSE(co_await outboundNode->Push(sendCopy, cancelObj));
    EXPECT_EQ(delivered.size(), 1U);
    EXPECT_EQ(lastWireBytes.size(), 64U + FilterChaCha20Poly1305::kWireOverhead);
    EXPECT_TRUE(std::equal(original.Data().begin(), original.Data().end(), delivered[0].Data().begin()));

    // Replay of identical wire packet must be silently dropped by FilterNode without failing pipeline!
    Packet replayPkt(lastWireBytes.size());
    std::ranges::copy(lastWireBytes, replayPkt.Data().begin());
    EXPECT_FALSE(co_await inboundNode->Push(replayPkt, cancelObj));
    EXPECT_EQ(delivered.size(), 1U);
    EXPECT_EQ(rxFilter->ReplayDrops(), 1U);

    // Tampered wire packet must also be dropped cleanly without failing pipeline!
    Packet tamperedPkt(lastWireBytes.size());
    std::ranges::copy(lastWireBytes, tamperedPkt.Data().begin());
    tamperedPkt.Data()[15] ^= 0xFFU;
    EXPECT_FALSE(co_await inboundNode->Push(tamperedPkt, cancelObj));
    EXPECT_EQ(delivered.size(), 1U);
    EXPECT_EQ(rxFilter->AuthDrops(), 1U);

    done = true;
  });

  ioCtx.run();
  EXPECT_TRUE(done);
}

TEST(ChaCha20Poly1305Test, TcpPoolFrameLevelAeadWithHeaderLengthObfuscation) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  TcpPoolConfig poolCfg{};
  poolCfg.Cipher = TransportCipher::kChaCha20Poly1305;
  poolCfg.ObfuscateLength = true;

  auto server = std::make_shared<TcpPool>(ioCtx.get_executor(),
                                          tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0), poolCfg);
  auto client = std::make_shared<TcpPool>(ioCtx.get_executor(), poolCfg);

  bool passed = false;
  manager.SpawnRoot("tcp_pool_aead_e2e", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0xE1U);
    TcpPoolChannelConfig chCfg{};
    chCfg.Conns = 2;

    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetUdp(server->LocalEndpoint().address(), server->LocalEndpoint().port());
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetUdp), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    for (int retry = 0; retry < 50 && cliCh->GetStatsSnapshot().ReadyConns < 2U; ++retry) {
      timer.expires_after(std::chrono::milliseconds(10));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 2U);

    auto srvNode = std::make_shared<EndpointNode>(srvCh, "srv_aead_pool");
    auto graph = std::make_shared<PipelineGraph>("tcp_pool_aead_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(srvNode, srvNode->GetOutputSink()));

    Cancel cancelObj;
    constexpr uint32_t kCount = 40;
    for (uint32_t idx = 0; idx < kCount; ++idx) {
      Packet pkt(300);
      std::ranges::fill(pkt.Data(), static_cast<uint8_t>(idx + 7U));
      EXPECT_FALSE(co_await cliCh->Write(pkt, cancelObj));
    }

    for (uint32_t idx = 0; idx < kCount; ++idx) {
      Packet rxPkt;
      EXPECT_FALSE(co_await cliCh->Read(rxPkt, cancelObj));
      EXPECT_EQ(rxPkt.DataSize(), 300U);
    }

    co_await graph->Stop();
    co_await client->Stop();
    co_await server->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(ChaCha20Poly1305Test, FakeTcpFrameLevelAeadLengthObfuscationPreservesZeroRttOutOfOrder) {
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);

  FakeTcpConfig srvCfg{};
  srvCfg.LocalIp = "198.51.100.1";
  srvCfg.LocalPort = 8443;
  srvCfg.Cipher = TransportCipher::kChaCha20Poly1305;
  srvCfg.ObfuscateLength = true;

  FakeTcpConfig cliCfg{};
  cliCfg.LocalIp = "198.51.100.2";
  cliCfg.Cipher = TransportCipher::kChaCha20Poly1305;
  cliCfg.ObfuscateLength = true;

  auto server = std::make_shared<FakeTcp>(ioCtx.get_executor(), srvCfg);
  auto client = std::make_shared<FakeTcp>(ioCtx.get_executor(), cliCfg);

  std::deque<std::vector<uint8_t>> c2sWire;
  std::deque<std::vector<uint8_t>> s2cWire;
  uint32_t c2sPayloadSegs = 0;
  bool droppedOnce = false;
  bool verifiedObfuscatedLength = false;

  client->SetVirtualWireSender([&](std::span<const uint8_t> raw) {
    FakeTcpWire::ParsedTcpPacket parsed{};
    if (FakeTcpWire::ParseIpv4TcpPacket(raw, parsed, true) && !parsed.Payload.empty()) {
      ++c2sPayloadSegs;
      if (c2sPayloadSegs >= 2U) {
        // Post-handshake AEAD data segment: leading 2 bytes must NOT equal plaintext length (601)!
        const uint16_t wirePrefix16 = FakeTcpWire::ReadU16BE(parsed.Payload.first(2U));
        if (wirePrefix16 != 601U) {
          verifiedObfuscatedLength = true;
        }
      }
      if (c2sPayloadSegs == 3U && !droppedOnce) {
        droppedOnce = true;
        return;
      }
    }
    c2sWire.emplace_back(raw.begin(), raw.end());
  });
  server->SetVirtualWireSender([&](std::span<const uint8_t> raw) { s2cWire.emplace_back(raw.begin(), raw.end()); });

  auto pump = [&]() {
    while (!c2sWire.empty() || !s2cWire.empty()) {
      while (!c2sWire.empty()) {
        auto pkt = std::move(c2sWire.front());
        c2sWire.pop_front();
        server->InjectVirtualWirePacket(pkt);
      }
      while (!s2cWire.empty()) {
        auto pkt = std::move(s2cWire.front());
        s2cWire.pop_front();
        client->InjectVirtualWirePacket(pkt);
      }
    }
  };

  bool passed = false;
  manager.SpawnRoot("fake_tcp_aead_ooo", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    std::vector<uint8_t> psk(32, 0xD2U);
    FakeTcpChannelConfig chCfg{};
    chCfg.Conns = 1;
    auto srvCh = co_await server->CreateChannel(psk, chCfg);
    const udp::endpoint targetEp(boost::asio::ip::make_address_v4("198.51.100.1"), 8443);
    auto cliCh = co_await client->CreateChannel(psk, std::make_shared<ResolverStaticEndpoint>(targetEp), chCfg);

    boost::asio::steady_timer timer(ioCtx);
    for (int step = 0; step < 30 && cliCh->GetStatsSnapshot().ReadyConns < 1U; ++step) {
      pump();
      timer.expires_after(std::chrono::milliseconds(2));
      (void)co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    pump();
    EXPECT_EQ(cliCh->GetStatsSnapshot().ReadyConns, 1U);

    Cancel cancelObj;
    constexpr uint32_t kTotal = 8;
    for (uint32_t idx = 0; idx < kTotal; ++idx) {
      Packet pkt(600);
      std::ranges::fill(pkt.Data(), static_cast<uint8_t>(idx + 1U));
      FakeTcpWire::WriteU32BE(pkt.Data().first(4U), idx);
      EXPECT_FALSE(co_await cliCh->Write(pkt, cancelObj));
    }
    pump();

    std::set<uint32_t> tags;
    while (tags.size() < kTotal) {
      Packet rxPkt;
      EXPECT_FALSE(co_await srvCh->Read(rxPkt, cancelObj));
      EXPECT_EQ(rxPkt.DataSize(), 600U);
      tags.insert(FakeTcpWire::ReadU32BE(rxPkt.Data().first(4U)));
    }

    EXPECT_EQ(tags.size(), kTotal);
    EXPECT_TRUE(verifiedObfuscatedLength);
    EXPECT_GT(srvCh->GetStatsSnapshot().OooDirectDeliveries, 0U);
    EXPECT_GE(cliCh->GetStatsSnapshot().HolePatchRetransmits, 1U);

    co_await client->Stop();
    co_await server->Stop();
    co_await current.WaitAll();
    passed = true;
  });

  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(ChaCha20Poly1305Test, InPlaceSealOpenAndFakeTcpFrameBlockBoundaries) {
  const std::array<uint8_t, TransportAeadSession::kDirectionalMaterialBytes> material = [] {
    std::array<uint8_t, TransportAeadSession::kDirectionalMaterialBytes> mat{};
    for (std::size_t idx = 0; idx < mat.size(); ++idx) {
      mat[idx] = static_cast<uint8_t>((idx * 37U) + 11U);
    }
    return mat;
  }();

  const std::array<std::size_t, 9> sizes = {0U, 1U, 62U, 63U, 64U, 65U, 127U, 128U, 1380U};
  TransportAeadSession tx;
  TransportAeadSession rx;
  tx.InitChaCha20Poly1305(material, true);
  rx.InitChaCha20Poly1305(material, true);

  for (const std::size_t len : sizes) {
    std::vector<uint8_t> plain(len);
    for (std::size_t i = 0; i < len; ++i) {
      plain[i] = static_cast<uint8_t>((i * 13U + len) & 0xFFU);
    }

    // In-place ChaCha20Poly1305Seal & Open
    const auto key = std::span<const uint8_t>(material).first<kChaCha20KeySize>();
    const auto nonce =
        std::span<const uint8_t>(material).subspan(kChaCha20KeySize, kChaCha20NonceSize).first<kChaCha20NonceSize>();
    const std::array<uint8_t, 4> aad = {0xAA, 0xBB, 0xCC, 0xDD};
    std::vector<uint8_t> buf = plain;
    std::array<uint8_t, kPoly1305TagSize> tag{};
    ChaCha20Poly1305Seal(key, nonce, aad, buf, buf, tag);
    EXPECT_TRUE(ChaCha20Poly1305Open(key, nonce, aad, buf, tag, buf));
    EXPECT_EQ(buf, plain);

    // FakeTcp frame seal & open across 64-byte ChaCha20 block boundaries
    const uint64_t relSeq = 1000ULL + len * 7ULL;
    std::vector<uint8_t> wire(2U + 1U + len + kPoly1305TagSize + 8U, 0xEEU);
    const std::size_t wireLen = tx.SealFakeTcpFrame(relSeq, 0x01U, plain, wire);
    EXPECT_EQ(wireLen, 2U + 1U + len + kPoly1305TagSize);

    uint8_t ftype = 0;
    std::vector<uint8_t> out(std::max<std::size_t>(1U, len + 4U), 0xCCU);
    std::size_t outLen = 0;
    std::size_t consumed = 0;
    EXPECT_TRUE(
        rx.OpenFakeTcpFrame(relSeq, std::span<const uint8_t>(wire).first(wireLen), ftype, out, outLen, consumed));
    EXPECT_EQ(ftype, 0x01U);
    EXPECT_EQ(outLen, len);
    EXPECT_EQ(consumed, wireLen);
    out.resize(outLen);
    EXPECT_EQ(out, plain);

    // Corrupted tag must fail without touching plainInnerOut
    wire[wireLen - 1U] ^= 0x01U;
    std::vector<uint8_t> guardOut(std::max<std::size_t>(1U, len), 0x5AU);
    EXPECT_FALSE(
        rx.OpenFakeTcpFrame(relSeq, std::span<const uint8_t>(wire).first(wireLen), ftype, guardOut, outLen, consumed));
    if (len > 0U) {
      EXPECT_EQ(guardOut[0], 0x5AU);
    }
  }
}

} // namespace

TEST(ChaCha20Poly1305Test, PipelineGraphNegotiatesNonceHeadroomAutomatically) {
  class DummyEndpoint final : public Endpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "dummy"; }
    auto Read(Packet& /*pkt*/, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await cancel.GetFiberCancelEvent();
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto Write(Packet& /*pkt*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_return ErrorCode{};
    }
  protected:
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  };

  class Need4Sink final : public PipelineNodeBase, public PipelineSink<Packet> {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "need4"; }
    [[nodiscard]] auto GetRequiredInputConstraint(std::type_index inputType) const
        -> std::optional<ConstraintBox> override {
      if (inputType != std::type_index(typeid(Packet))) {
        return std::nullopt;
      }
      return ConstraintBox::Make<Packet>(PacketConstraint{.RequiredHeadroom = 4});
    }
    auto Push(Packet& /*pkt*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_return ErrorCode{};
    }
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    const std::vector<uint8_t> key(32, 0x33U);
    auto encFilter = std::make_shared<FilterChaCha20Poly1305>(key);
    auto ep = std::make_shared<DummyEndpoint>();
    EXPECT_FALSE(co_await ep->Start());
    auto epNode = std::make_shared<EndpointNode>(ep, "src_ep");
    auto sink = std::make_shared<Need4Sink>();
    auto filterNode = std::make_shared<FilterNode>("aead_out", encFilter, sink, false);

    auto graph = std::make_shared<PipelineGraph>("aead_hr_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(epNode, filterNode));
    // ChaCha20 nonce (12) + downstream sink (4) = 16 bytes propagated backward automatically!
    EXPECT_EQ(epNode->GetReadHeadroom(), FilterChaCha20Poly1305::kNonceHeaderSize + 4U);

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  ioCtx.restart();
  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(ChaCha20Poly1305Test, FilterNodeEnforcesHeadroomWithZeroNeedOrNullDownstream) {
  class ZeroNeedSink final : public PipelineNodeBase, public PipelineSink<Packet> {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "zero_need"; }
    auto Push(Packet& /*pkt*/, Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_return ErrorCode{};
    }
  };
  class DummyEp final : public Endpoint {
  public:
    [[nodiscard]] auto GetName() const -> std::string override { return "dummy_ep2"; }
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
    auto Read(Packet& /*p*/, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override {
      co_await cancel.GetFiberCancelEvent();
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto Write(Packet& /*p*/, Cancel& /*c*/) -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }
  };

  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("aead_zero_need", [&]() -> Omni::Fiber::Coroutine<void> {
    const std::vector<uint8_t> key(32, 0x44U);
    auto encFilter = std::make_shared<FilterChaCha20Poly1305>(key);
    auto ep = std::make_shared<DummyEp>();
    EXPECT_FALSE(co_await ep->Start());
    auto epNodeZero = std::make_shared<EndpointNode>(ep, "ep_zero");
    auto zeroSink = std::make_shared<ZeroNeedSink>();
    auto fnZero = std::make_shared<FilterNode>("aead_to_zero", encFilter, zeroSink, false);

    auto graph = std::make_shared<PipelineGraph>("aead_zero_graph");
    EXPECT_FALSE(co_await graph->Start());
    EXPECT_FALSE(co_await graph->AttachEndpoint(epNodeZero, fnZero));
    EXPECT_EQ(epNodeZero->GetReadHeadroom(), FilterChaCha20Poly1305::kNonceHeaderSize);

    auto epNodeBounded = std::make_shared<EndpointNode>(ep, "ep_bounded", 4U);
    auto fnNull = std::make_shared<FilterNode>("aead_to_null", encFilter, nullptr, false);
    EXPECT_EQ(co_await graph->AttachEndpoint(epNodeBounded, fnNull), Error(AppErrorCategory::kInvalidPacketReserved));

    EXPECT_FALSE(co_await graph->Stop());
    EXPECT_FALSE(co_await ep->Stop());
    passed = true;
    co_return;
  });

  ioCtx.restart();
  ioCtx.run();
  EXPECT_TRUE(passed);
}

TEST(ChaCha20Poly1305Test, CloneSharesKeyWithIndependentStateAndNoneRejectsBadFrameTypeAndBackSpaceUsesSize) {
  const std::vector<uint8_t> key(32, 0x55U);
  auto f1 = std::make_shared<FilterChaCha20Poly1305>(key);
  auto cloned = std::dynamic_pointer_cast<FilterChaCha20Poly1305>(f1->Clone());
  ASSERT_NE(cloned, nullptr);

  // Cloned instance shares derived key (peer decrypts seamlessly) and keeps independent replay state.
  auto peer = std::make_shared<FilterChaCha20Poly1305>(key);
  Packet p1(10, 12);
  std::ranges::fill(p1.Data(), uint8_t{0xA1});
  EXPECT_FALSE(cloned->SealInPlace(p1));
  EXPECT_FALSE(peer->OpenInPlace(p1));
  EXPECT_EQ(p1.DataSize(), 10U);
  EXPECT_EQ(p1.Data()[0], uint8_t{0xA1});

  // OpenFakeTcpFrame in kNone mode rejects unknown frameType != {1,2,3}.
  TransportAeadSession plainSess;
  std::array<uint8_t, 5> badWire{0x00, 0x02, 0x7F, 0x42, 0x00};
  std::array<uint8_t, 16> outPlain{};
  uint8_t ftype = 0;
  std::size_t innerLen = 0;
  std::size_t consumed = 0;
  EXPECT_FALSE(plainSess.OpenFakeTcpFrame(1ULL, std::span<const uint8_t>(badWire).first(4U), ftype, outPlain, innerLen,
                                          consumed));
  badWire[2] = 0x01;
  EXPECT_TRUE(plainSess.OpenFakeTcpFrame(1ULL, std::span<const uint8_t>(badWire).first(4U), ftype, outPlain, innerLen,
                                         consumed));
  EXPECT_EQ(ftype, 1U);

  // Packet::BackSpace() uses size(), never unconstructed capacity().
  Packet capPkt(8, 12);
  capPkt._Data.reserve(128);
  EXPECT_EQ(capPkt.BackSpace(), 0U);
}
