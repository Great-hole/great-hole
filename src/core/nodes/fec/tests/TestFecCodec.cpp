#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "AdaptiveOverhead.hpp"
#include "Asio.hpp"
#include "Cancel.hpp"
#include "FecConfig.hpp"
#include "FecProtocol.hpp"
#include "FecSession.hpp"
#include "FilterNode.hpp"
#include "LossSimulator.hpp"
#include "Manager.hpp"
#include "PacketOperator.hpp"
#include "PipelineNode.hpp"
#include "RS256.hpp"
#include "RsDecoder.hpp"
#include "RsEncoder.hpp"

namespace {

using Bytes = std::vector<uint8_t>;
using TimePoint = gh::PacketOperator::TimePoint;

void PushPacket(gh::PacketOperator& op, gh::Packet pkt, std::vector<gh::Packet>& out, TimePoint now) {
  auto res = op.OnPacket(std::move(pkt), now);
  for (auto& p : res.Packets) {
    out.push_back(std::move(p));
  }
}

void TickCodec(gh::PacketOperator& op, std::vector<gh::Packet>& out, TimePoint now) {
  auto res = op.OnTimer(now);
  for (auto& p : res.Packets) {
    out.push_back(std::move(p));
  }
}

auto MakeEncoder(const gsl::not_null<std::shared_ptr<gh::FecSession>>& session) -> gh::RsEncoder {
  const auto& cfg = session->GetConfig();
  return gh::RsEncoder(
      session, gh::AdaptiveOverhead::Create(cfg.Algo, cfg.Overhead, cfg.MaxOverhead, cfg.SafetyMargin, cfg.LossAlpha));
}

auto MakeEncoder(const gh::FecConfig& cfg) -> gh::RsEncoder {
  return MakeEncoder(std::make_shared<gh::FecSession>(cfg));
}

auto BaseTime() -> TimePoint { return TimePoint{std::chrono::seconds(100)}; }

auto MakePayload(std::size_t length, uint32_t seed) -> Bytes {
  Bytes bytes(length);
  for (std::size_t idx = 0; idx < length; ++idx) {
    bytes[idx] = static_cast<uint8_t>(idx * 13U + seed * 47U);
  }
  return bytes;
}

auto MakePacket(const Bytes& bytes) -> gh::Packet {
  gh::Packet pkt(bytes.size());
  std::ranges::copy(bytes, pkt.Data().begin());
  return pkt;
}

void DrainRepairs(gh::RsEncoder& encoder, std::vector<gh::Packet>& wire, TimePoint& clock, uint32_t ticks,
                  int64_t stepMs = 2) {
  for (uint32_t idx = 0; idx < ticks; ++idx) {
    clock += std::chrono::milliseconds(stepMs);
    TickCodec(encoder, wire, clock);
  }
}

auto ExtractBytes(const gh::Packet& pkt) -> Bytes {
  const auto span = pkt.Data();
  return {span.begin(), span.end()};
}

class CollectNode final : public gh::PipelineNodeBase, public gh::PipelineSink<gh::Packet> {
public:
  [[nodiscard]] auto GetName() const -> std::string override { return "collect"; }
  auto Push(gh::Packet& packet, gh::Cancel& /*cancel*/) -> Omni::Fiber::Coroutine<gh::ErrorCode> override {
    Received.push_back(ExtractBytes(packet));
    co_return gh::ErrorCode{};
  }
  std::vector<Bytes> Received;
};

TEST(FecProtocolTest, RoundTripsAllFrameTypesAndRejectsMalformed) {
  const Bytes payload = MakePayload(320, 7);

  {
    auto pkt = gh::BuildFecSourcePacket(25U, 0x123456U, payload);
    const auto parsed = gh::ParseFecFrame(pkt.Data());
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->Version, gh::kFecProtocolVersion);
    EXPECT_EQ(parsed->FeedbackLossByte, 25U);
    EXPECT_EQ(parsed->Type, gh::FecFrameType::kSource);
    const auto& view = std::get<gh::FecSourceFrameView>(parsed->Body);
    EXPECT_EQ(view.Seq, 0x123456U);
    EXPECT_EQ(view.PayloadLen, 320U);
    EXPECT_EQ(Bytes(view.Payload.begin(), view.Payload.end()), payload);
  }

  {
    const Bytes repSym = MakePayload(128, 11);
    auto pkt = gh::BuildFecRepairPacket(50U, 0xABCDEFU, 12U, 3U, 4U, repSym);
    const auto parsed = gh::ParseFecFrame(pkt.Data());
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->Type, gh::FecFrameType::kRepair);
    const auto& view = std::get<gh::FecRepairFrameView>(parsed->Body);
    EXPECT_EQ(view.BatchId, 0xABCDEFU);
    EXPECT_EQ(view.SrcCount, 12U);
    EXPECT_EQ(view.RepairIdx, 3U);
    EXPECT_EQ(view.Stride, 4U);
    EXPECT_EQ(view.SymbolSize, 128U);
    EXPECT_EQ(Bytes(view.RepairSymbol.begin(), view.RepairSymbol.end()), repSym);
  }

  {
    const Bytes smallPayload = MakePayload(64, 3);
    auto pkt = gh::BuildFecSmallPacket(10U, 0x98765U, 2U, smallPayload);
    const auto parsed = gh::ParseFecFrame(pkt.Data());
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->Type, gh::FecFrameType::kSmall);
    const auto& view = std::get<gh::FecSmallFrameView>(parsed->Body);
    EXPECT_EQ(view.SmallSeq, 0x98765U);
    EXPECT_EQ(view.CopyIdx, 2U);
    EXPECT_EQ(Bytes(view.Payload.begin(), view.Payload.end()), smallPayload);
  }

  {
    auto ping = gh::BuildFecPingPacket(5U, 123456789ULL);
    const auto parsedPing = gh::ParseFecFrame(ping.Data());
    ASSERT_TRUE(parsedPing.has_value());
    EXPECT_TRUE(parsedPing->IsControl());
    EXPECT_EQ(std::get<gh::FecPingFrameView>(parsedPing->Body).TimestampUs, 123456789ULL);

    auto fb = gh::BuildFecFeedbackPacket(30U, true, 123456789ULL, 22U, 9U);
    const auto parsedFb = gh::ParseFecFrame(fb.Data());
    ASSERT_TRUE(parsedFb.has_value());
    EXPECT_TRUE(parsedFb->IsControl());
    const auto& fbView = std::get<gh::FecFeedbackFrameView>(parsedFb->Body);
    EXPECT_TRUE(fbView.HasEcho);
    EXPECT_EQ(fbView.EchoTimestampUs, 123456789ULL);
    EXPECT_EQ(fbView.BurstLenX10, 22U);
    EXPECT_EQ(fbView.LossGen, 9U);
  }

  // Truncated and wrong-version packets must return std::nullopt safely.
  const std::vector<uint8_t> tooShort = {0x01, 0x00, 0x01, 0x00};
  EXPECT_FALSE(gh::ParseFecFrame(tooShort).has_value());

  auto badVer = gh::BuildFecPingPacket(0U, 42ULL);
  badVer.Data()[0] = 99U;
  EXPECT_FALSE(gh::ParseFecFrame(badVer.Data()).has_value());
}

TEST(RS256Test, AppliesNonUnitFirstInverseCoefficient) {
  constexpr uint32_t kSymbols = 4;
  constexpr uint32_t kSymSize = 600;
  std::vector<Bytes> source;
  for (uint32_t idx = 0; idx < kSymbols; ++idx) {
    source.push_back(MakePayload(kSymSize, idx));
  }
  std::vector<Bytes> repairs;
  gh::RS256::EncodeRepair(source, kSymSize, gh::RS256::BuildCoeffs(kSymbols, 2), repairs);

  std::vector<Bytes> known;
  std::vector<Bytes> rows;
  std::vector<Bytes> recovered;
  for (uint32_t idx : {0U, 2U, 3U}) {
    known.push_back(source[idx]);
    rows.emplace_back(kSymbols, 0);
    rows.back()[idx] = 1U;
  }
  known.push_back(repairs[0]);
  rows.push_back(gh::RS256::RepairRow(kSymbols, 0));
  ASSERT_TRUE(gh::RS256::Decode(known, kSymSize, rows, recovered));
  EXPECT_EQ(recovered, source);
}

TEST(RS256Test, CauchyIsStrictlyMdsNoSingularityAndHandlesMax256Boundary) {
  constexpr uint32_t kSrc = 20;
  constexpr uint32_t kRep = 10;
  constexpr uint32_t kSymSize = 64;
  std::vector<Bytes> source;
  for (uint32_t idx = 0; idx < kSrc; ++idx) {
    source.push_back(MakePayload(kSymSize, idx + 1U));
  }
  std::vector<Bytes> repairs;
  gh::RS256::EncodeRepair(source, kSymSize, gh::RS256::BuildCoeffs(kSrc, kRep), repairs);

  auto verify = [&](const std::vector<uint32_t>& lost, const std::vector<uint32_t>& repIdxs) {
    std::vector<Bytes> known;
    std::vector<Bytes> rows;
    std::vector<Bytes> out;
    for (uint32_t idx = 0; idx < kSrc; ++idx) {
      if (std::ranges::find(lost, idx) != lost.end()) {
        continue;
      }
      known.push_back(source[idx]);
      rows.emplace_back(kSrc, 0);
      rows.back()[idx] = 1U;
    }
    for (uint32_t repIdx : repIdxs) {
      known.push_back(repairs[repIdx]);
      rows.push_back(gh::RS256::RepairRow(kSrc, repIdx));
    }
    ASSERT_TRUE(gh::RS256::Decode(known, kSymSize, rows, out));
    EXPECT_EQ(out, source);
  };

  verify({0, 3, 4}, {0, 2, 5});
  verify({1, 7, 13, 19}, {0, 3, 6, 9});
  for (uint32_t idxA = 0; idxA < kSrc; ++idxA) {
    for (uint32_t idxB = idxA + 1; idxB < kSrc; ++idxB) {
      for (uint32_t idxC = idxB + 1; idxC < kSrc; ++idxC) {
        verify({idxA, idxB, idxC}, {0, 2, 5});
      }
    }
  }

  // Boundary k + m = 256 (k=250, m=6, repair index 5 -> x = 255 in GF(256))
  std::vector<Bytes> bigSrc;
  for (uint32_t idx = 0; idx < 250; ++idx) {
    bigSrc.push_back(MakePayload(16, 500 + idx));
  }
  std::vector<Bytes> bigRep;
  gh::RS256::EncodeRepair(bigSrc, 16, gh::RS256::BuildCoeffs(250, 6), bigRep);
  std::vector<Bytes> bigKnown;
  std::vector<Bytes> bigRows;
  for (uint32_t idx = 2; idx < 250; ++idx) {
    bigKnown.push_back(bigSrc[idx]);
    bigRows.emplace_back(250, 0);
    bigRows.back()[idx] = 1U;
  }
  bigKnown.push_back(bigRep[0]);
  bigRows.push_back(gh::RS256::RepairRow(250, 0));
  bigKnown.push_back(bigRep[5]);
  bigRows.push_back(gh::RS256::RepairRow(250, 5));
  std::vector<Bytes> bigOut;
  ASSERT_TRUE(gh::RS256::Decode(bigKnown, 16, bigRows, bigOut));
  EXPECT_EQ(bigOut, bigSrc);
}

TEST(LossSimulatorTest, AllPatternsAndFilterNodeIntegration) {
  for (uint8_t model = 0; model <= 6; ++model) {
    auto patA = gh::LossPattern::Create(model, 0.25F, 0.05F, 4U, 12345U);
    auto patB = gh::LossPattern::Create(model, 0.25F, 0.05F, 4U, 12345U);
    uint32_t dropsA = 0;
    uint32_t dropsB = 0;
    for (uint64_t seq = 0; seq < 200; ++seq) {
      const double sec = static_cast<double>(seq) * 0.2;
      const bool dropA = patA->ShouldDrop(seq, sec);
      const bool dropB = patB->ShouldDrop(seq, sec);
      EXPECT_EQ(dropA, dropB);
      if (dropA) {
        ++dropsA;
      }
      if (dropB) {
        ++dropsB;
      }
    }
    EXPECT_EQ(dropsA, dropsB);
    if (model == 0U) {
      EXPECT_EQ(dropsA, 0U);
    } else {
      EXPECT_GT(dropsA, 0U);
    }
  }

  // Verify FilterLossSimulator inside FilterNode preserves FEC PING control frames and drops ~50% data frames
  boost::asio::io_context ioCtx;
  Omni::Fiber::AsioExecutor executor(ioCtx.get_executor());
  Omni::Fiber::Manager manager(executor);
  auto collector = std::make_shared<CollectNode>();
  gh::LossSimulatorConfig simCfg{
      .Pattern = static_cast<uint8_t>(gh::LossModel::kBernoulli),
      .Rate = 0.50F,
      .Seed = 20261228U,
      .DropFecControlFrames = false,
  };
  auto simFilter = std::make_shared<gh::FilterLossSimulator>(simCfg);
  auto filterNode = std::make_shared<gh::FilterNode>("loss_sim", simFilter, collector);

  manager.SpawnRoot("run_loss_filter", [&]() -> Omni::Fiber::Coroutine<void> {
    gh::Cancel cancel;
    for (uint32_t idx = 0; idx < 20; ++idx) {
      auto ping = gh::BuildFecPingPacket(0U, idx);
      auto err = co_await filterNode->Push(ping, cancel);
      EXPECT_FALSE(err);
    }
    EXPECT_EQ(collector->Received.size(), 20U); // 100% control frames preserved!

    collector->Received.clear();
    std::vector<gh::Packet> batch;
    batch.reserve(200);
    for (uint32_t idx = 0; idx < 200; ++idx) {
      batch.push_back(gh::BuildFecSourcePacket(0U, idx + 1U, MakePayload(300, idx)));
    }
    for (auto& pkt : batch) {
      EXPECT_FALSE(co_await filterNode->Push(pkt, cancel));
    }
  });
  ioCtx.run();

  EXPECT_EQ(simFilter->GetSeenPackets(), 200U);
  EXPECT_GT(simFilter->GetDroppedPackets(), 60U);
  EXPECT_LT(simFilter->GetDroppedPackets(), 140U);
  EXPECT_EQ(collector->Received.size() + simFilter->GetDroppedPackets(), 200U);
}

class RsRecoveryTest : public ::testing::TestWithParam<std::tuple<int, bool, bool>> {};

TEST_P(RsRecoveryTest, PreservesExactPayloads) {
  const auto [dropIdx, boundary, highRepairIndex] = GetParam();
  gh::FecConfig cfg;
  cfg.SymbolSize = 1440;
  cfg.MaxBatch = 4;
  cfg.Overhead = highRepairIndex ? 1.5F : 0.5F;
  cfg.MaxOverhead = 1.5F;
  cfg.TimeoutMs = 60000;
  cfg.PingIntervalMs = 0;

  TimePoint clock = BaseTime();
  auto encoder = MakeEncoder(cfg);
  gh::RsDecoder decoder(std::make_shared<gh::FecSession>(cfg));
  std::vector<Bytes> expected;
  std::vector<gh::Packet> wire;
  std::vector<gh::Packet> decoded;

  for (uint32_t idx = 0; idx < cfg.MaxBatch; ++idx) {
    expected.push_back(MakePayload(boundary ? cfg.SymbolSize - 2U : 300U + idx * 311U, idx));
    PushPacket(encoder, MakePacket(expected.back()), wire, clock);
  }
  ASSERT_EQ(wire.size(), cfg.MaxBatch);
  DrainRepairs(encoder, wire, clock, highRepairIndex ? 6U : 2U);
  ASSERT_EQ(wire.size(), cfg.MaxBatch + (highRepairIndex ? 6U : 2U));

  for (auto& pkt : wire) {
    const auto parsed = gh::ParseFecFrame(pkt.Data());
    ASSERT_TRUE(parsed.has_value());
    if (parsed->Type == gh::FecFrameType::kSource) {
      const auto& src = std::get<gh::FecSourceFrameView>(parsed->Body);
      if (static_cast<int>(src.Seq) == dropIdx + 1) {
        continue;
      }
    } else if (parsed->Type == gh::FecFrameType::kRepair && highRepairIndex) {
      const auto& rep = std::get<gh::FecRepairFrameView>(parsed->Body);
      if (rep.RepairIdx < cfg.MaxBatch) {
        continue;
      }
    }
    PushPacket(decoder, std::move(pkt), decoded, clock);
  }

  std::vector<Bytes> actual;
  actual.reserve(decoded.size());
  for (const auto& pkt : decoded) {
    actual.push_back(ExtractBytes(pkt));
  }
  std::ranges::sort(expected);
  std::ranges::sort(actual);
  EXPECT_EQ(actual, expected);
}

INSTANTIATE_TEST_SUITE_P(RoundTrip, RsRecoveryTest,
                         ::testing::Values(std::tuple{-1, false, false}, std::tuple{0, false, false},
                                           std::tuple{1, false, false}, std::tuple{3, false, false},
                                           std::tuple{-1, true, false}, std::tuple{1, true, false},
                                           std::tuple{0, false, true}, std::tuple{1, false, true},
                                           std::tuple{3, false, true}));

TEST(RsCodecTest, RejectsSourceLargerThanSymbol) {
  gh::FecConfig cfg;
  cfg.SymbolSize = 300;
  cfg.PingIntervalMs = 0;
  gh::RsDecoder decoder(std::make_shared<gh::FecSession>(cfg));
  auto oversized = gh::BuildFecSourcePacket(0U, 1U, MakePayload(299, 1));
  std::vector<gh::Packet> decoded;
  PushPacket(decoder, std::move(oversized), decoded, BaseTime());
  EXPECT_TRUE(decoded.empty());
}

TEST(RsCodecTest, ClearsPaddingWhenSourceSlotsAreReused) {
  gh::FecConfig cfg;
  cfg.SymbolSize = 1440;
  cfg.MaxBatch = 4;
  cfg.Overhead = 0.5F;
  cfg.TimeoutMs = 60000;
  cfg.PingIntervalMs = 0;

  TimePoint clock = BaseTime();
  auto encoder = MakeEncoder(cfg);
  gh::RsDecoder decoder(std::make_shared<gh::FecSession>(cfg));
  std::vector<gh::Packet> wire;
  std::vector<gh::Packet> decoded;
  std::vector<Bytes> expected;

  for (uint32_t idx = 0; idx < cfg.MaxBatch; ++idx) {
    auto oldPkt = gh::BuildFecSourcePacket(0U, idx + 1U, MakePayload(cfg.SymbolSize - 2U, idx));
    PushPacket(decoder, std::move(oldPkt), decoded, clock);
    expected.push_back(MakePayload(300U + idx * 50U, idx));
    PushPacket(encoder, MakePacket(expected.back()), wire, clock);
  }
  decoded.clear();
  DrainRepairs(encoder, wire, clock, 2);

  // Shift seq by +4096 (0x1000) so it maps to the exact same 4096-ring slots as 1..4!
  for (auto& pkt : wire) {
    const auto parsed = gh::ParseFecFrame(pkt.Data());
    ASSERT_TRUE(parsed.has_value());
    if (parsed->Type == gh::FecFrameType::kSource) {
      const auto& src = std::get<gh::FecSourceFrameView>(parsed->Body);
      if (src.Seq == 2U) {
        continue;
      }
      auto shifted = gh::BuildFecSourcePacket(parsed->FeedbackLossByte, src.Seq + 0x1000U, src.Payload);
      PushPacket(decoder, std::move(shifted), decoded, clock);
    } else if (parsed->Type == gh::FecFrameType::kRepair) {
      const auto& rep = std::get<gh::FecRepairFrameView>(parsed->Body);
      auto shifted = gh::BuildFecRepairPacket(parsed->FeedbackLossByte, rep.BatchId + 0x1000U, rep.SrcCount,
                                              rep.RepairIdx, rep.Stride, rep.RepairSymbol);
      PushPacket(decoder, std::move(shifted), decoded, clock);
    }
  }

  std::vector<Bytes> actual;
  for (const auto& pkt : decoded) {
    actual.push_back(ExtractBytes(pkt));
  }
  std::ranges::sort(expected);
  std::ranges::sort(actual);
  EXPECT_EQ(actual, expected);
}

class RsOverheadTest : public ::testing::TestWithParam<int> {};

TEST_P(RsOverheadTest, KeepsConfiguredRepairFloorAfterCleanSamples) {
  gh::FecConfig cfg;
  cfg.SymbolSize = 1300;
  cfg.MaxBatch = 20;
  cfg.TimeoutMs = 60000;
  cfg.Overhead = 1.05F;
  cfg.MaxOverhead = 1.5F;
  cfg.PingIntervalMs = 0;

  TimePoint clock = BaseTime();
  auto session = std::make_shared<gh::FecSession>(cfg);
  auto controller = gh::AdaptiveOverhead::Create(static_cast<uint8_t>(GetParam()), cfg.Overhead, cfg.MaxOverhead);
  for (int idx = 0; idx < 2000; ++idx) {
    controller->Update(0.0F);
  }
  gh::RsEncoder encoder(session, std::move(controller));
  std::vector<gh::Packet> wire;
  for (uint32_t idx = 0; idx < cfg.MaxBatch; ++idx) {
    PushPacket(encoder, MakePacket(MakePayload(1000, idx)), wire, clock);
  }
  DrainRepairs(encoder, wire, clock, 31);
  const auto repairs = std::ranges::count_if(wire, [](const gh::Packet& pkt) {
    const auto parsed = gh::ParseFecFrame(pkt.Data());
    return parsed.has_value() && parsed->Type == gh::FecFrameType::kRepair;
  });
  EXPECT_GE(repairs, 21);
  EXPECT_LE(repairs, 30);
}

INSTANTIATE_TEST_SUITE_P(AllAlgorithms, RsOverheadTest, ::testing::Range(0, 8));

TEST(RsCodecTest, ClampsSmallPacketFloorAndRepairMaximumAndHonorsDeadband) {
  TimePoint clock = BaseTime();

  {
    gh::FecConfig cfg;
    cfg.Overhead = 0.8F;
    cfg.MaxOverhead = 1.5F;
    cfg.PingIntervalMs = 0;
    gh::RsEncoder encoder(std::make_shared<gh::FecSession>(cfg), std::make_shared<gh::AlgoStatic>(0.0F));
    std::vector<gh::Packet> wire;
    PushPacket(encoder, MakePacket(MakePayload(100, 1)), wire, clock);
    EXPECT_EQ(wire.size(), 1U);
    DrainRepairs(encoder, wire, clock, 8, 3);
    EXPECT_EQ(wire.size(), 5U);
  }

  {
    gh::FecConfig cfg;
    cfg.SymbolSize = 1300;
    cfg.MaxBatch = 4;
    cfg.Overhead = 0.5F;
    cfg.MaxOverhead = 1.5F;
    cfg.TimeoutMs = 60000;
    cfg.PingIntervalMs = 0;
    gh::RsEncoder encoder(std::make_shared<gh::FecSession>(cfg), std::make_shared<gh::AlgoStatic>(3.0F));
    std::vector<gh::Packet> wire;
    for (uint32_t idx = 0; idx < cfg.MaxBatch; ++idx) {
      PushPacket(encoder, MakePacket(MakePayload(1000, idx)), wire, clock);
    }
    DrainRepairs(encoder, wire, clock, 12);
    EXPECT_EQ(wire.size(), 10U);
  }

  {
    gh::FecConfig cfg;
    cfg.SymbolSize = 1382;
    cfg.MaxBatch = 4;
    cfg.Overhead = 0.04F;
    cfg.MaxOverhead = 0.50F;
    cfg.LossDeadband = 0.004F;
    cfg.RepeatRatio = 0.0F;
    cfg.RepeatRatioMin = 0.0F;
    cfg.RepeatRatioMax = 2.5F;
    cfg.TimeoutMs = 60000;
    cfg.PingIntervalMs = 0;
    cfg.FeedbackTimeoutMs = 0;
    cfg.Algo = 6;

    auto session = std::make_shared<gh::FecSession>(cfg);
    session->SetPeerFeedbackForTest(0.001F, 1.0F, 1U, clock);
    auto encoder = MakeEncoder(session);

    std::vector<gh::Packet> wire;
    PushPacket(encoder, MakePacket(MakePayload(84, 1)), wire, clock);
    DrainRepairs(encoder, wire, clock, 4, 3);
    EXPECT_EQ(wire.size(), 1U);

    wire.clear();
    for (uint32_t idx = 0; idx < 4; ++idx) {
      PushPacket(encoder, MakePacket(MakePayload(900, idx)), wire, clock);
    }
    DrainRepairs(encoder, wire, clock, 4, 3);
    EXPECT_EQ(wire.size(), 4U); // All repairs suppressed by deadband!

    // Once peer loss exceeds deadband, redundant small copies activate immediately
    session->SetPeerFeedbackForTest(0.05F, 1.5F, 2U, clock);
    wire.clear();
    PushPacket(encoder, MakePacket(MakePayload(84, 2)), wire, clock);
    DrainRepairs(encoder, wire, clock, 4, 3);
    EXPECT_GE(wire.size(), 2U);
  }
}

TEST(RsCodecTest, SmallPacket512WindowDedupAndIdenticalPayloadsAndNoFalseResync) {
  TimePoint clock = BaseTime();
  gh::FecConfig cfg;
  cfg.SymbolSize = 600;
  cfg.Overhead = 0.20F;
  cfg.MaxOverhead = 0.50F;
  cfg.RepeatRatio = 1.0F;
  cfg.RepeatRatioMin = 1.0F;
  cfg.RepeatRatioMax = 2.0F;
  cfg.PingIntervalMs = 0;

  auto enc = MakeEncoder(cfg);
  gh::RsDecoder dec(std::make_shared<gh::FecSession>(cfg));

  // 1) Identical consecutive payloads with reordered redundant copies
  const Bytes pktA = MakePayload(80, 1);
  const Bytes pktB = MakePayload(80, 2);
  const Bytes pktC = MakePayload(80, 2); // identical to pktB

  std::vector<gh::Packet> wireA;
  std::vector<gh::Packet> wireB;
  std::vector<gh::Packet> wireC;
  PushPacket(enc, MakePacket(pktA), wireA, clock);
  DrainRepairs(enc, wireA, clock, 4, 3);
  PushPacket(enc, MakePacket(pktB), wireB, clock);
  DrainRepairs(enc, wireB, clock, 4, 3);
  PushPacket(enc, MakePacket(pktC), wireC, clock);
  DrainRepairs(enc, wireC, clock, 4, 3);
  ASSERT_GE(wireA.size(), 2U);
  ASSERT_GE(wireB.size(), 2U);
  ASSERT_GE(wireC.size(), 2U);

  std::vector<gh::Packet> decoded;
  PushPacket(dec, std::move(wireA[0]), decoded, clock);
  PushPacket(dec, std::move(wireB[0]), decoded, clock);
  PushPacket(dec, std::move(wireA[1]), decoded, clock);
  PushPacket(dec, std::move(wireB[1]), decoded, clock);
  PushPacket(dec, std::move(wireC[0]), decoded, clock);
  PushPacket(dec, std::move(wireC[1]), decoded, clock);
  ASSERT_EQ(decoded.size(), 3U);
  EXPECT_EQ(ExtractBytes(decoded[0]), pktA);
  EXPECT_EQ(ExtractBytes(decoded[1]), pktB);
  EXPECT_EQ(ExtractBytes(decoded[2]), pktC);

  // 2) 512-packet high-rate burst dedup + stale copyIdx>0 suppression
  auto enc2 = MakeEncoder(cfg);
  gh::RsDecoder dec2(std::make_shared<gh::FecSession>(cfg));
  decoded.clear();
  std::vector<gh::Packet> delayedCopies;
  std::vector<gh::Packet> veryStaleCopies;

  for (uint32_t idx = 0; idx < 650; ++idx) {
    if (idx == 290U) {
      clock += std::chrono::milliseconds(130);
      std::vector<gh::Packet> discard;
      TickCodec(enc2, discard, clock);
    }
    std::vector<gh::Packet> wire;
    PushPacket(enc2, MakePacket(MakePayload(84, 20000U + idx)), wire, clock);
    if (idx != 295U) {
      PushPacket(dec2, std::move(wire[0]), decoded, clock);
    }
    if (idx < 16U) {
      DrainRepairs(enc2, wire, clock, 1, 3);
      if (wire.size() >= 2U) {
        veryStaleCopies.push_back(std::move(wire[1]));
      }
    } else if (idx >= 290U && idx < 310U) {
      DrainRepairs(enc2, wire, clock, 1, 3);
      if (wire.size() >= 2U) {
        delayedCopies.push_back(std::move(wire[1]));
      }
    }
  }
  ASSERT_EQ(decoded.size(), 649U);
  ASSERT_EQ(delayedCopies.size(), 20U);
  ASSERT_EQ(veryStaleCopies.size(), 16U);

  for (auto& copyPkt : delayedCopies) {
    PushPacket(dec2, std::move(copyPkt), decoded, clock);
  }
  EXPECT_EQ(decoded.size(), 650U);

  for (auto& stalePkt : veryStaleCopies) {
    PushPacket(dec2, std::move(stalePkt), decoded, clock);
  }
  EXPECT_EQ(decoded.size(), 650U);
}

TEST(RsCodecTest, RawLossNotMaskedAndAdaptiveRecoveryUnder8PercentBurstLoss) {
  TimePoint clock = BaseTime();

  // 1) Raw wire loss stays ~10% even when FEC recovers 100% of packets
  {
    gh::FecConfig cfg;
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 10;
    cfg.Overhead = 0.50F;
    cfg.MaxOverhead = 0.60F;
    cfg.TimeoutMs = 60000;
    cfg.LossWindowGroups = 25;
    cfg.PingIntervalMs = 0;

    auto decSession = std::make_shared<gh::FecSession>(cfg);
    auto encoder = MakeEncoder(cfg);
    gh::RsDecoder decoder(decSession);

    uint32_t totalSent = 0;
    uint32_t totalDelivered = 0;
    for (uint32_t batch = 0; batch < 25; ++batch) {
      std::vector<gh::Packet> wire;
      std::vector<gh::Packet> decoded;
      for (uint32_t idx = 0; idx < cfg.MaxBatch; ++idx) {
        PushPacket(encoder, MakePacket(MakePayload(400, batch * 20U + idx)), wire, clock);
        ++totalSent;
      }
      DrainRepairs(encoder, wire, clock, 8, 2);
      for (auto& pkt : wire) {
        const auto parsed = gh::ParseFecFrame(pkt.Data());
        ASSERT_TRUE(parsed.has_value());
        if (parsed->Type == gh::FecFrameType::kSource) {
          const auto seq = std::get<gh::FecSourceFrameView>(parsed->Body).Seq;
          if ((seq % 10U) == 5U) {
            continue;
          }
        }
        PushPacket(decoder, std::move(pkt), decoded, clock);
      }
      totalDelivered += static_cast<uint32_t>(decoded.size());
    }
    EXPECT_EQ(totalDelivered, totalSent);
    EXPECT_NEAR(decSession->GetLocalLossRate(), 0.10F, 0.025F);
  }

  // 2) Closed-loop adaptive recovery under 8% Gilbert(B=2) burst loss
  {
    gh::FecConfig cfg;
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 20;
    cfg.Overhead = 0.08F;
    cfg.MaxOverhead = 0.60F;
    cfg.SafetyMargin = 0.01F;
    cfg.Algo = 6;
    cfg.LossAlpha = 0.1F;
    cfg.LossWindowGroups = 30;
    cfg.TimeoutMs = 60000;
    cfg.PingIntervalMs = 0;
    cfg.FeedbackTimeoutMs = 0;

    auto encSession = std::make_shared<gh::FecSession>(cfg);
    auto decSession = std::make_shared<gh::FecSession>(cfg);
    auto encoder = MakeEncoder(encSession);
    gh::RsDecoder decoder(decSession);

    gh::PatternGilbert gilbert(0.08F, 2U, 20261128U);
    uint64_t wireSeq = 0;
    uint32_t evalSent = 0;
    uint32_t evalDelivered = 0;
    uint32_t evalWireLost = 0;

    for (uint32_t batch = 0; batch < 100; ++batch) {
      encSession->SetPeerFeedbackForTest(decSession->GetLocalLossRate(), decSession->GetLocalBurstLen(),
                                         decSession->GetLocalLossGen(), clock);
      std::vector<gh::Packet> wire;
      std::vector<gh::Packet> decoded;
      for (uint32_t idx = 0; idx < cfg.MaxBatch; ++idx) {
        PushPacket(encoder, MakePacket(MakePayload(400, batch * 31U + idx)), wire, clock);
      }
      DrainRepairs(encoder, wire, clock, 20, 1);
      for (auto& pkt : wire) {
        const auto parsed = gh::ParseFecFrame(pkt.Data());
        ASSERT_TRUE(parsed.has_value());
        if (gilbert.ShouldDrop(wireSeq++, 0.0)) {
          if (parsed->Type == gh::FecFrameType::kSource && batch >= 20U) {
            ++evalWireLost;
          }
          continue;
        }
        PushPacket(decoder, std::move(pkt), decoded, clock);
      }
      if (batch >= 20U) {
        evalSent += cfg.MaxBatch;
        evalDelivered += static_cast<uint32_t>(decoded.size());
      }
    }

    const double rawLoss = static_cast<double>(evalWireLost) / evalSent;
    const double residualLoss = static_cast<double>(evalSent - evalDelivered) / evalSent;
    EXPECT_GT(rawLoss, 0.05);
    EXPECT_LT(residualLoss, 0.015);
  }
}

TEST(AdaptiveOverheadTest, AlgoPiSignAndBurstAwareDecayAndFiniteBlockSizing) {
  auto piCtrl = gh::AdaptiveOverhead::Create(3, 0.08F, 0.60F, 0.01F, 0.1F);
  const float oh0 = piCtrl->GetOverhead();
  for (int idx = 0; idx < 20; ++idx) {
    piCtrl->Update(0.10F);
  }
  EXPECT_GT(piCtrl->GetOverhead(), oh0 + 0.15F);

  auto burstCtrl = gh::AdaptiveOverhead::Create(6, 0.08F, 0.45F, 0.01F, 0.1F);
  burstCtrl->Update(0.0F);
  burstCtrl->Update(0.18F);
  EXPECT_GE(burstCtrl->GetEffectiveLoss(), 0.17F);
  for (int idx = 0; idx < 3; ++idx) {
    burstCtrl->Update(0.0F);
  }
  EXPECT_GT(burstCtrl->GetEffectiveLoss(), 0.13F);
  for (int idx = 0; idx < 60; ++idx) {
    burstCtrl->Update(0.0F);
  }
  EXPECT_LT(burstCtrl->GetEffectiveLoss(), 0.02F);

  EXPECT_GE(gh::AdaptiveOverhead::ComputeFiniteBlockRepairs(20, 0.08F, 1.0F, 0.08F, 0.50F, 0.01F), 6U);
  EXPECT_GE(gh::AdaptiveOverhead::ComputeFiniteBlockRepairs(20, 0.10F, 2.0F, 0.08F, 0.50F, 0.01F), 7U);
  EXPECT_LE(gh::AdaptiveOverhead::ComputeFiniteBlockRepairs(20, 0.40F, 2.0F, 0.08F, 0.60F, 0.01F), 12U);
  EXPECT_EQ(gh::AdaptiveOverhead::ComputeFiniteBlockRepairs(20, 0.0F, 1.0F, 0.08F, 0.50F, 0.01F), 2U);
}

TEST(RsCodecTest, Interleaving12PacketBurstAnd24BitWraparoundAndReorderHoldback) {
  TimePoint clock = BaseTime();

  // 1) 3-lane interleaving recovers 12 consecutive dropped source shards
  {
    gh::FecConfig cfg;
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 20;
    cfg.InterleaveDepth = 3;
    cfg.Overhead = 0.35F;
    cfg.MaxOverhead = 0.35F;
    cfg.TimeoutMs = 20;
    cfg.PingIntervalMs = 0;

    auto encoder = MakeEncoder(cfg);
    gh::RsDecoder decoder(std::make_shared<gh::FecSession>(cfg));
    std::vector<Bytes> expected;
    std::vector<gh::Packet> wire;
    std::vector<gh::Packet> decoded;

    for (uint32_t idx = 0; idx < 180; ++idx) {
      expected.push_back(MakePayload(400, 1000U + idx));
      PushPacket(encoder, MakePacket(expected.back()), wire, clock);
    }
    clock += std::chrono::milliseconds(25);
    DrainRepairs(encoder, wire, clock, 90, 1);

    uint32_t dropped = 0;
    for (auto& pkt : wire) {
      const auto parsed = gh::ParseFecFrame(pkt.Data());
      ASSERT_TRUE(parsed.has_value());
      if (parsed->Type == gh::FecFrameType::kSource) {
        const uint32_t seq = std::get<gh::FecSourceFrameView>(parsed->Body).Seq;
        if (seq >= 80U && seq < 92U) {
          ++dropped;
          continue;
        }
      }
      PushPacket(decoder, std::move(pkt), decoded, clock);
    }
    EXPECT_EQ(dropped, 12U);
    ASSERT_EQ(decoded.size(), expected.size());
  }

  // 2) Interleaved 24-bit wraparound across 0xFFFFFF -> 0x000000
  {
    gh::FecConfig cfg;
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 6;
    cfg.InterleaveDepth = 3;
    cfg.Overhead = 0.50F;
    cfg.MaxOverhead = 0.50F;
    cfg.TimeoutMs = 20;
    cfg.PingIntervalMs = 0;

    auto encoder = MakeEncoder(cfg);
    gh::RsDecoder decoder(std::make_shared<gh::FecSession>(cfg));
    std::vector<Bytes> expected;
    std::vector<gh::Packet> wire;
    std::vector<gh::Packet> decoded;

    for (uint32_t idx = 0; idx < 24; ++idx) {
      expected.push_back(MakePayload(400, 500U + idx));
      PushPacket(encoder, MakePacket(expected.back()), wire, clock);
    }
    clock += std::chrono::milliseconds(25);
    DrainRepairs(encoder, wire, clock, 40, 1);

    constexpr uint32_t kShift = 0xFFFFF4U;
    for (auto& pkt : wire) {
      const auto parsed = gh::ParseFecFrame(pkt.Data());
      ASSERT_TRUE(parsed.has_value());
      if (parsed->Type == gh::FecFrameType::kSource) {
        const auto& src = std::get<gh::FecSourceFrameView>(parsed->Body);
        const uint32_t newSeq = (src.Seq + kShift) & 0xFFFFFFU;
        if (newSeq == 0xFFFFFFU || newSeq == 0x000000U || newSeq == 0x000001U) {
          continue;
        }
        auto shifted = gh::BuildFecSourcePacket(parsed->FeedbackLossByte, newSeq, src.Payload);
        PushPacket(decoder, std::move(shifted), decoded, clock);
      } else if (parsed->Type == gh::FecFrameType::kRepair) {
        const auto& rep = std::get<gh::FecRepairFrameView>(parsed->Body);
        const uint32_t newBid = (rep.BatchId + kShift) & 0xFFFFFFU;
        auto shifted = gh::BuildFecRepairPacket(parsed->FeedbackLossByte, newBid, rep.SrcCount, rep.RepairIdx,
                                                rep.Stride, rep.RepairSymbol);
        PushPacket(decoder, std::move(shifted), decoded, clock);
      }
    }
    ASSERT_EQ(decoded.size(), expected.size());
  }

  // 3) Reorder holdback in-order flush and bounded timeout release
  {
    gh::FecConfig cfg;
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 6;
    cfg.Overhead = 0.33F;
    cfg.MaxOverhead = 0.33F;
    cfg.TimeoutMs = 60000;
    cfg.ReorderHoldMs = 30;
    cfg.PingIntervalMs = 0;

    auto encoder = MakeEncoder(cfg);
    gh::RsDecoder decoder(std::make_shared<gh::FecSession>(cfg));

    std::vector<Bytes> exp1;
    std::vector<gh::Packet> wire1;
    std::vector<gh::Packet> dec1;
    for (uint32_t idx = 0; idx < 6; ++idx) {
      exp1.push_back(MakePayload(400, 200U + idx));
      PushPacket(encoder, MakePacket(exp1.back()), wire1, clock);
    }
    DrainRepairs(encoder, wire1, clock, 5, 2);

    std::vector<gh::Packet> repairs1;
    for (auto& pkt : wire1) {
      const auto parsed = gh::ParseFecFrame(pkt.Data());
      ASSERT_TRUE(parsed.has_value());
      if (parsed->Type == gh::FecFrameType::kRepair) {
        repairs1.push_back(std::move(pkt));
        continue;
      }
      if (std::get<gh::FecSourceFrameView>(parsed->Body).Seq == 2U) {
        continue;
      }
      PushPacket(decoder, std::move(pkt), dec1, clock);
    }
    ASSERT_EQ(dec1.size(), 1U);

    PushPacket(decoder, std::move(repairs1[0]), dec1, clock);
    ASSERT_EQ(dec1.size(), 6U);
    for (uint32_t idx = 0; idx < 6; ++idx) {
      EXPECT_EQ(ExtractBytes(dec1[idx]), exp1[idx]);
    }

    std::vector<Bytes> exp2;
    std::vector<gh::Packet> wire2;
    std::vector<gh::Packet> dec2;
    for (uint32_t idx = 0; idx < 6; ++idx) {
      exp2.push_back(MakePayload(400, 300U + idx));
      PushPacket(encoder, MakePacket(exp2.back()), wire2, clock);
    }
    DrainRepairs(encoder, wire2, clock, 5, 2);
    for (auto& pkt : wire2) {
      const auto parsed = gh::ParseFecFrame(pkt.Data());
      ASSERT_TRUE(parsed.has_value());
      if (parsed->Type == gh::FecFrameType::kSource) {
        const uint32_t seq = std::get<gh::FecSourceFrameView>(parsed->Body).Seq;
        if (seq == 8U || seq == 9U || seq == 10U) {
          continue;
        }
      }
      PushPacket(decoder, std::move(pkt), dec2, clock);
    }
    ASSERT_EQ(dec2.size(), 1U);

    clock += std::chrono::milliseconds(40);
    TickCodec(decoder, dec2, clock);
    ASSERT_EQ(dec2.size(), 3U);
    EXPECT_EQ(ExtractBytes(dec2[0]), exp2[0]);
    EXPECT_EQ(ExtractBytes(dec2[1]), exp2[4]);
    EXPECT_EQ(ExtractBytes(dec2[2]), exp2[5]);
  }
}

TEST(RsCodecTest, PeerRestartResyncAndPingFeedbackRttTracking) {
  TimePoint clock = BaseTime();
  gh::FecConfig cfg;
  cfg.SymbolSize = 600;
  cfg.MaxBatch = 6;
  cfg.Overhead = 0.20F;
  cfg.MaxOverhead = 0.40F;
  cfg.RepeatRatio = 1.0F;
  cfg.RepeatRatioMin = 1.0F;
  cfg.RepeatRatioMax = 2.0F;
  cfg.ReorderHoldMs = 30;
  cfg.TimeoutMs = 60000;
  cfg.PingIntervalMs = 500;

  auto sessionA = std::make_shared<gh::FecSession>(cfg);
  auto sessionB = std::make_shared<gh::FecSession>(cfg);

  auto encOld = MakeEncoder(sessionA);
  gh::RsDecoder decB(sessionB);
  auto encB = MakeEncoder(sessionB);
  gh::RsDecoder decA(sessionA);

  // Verify PING -> FEEDBACK echo RTT measurement across sessions A and B
  std::vector<gh::Packet> wireAB;
  std::vector<gh::Packet> wireBA;
  std::vector<gh::Packet> appOut;
  TickCodec(encOld, wireAB, clock); // emits initial PING
  ASSERT_FALSE(wireAB.empty());
  clock += std::chrono::milliseconds(12); // 12ms one-way
  for (auto& pkt : wireAB) {
    PushPacket(decB, std::move(pkt), appOut, clock);
  }
  TickCodec(encB, wireBA, clock);         // emits FEEDBACK with echo
  clock += std::chrono::milliseconds(13); // 25ms RTT total
  for (auto& pkt : wireBA) {
    PushPacket(decA, std::move(pkt), appOut, clock);
  }
  EXPECT_EQ(sessionA->GetRttEwmaUs(), 25000ULL);
  EXPECT_TRUE(appOut.empty()); // Control frames never leak to application output!

  // Advance old encoder far ahead, then simulate unilateral peer restart
  cfg.PingIntervalMs = 0;
  auto encOldData = MakeEncoder(cfg);
  gh::RsDecoder decoder(std::make_shared<gh::FecSession>(cfg));
  std::vector<gh::Packet> wire;
  std::vector<gh::Packet> decoded;

  for (uint32_t idx = 0; idx < 600; ++idx) {
    wire.clear();
    PushPacket(encOldData, MakePacket(MakePayload(80, idx)), wire, clock);
    PushPacket(decoder, std::move(wire[0]), decoded, clock);
  }
  EXPECT_EQ(decoded.size(), 600U);

  decoded.clear();
  for (uint32_t idx = 0; idx < 5000; ++idx) {
    wire.clear();
    PushPacket(encOldData, MakePacket(MakePayload(400, idx)), wire, clock);
    PushPacket(decoder, std::move(wire[0]), decoded, clock);
  }
  EXPECT_EQ(decoded.size(), 5000U);

  auto encNew = MakeEncoder(cfg);
  decoded.clear();
  for (uint32_t idx = 0; idx < 20; ++idx) {
    wire.clear();
    PushPacket(encNew, MakePacket(MakePayload(80, 9000U + idx)), wire, clock);
    DrainRepairs(encNew, wire, clock, 2, 2);
    for (auto& pkt : wire) {
      PushPacket(decoder, std::move(pkt), decoded, clock);
    }
  }
  EXPECT_EQ(decoded.size(), 20U);

  decoded.clear();
  for (uint32_t idx = 0; idx < 20; ++idx) {
    wire.clear();
    PushPacket(encNew, MakePacket(MakePayload(400, 9500U + idx)), wire, clock);
    PushPacket(decoder, std::move(wire[0]), decoded, clock);
  }
  EXPECT_EQ(decoded.size(), 20U);
}

TEST(RsCodecTest, MultiConnDeepLaggingSubflowDoesNotInflateMissingOrLossRate) {
  for (uint32_t reorderHoldMs : {0U, 15U}) {
    TimePoint clock = BaseTime();
    gh::FecConfig cfg;
    cfg.SymbolSize = 600;
    cfg.MaxBatch = 8;
    cfg.Overhead = 0.04F;
    cfg.MaxOverhead = 0.35F;
    cfg.ReorderHoldMs = reorderHoldMs;
    cfg.TimeoutMs = 60000;
    cfg.PingIntervalMs = 0;

    auto session = std::make_shared<gh::FecSession>(cfg);
    auto encoder = MakeEncoder(session);
    gh::RsDecoder decoder(session);

    std::vector<gh::Packet> wire;
    std::vector<gh::Packet> delayed;
    std::vector<gh::Packet> decoded;

    for (uint32_t idx = 0; idx < 6000U; ++idx) {
      wire.clear();
      PushPacket(encoder, MakePacket(MakePayload(400, idx)), wire, clock);
      if (idx == 500U || idx == 900U || idx == 1300U) {
        delayed.push_back(std::move(wire[0]));
      } else {
        PushPacket(decoder, std::move(wire[0]), decoded, clock);
      }
      if (idx == 5500U && delayed.size() >= 1U) {
        PushPacket(decoder, std::move(delayed[0]), decoded, clock);
      } else if (idx == 5600U && delayed.size() >= 2U) {
        PushPacket(decoder, std::move(delayed[1]), decoded, clock);
      } else if (idx == 5700U && delayed.size() >= 3U) {
        PushPacket(decoder, std::move(delayed[2]), decoded, clock);
      }
      if ((idx % 200U) == 0U) {
        clock += std::chrono::milliseconds(5);
      }
    }

    clock += std::chrono::milliseconds(40);
    TickCodec(decoder, decoded, clock);

    const auto snap = session->Snapshot();
    EXPECT_LE(snap.DecMissingWire, 5U) << "reorderHoldMs=" << reorderHoldMs;
    EXPECT_LT(session->GetLocalLossRate(), 0.02F) << "reorderHoldMs=" << reorderHoldMs;
    EXPECT_EQ(decoded.size(), 6000U) << "reorderHoldMs=" << reorderHoldMs;
  }
}

} // namespace
