#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <tuple>
#include <type_traits>
#include <variant>

#include "Packet.hpp"
#include "Utils/Overload.hpp"
#include "Utils/PacketBuilder.hpp"
#include "Utils/ToC.hpp"

namespace gh {

inline constexpr uint8_t kFecProtocolVersion = 1;
inline constexpr uint8_t kFecMaxFeedbackByte = 250;

enum class FecFrameType : uint8_t {
  kSource = 0x01,
  kRepair = 0x02,
  kSmall = 0x03,
  kPing = 0x04,
  kFeedback = 0x05,
};

// Declarative big-endian wire definitions built on Utils/PacketBuilder.hpp.
using FieldFecU8 = PacketFieldNumeric<uint8_t>;
using FieldFecU16 = PacketFieldNumeric<uint16_t>;
using FieldFecU32 = PacketFieldNumeric<uint32_t>;
using FieldFecU64 = PacketFieldNumeric<uint64_t>;

// [seq:4][payloadLen:2]
using FecSourceBody = PacketComponentContainer<std::tuple<FieldFecU32, FieldFecU16>, PacketComponentEnd>;

// [batchId:4][srcCount:1][repairIdx:1][stride:1][symbolSize:2]
using FecRepairBody = PacketComponentContainer<std::tuple<FieldFecU32, FieldFecU8, FieldFecU8, FieldFecU8, FieldFecU16>,
                                               PacketComponentEnd>;

// [smallSeq:4][copyIdx:1][payloadLen:2]
using FecSmallBody = PacketComponentContainer<std::tuple<FieldFecU32, FieldFecU8, FieldFecU16>, PacketComponentEnd>;

// [timestampUs:8]
using FecPingBody = PacketComponentContainer<std::tuple<FieldFecU64>, PacketComponentEnd>;

// [hasEcho:1][echoTimestampUs:8][burstLenX10:1][lossGen:1]
using FecFeedbackBody =
    PacketComponentContainer<std::tuple<FieldFecU8, FieldFecU64, FieldFecU8, FieldFecU8>, PacketComponentEnd>;

using FecFrameMap =
    PacketComponentEnumMap<std::tuple<PacketComponentEnumMapEntry<FecFrameType::kSource, FecSourceBody>,
                                      PacketComponentEnumMapEntry<FecFrameType::kRepair, FecRepairBody>,
                                      PacketComponentEnumMapEntry<FecFrameType::kSmall, FecSmallBody>,
                                      PacketComponentEnumMapEntry<FecFrameType::kPing, FecPingBody>,
                                      PacketComponentEnumMapEntry<FecFrameType::kFeedback, FecFeedbackBody>>>;

// Common outer prefix: [version:1][feedbackLoss:1][frameType:1][body...]
using FecPacketHeader = PacketComponentContainer<std::tuple<FieldFecU8, FieldFecU8>, FecFrameMap>;

inline constexpr std::size_t kFecCommonPrefixSize = FecPacketHeader::BuilderDataSize + FecFrameMap::BuilderDataSize;
inline constexpr std::size_t kFecSourceHeaderSize = kFecCommonPrefixSize + FecSourceBody::BuilderDataSize;
inline constexpr std::size_t kFecRepairHeaderSize = kFecCommonPrefixSize + FecRepairBody::BuilderDataSize;
inline constexpr std::size_t kFecSmallHeaderSize = kFecCommonPrefixSize + FecSmallBody::BuilderDataSize;
inline constexpr std::size_t kFecPingFrameSize = kFecCommonPrefixSize + FecPingBody::BuilderDataSize;
inline constexpr std::size_t kFecFeedbackFrameSize = kFecCommonPrefixSize + FecFeedbackBody::BuilderDataSize;

[[nodiscard]] inline auto EncodeFeedbackLossByte(float lossRate) -> uint8_t {
  const float clamped = std::clamp(lossRate, 0.0F, 1.0F);
  return static_cast<uint8_t>(std::min(std::lround(clamped * 250.0F), 250L));
}

[[nodiscard]] inline auto DecodeFeedbackLossByte(uint8_t encoded) -> float {
  const uint8_t clamped = std::min(encoded, kFecMaxFeedbackByte);
  return static_cast<float>(clamped) / 250.0F;
}

struct FecSourceFrameView {
  uint32_t Seq = 0;
  uint16_t PayloadLen = 0;
  std::span<const uint8_t> Payload;
};

struct FecRepairFrameView {
  uint32_t BatchId = 0;
  uint8_t SrcCount = 0;
  uint8_t RepairIdx = 0;
  uint8_t Stride = 1;
  uint16_t SymbolSize = 0;
  std::span<const uint8_t> RepairSymbol;
};

struct FecSmallFrameView {
  uint32_t SmallSeq = 0;
  uint8_t CopyIdx = 0;
  uint16_t PayloadLen = 0;
  std::span<const uint8_t> Payload;
};

struct FecPingFrameView {
  uint64_t TimestampUs = 0;
};

struct FecFeedbackFrameView {
  bool HasEcho = false;
  uint64_t EchoTimestampUs = 0;
  uint8_t BurstLenX10 = 10;
  uint8_t LossGen = 0;
};

struct ParsedFecFrame {
  uint8_t Version = 0;
  uint8_t FeedbackLossByte = 0;
  FecFrameType Type = FecFrameType::kSource;
  std::variant<FecSourceFrameView, FecRepairFrameView, FecSmallFrameView, FecPingFrameView, FecFeedbackFrameView> Body;

  [[nodiscard]] auto IsControl() const -> bool {
    return Type == FecFrameType::kPing || Type == FecFrameType::kFeedback;
  }
};

[[nodiscard]] inline auto ValidateFecHeader(std::span<const uint8_t> raw) -> bool {
  if (!FecPacketHeader::Validate(raw)) {
    return false;
  }
  return FecFrameMap::Validate(raw.subspan(FecPacketHeader::BuilderDataSize));
}

[[nodiscard]] inline auto BuildFecSourcePacket(uint8_t feedbackByte, uint32_t seq, std::span<const uint8_t> payload)
    -> Packet {
  const auto payloadLen = static_cast<uint16_t>(payload.size());
  Packet pkt(kFecSourceHeaderSize + payload.size());
  auto dst = pkt.Data();
  PacketBuilder<FecPacketHeader, 0>{dst}(kFecProtocolVersion, feedbackByte)(ToC<FecFrameType::kSource>())(seq,
                                                                                                          payloadLen);
  std::ranges::copy(payload, dst.subspan(kFecSourceHeaderSize).begin());
  return pkt;
}

[[nodiscard]] inline auto BuildFecRepairPacket(uint8_t feedbackByte, uint32_t batchId, uint8_t srcCount,
                                               uint8_t repairIdx, uint8_t stride, std::span<const uint8_t> repairSymbol)
    -> Packet {
  const auto symSize = static_cast<uint16_t>(repairSymbol.size());
  Packet pkt(kFecRepairHeaderSize + repairSymbol.size());
  auto dst = pkt.Data();
  PacketBuilder<FecPacketHeader, 0>{dst}(kFecProtocolVersion, feedbackByte)(ToC<FecFrameType::kRepair>())(
      batchId, srcCount, repairIdx, stride, symSize);
  std::ranges::copy(repairSymbol, dst.subspan(kFecRepairHeaderSize).begin());
  return pkt;
}

[[nodiscard]] inline auto BuildFecSmallPacket(uint8_t feedbackByte, uint32_t smallSeq, uint8_t copyIdx,
                                              std::span<const uint8_t> payload) -> Packet {
  const auto payloadLen = static_cast<uint16_t>(payload.size());
  Packet pkt(kFecSmallHeaderSize + payload.size());
  auto dst = pkt.Data();
  PacketBuilder<FecPacketHeader, 0>{dst}(kFecProtocolVersion,
                                         feedbackByte)(ToC<FecFrameType::kSmall>())(smallSeq, copyIdx, payloadLen);
  std::ranges::copy(payload, dst.subspan(kFecSmallHeaderSize).begin());
  return pkt;
}

[[nodiscard]] inline auto BuildFecPingPacket(uint8_t feedbackByte, uint64_t timestampUs) -> Packet {
  Packet pkt(kFecPingFrameSize);
  PacketBuilder<FecPacketHeader, 0>{pkt.Data()}(kFecProtocolVersion,
                                                feedbackByte)(ToC<FecFrameType::kPing>())(timestampUs);
  return pkt;
}

[[nodiscard]] inline auto BuildFecFeedbackPacket(uint8_t feedbackByte, bool hasEcho, uint64_t echoTimestampUs,
                                                 uint8_t burstLenX10, uint8_t lossGen) -> Packet {
  Packet pkt(kFecFeedbackFrameSize);
  PacketBuilder<FecPacketHeader, 0>{pkt.Data()}(kFecProtocolVersion, feedbackByte)(ToC<FecFrameType::kFeedback>())(
      static_cast<uint8_t>(hasEcho ? 1U : 0U), hasEcho ? echoTimestampUs : uint64_t{0}, burstLenX10, lossGen);
  return pkt;
}

[[nodiscard]] inline auto ParseFecFrame(std::span<const uint8_t> raw) -> std::optional<ParsedFecFrame> {
  if (!ValidateFecHeader(raw)) {
    return std::nullopt;
  }
  return PacketParser<std::optional<ParsedFecFrame>, FecPacketHeader, 0>{
      raw}([raw](uint8_t version, uint8_t feedbackByte) -> auto {
           return Overload{
               [raw, version, feedbackByte](std::integral_constant<FecFrameType, FecFrameType::kSource>) -> auto {
                 return
                     [raw, version, feedbackByte](uint32_t seq, uint16_t payloadLen) -> std::optional<ParsedFecFrame> {
                       if (version != kFecProtocolVersion || raw.size() < kFecSourceHeaderSize + payloadLen) {
                         return std::nullopt;
                       }
                       return ParsedFecFrame{
                           .Version = version,
                           .FeedbackLossByte = feedbackByte,
                           .Type = FecFrameType::kSource,
                           .Body = FecSourceFrameView{.Seq = seq,
                                                      .PayloadLen = payloadLen,
                                                      .Payload = raw.subspan(kFecSourceHeaderSize, payloadLen)},
                       };
                     };
               },
               [raw, version, feedbackByte](std::integral_constant<FecFrameType, FecFrameType::kRepair>) -> auto {
                 return [raw, version, feedbackByte](uint32_t batchId, uint8_t srcCount, uint8_t repairIdx,
                                                     uint8_t stride,
                                                     uint16_t symSize) -> std::optional<ParsedFecFrame> {
                   if (version != kFecProtocolVersion || symSize < 2U || raw.size() < kFecRepairHeaderSize + symSize) {
                     return std::nullopt;
                   }
                   return ParsedFecFrame{
                       .Version = version,
                       .FeedbackLossByte = feedbackByte,
                       .Type = FecFrameType::kRepair,
                       .Body = FecRepairFrameView{.BatchId = batchId,
                                                  .SrcCount = srcCount,
                                                  .RepairIdx = repairIdx,
                                                  .Stride = stride,
                                                  .SymbolSize = symSize,
                                                  .RepairSymbol = raw.subspan(kFecRepairHeaderSize, symSize)},
                   };
                 };
               },
               [raw, version, feedbackByte](std::integral_constant<FecFrameType, FecFrameType::kSmall>) -> auto {
                 return [raw, version, feedbackByte](uint32_t smallSeq, uint8_t copyIdx,
                                                     uint16_t payloadLen) -> std::optional<ParsedFecFrame> {
                   if (version != kFecProtocolVersion || raw.size() < kFecSmallHeaderSize + payloadLen) {
                     return std::nullopt;
                   }
                   return ParsedFecFrame{
                       .Version = version,
                       .FeedbackLossByte = feedbackByte,
                       .Type = FecFrameType::kSmall,
                       .Body = FecSmallFrameView{.SmallSeq = smallSeq,
                                                 .CopyIdx = copyIdx,
                                                 .PayloadLen = payloadLen,
                                                 .Payload = raw.subspan(kFecSmallHeaderSize, payloadLen)},
                   };
                 };
               },
               [version, feedbackByte](std::integral_constant<FecFrameType, FecFrameType::kPing>) -> auto {
                 return [version, feedbackByte](uint64_t timestampUs) -> std::optional<ParsedFecFrame> {
                   if (version != kFecProtocolVersion) {
                     return std::nullopt;
                   }
                   return ParsedFecFrame{
                       .Version = version,
                       .FeedbackLossByte = feedbackByte,
                       .Type = FecFrameType::kPing,
                       .Body = FecPingFrameView{.TimestampUs = timestampUs},
                   };
                 };
               },
               [version, feedbackByte](std::integral_constant<FecFrameType, FecFrameType::kFeedback>) -> auto {
                 return [version, feedbackByte](uint8_t hasEcho, uint64_t echoTimestampUs, uint8_t burstLenX10,
                                                uint8_t lossGen) -> std::optional<ParsedFecFrame> {
                   if (version != kFecProtocolVersion) {
                     return std::nullopt;
                   }
                   return ParsedFecFrame{
                       .Version = version,
                       .FeedbackLossByte = feedbackByte,
                       .Type = FecFrameType::kFeedback,
                       .Body = FecFeedbackFrameView{.HasEcho = (hasEcho != 0U),
                                                    .EchoTimestampUs = echoTimestampUs,
                                                    .BurstLenX10 = burstLenX10,
                                                    .LossGen = lossGen},
                   };
                 };
               },
               [](FecFrameType) -> std::optional<ParsedFecFrame> { return std::nullopt; },
           };
         })
      .Value();
}

} // namespace gh
