#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <tuple>

#include "Utils/PacketBuilder.hpp"

namespace gh::FakeTcpWire {

inline constexpr uint8_t kTcpFin = 0x01;
inline constexpr uint8_t kTcpSyn = 0x02;
inline constexpr uint8_t kTcpRst = 0x04;
inline constexpr uint8_t kTcpPsh = 0x08;
inline constexpr uint8_t kTcpAck = 0x10;

inline constexpr std::size_t kIpv4HeaderLen = 20;
inline constexpr std::size_t kTcpBaseHeaderLen = 20;
inline constexpr std::size_t kMaxTcpHeaderLen = 60;
inline constexpr std::size_t kMaxTcpSegPayload = 1412;
inline constexpr std::size_t kMaxWirePacketLen = kIpv4HeaderLen + kMaxTcpHeaderLen + kMaxTcpSegPayload; // 1492

using FieldU8 = PacketFieldNumeric<uint8_t>;
using FieldU16 = PacketFieldNumeric<uint16_t>;
using FieldU32 = PacketFieldNumeric<uint32_t>;

// Declarative 20-byte fixed IPv4 header via PacketBuilder.hpp:
// [verIhl:1][tos:1][totalLen:2][ipId:2][flagsFrag:2][ttl:1][proto:1][checksum:2][srcIp:4][dstIp:4]
using Ipv4FixedHeaderComponent = PacketComponentContainer<
    std::tuple<FieldU8, FieldU8, FieldU16, FieldU16, FieldU16, FieldU8, FieldU8, FieldU16, FieldU32, FieldU32>,
    PacketComponentEnd>;
static_assert(Ipv4FixedHeaderComponent::BuilderDataSize == kIpv4HeaderLen);

// Declarative 20-byte fixed TCP header via PacketBuilder.hpp:
// [srcPort:2][dstPort:2][seq:4][ack:4][dataOff:1][flags:1][window:2][checksum:2][urgentPtr:2]
using TcpFixedHeaderComponent = PacketComponentContainer<
    std::tuple<FieldU16, FieldU16, FieldU32, FieldU32, FieldU8, FieldU8, FieldU16, FieldU16, FieldU16>,
    PacketComponentEnd>;
static_assert(TcpFixedHeaderComponent::BuilderDataSize == kTcpBaseHeaderLen);

// Modular 32-bit TCP sequence comparisons (RFC 793 / RFC 1323)
[[nodiscard]] constexpr auto SeqLt(uint32_t lhs, uint32_t rhs) noexcept -> bool {
  return static_cast<int32_t>(lhs - rhs) < 0;
}
[[nodiscard]] constexpr auto SeqLe(uint32_t lhs, uint32_t rhs) noexcept -> bool {
  return static_cast<int32_t>(lhs - rhs) <= 0;
}
[[nodiscard]] constexpr auto SeqGt(uint32_t lhs, uint32_t rhs) noexcept -> bool {
  return static_cast<int32_t>(lhs - rhs) > 0;
}
[[nodiscard]] constexpr auto SeqGe(uint32_t lhs, uint32_t rhs) noexcept -> bool {
  return static_cast<int32_t>(lhs - rhs) >= 0;
}

inline void WriteU16BE(std::span<uint8_t> dst, uint16_t val) noexcept {
  dst[0] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
  dst[1] = static_cast<uint8_t>(val & 0xFFU);
}

[[nodiscard]] inline auto ReadU16BE(std::span<const uint8_t> src) noexcept -> uint16_t {
  return static_cast<uint16_t>((static_cast<uint16_t>(src[0]) << 8U) | static_cast<uint16_t>(src[1]));
}

inline void WriteU32BE(std::span<uint8_t> dst, uint32_t val) noexcept {
  dst[0] = static_cast<uint8_t>((val >> 24U) & 0xFFU);
  dst[1] = static_cast<uint8_t>((val >> 16U) & 0xFFU);
  dst[2] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
  dst[3] = static_cast<uint8_t>(val & 0xFFU);
}

[[nodiscard]] inline auto ReadU32BE(std::span<const uint8_t> src) noexcept -> uint32_t {
  return (static_cast<uint32_t>(src[0]) << 24U) | (static_cast<uint32_t>(src[1]) << 16U) |
         (static_cast<uint32_t>(src[2]) << 8U) | static_cast<uint32_t>(src[3]);
}

struct SeqRange {
  uint32_t Begin = 0;
  uint32_t End = 0;
};

struct ParsedTcpPacket {
  uint32_t SrcIp = 0; // host byte order (e.g. 0xC6336402U for 198.51.100.2)
  uint32_t DstIp = 0;
  uint16_t SrcPort = 0;
  uint16_t DstPort = 0;
  uint32_t Seq = 0;
  uint32_t Ack = 0;
  uint8_t Flags = 0;
  uint16_t Window = 0;

  bool HasMss = false;
  uint16_t Mss = 0;
  bool HasWscale = false;
  uint8_t Wscale = 0;
  bool SackPerm = false;
  bool HasTs = false;
  uint32_t TsVal = 0;
  uint32_t TsEcr = 0;

  std::array<SeqRange, 4> Sacks{};
  std::size_t SackCount = 0;

  std::span<const uint8_t> Payload;
};

struct TcpBuildParams {
  uint32_t SrcIp = 0;
  uint32_t DstIp = 0;
  uint16_t SrcPort = 0;
  uint16_t DstPort = 0;
  uint32_t Seq = 0;
  uint32_t Ack = 0;
  uint8_t Flags = 0;
  uint16_t Window = 16384;
  uint16_t IpId = 0;

  bool SynOpts = false;
  uint16_t Mss = 1460;
  uint8_t Wscale = 10;
  bool SackPerm = true;

  bool HasTs = true;
  uint32_t TsVal = 0;
  uint32_t TsEcr = 0;

  std::span<const SeqRange> Sacks;
  std::span<const uint8_t> Payload;
};

// Endian-neutral RFC 1071 16-bit one's complement sum accumulator
[[nodiscard]] inline auto ChecksumAddBytes(uint32_t sum, std::span<const uint8_t> data) noexcept -> uint32_t {
  uint64_t acc = sum;
  std::size_t idx = 0;
  while (idx + 8U <= data.size()) {
    const uint32_t w0 = ReadU32BE(data.subspan(idx, 4U));
    const uint32_t w1 = ReadU32BE(data.subspan(idx + 4U, 4U));
    acc += (w0 >> 16U) + (w0 & 0xFFFFU) + (w1 >> 16U) + (w1 & 0xFFFFU);
    idx += 8U;
  }
  while (idx + 1U < data.size()) {
    acc += (static_cast<uint64_t>(data[idx]) << 8U) | static_cast<uint64_t>(data[idx + 1U]);
    idx += 2U;
  }
  if (idx < data.size()) {
    acc += static_cast<uint64_t>(data[idx]) << 8U;
  }
  acc = (acc & 0xFFFFFFFFULL) + (acc >> 32U);
  return static_cast<uint32_t>((acc & 0xFFFFULL) + (acc >> 16U));
}

[[nodiscard]] inline auto ChecksumFinalize(uint32_t sum) noexcept -> uint16_t {
  while ((sum >> 16U) != 0U) {
    sum = (sum & 0xFFFFU) + (sum >> 16U);
  }
  return static_cast<uint16_t>(~sum & 0xFFFFU);
}

[[nodiscard]] inline auto ComputeIpv4HeaderChecksum(std::span<const uint8_t> ipHdr) noexcept -> uint16_t {
  return ChecksumFinalize(ChecksumAddBytes(0U, ipHdr));
}

[[nodiscard]] inline auto ComputeTcpChecksum(uint32_t srcIp, uint32_t dstIp, std::span<const uint8_t> tcpSeg) noexcept
    -> uint16_t {
  uint32_t sum = 0;
  sum += (srcIp >> 16U) & 0xFFFFU;
  sum += srcIp & 0xFFFFU;
  sum += (dstIp >> 16U) & 0xFFFFU;
  sum += dstIp & 0xFFFFU;
  sum += 6U; // IPPROTO_TCP
  sum += static_cast<uint32_t>(tcpSeg.size());
  sum = ChecksumAddBytes(sum, tcpSeg);
  return ChecksumFinalize(sum);
}

// Encodes a complete IPv4 + TCP packet into outBuf (capacity >= kMaxWirePacketLen).
// Returns total IPv4 packet byte length, or 0 if payload exceeds budget.
[[nodiscard]] inline auto BuildIpv4TcpPacket(const TcpBuildParams& params, std::span<uint8_t> outBuf) -> std::size_t {
  std::array<uint8_t, 40> opts{};
  std::size_t optLen = 0;

  if (params.SynOpts) {
    // Standard Linux SYN option order (20 bytes): MSS(4) + SACK_PERM(2) + TS(10) + NOP(1) + WSCALE(3)
    opts[0] = 2U;
    opts[1] = 4U;
    WriteU16BE(std::span<uint8_t>(opts).subspan(2U, 2U), params.Mss);
    optLen = 4U;

    if (params.SackPerm) {
      opts.at(optLen++) = 4U;
      opts.at(optLen++) = 2U;
    } else {
      opts.at(optLen++) = 1U;
      opts.at(optLen++) = 1U;
    }

    if (params.HasTs) {
      opts.at(optLen++) = 8U;
      opts.at(optLen++) = 10U;
      WriteU32BE(std::span<uint8_t>(opts).subspan(optLen, 4U), params.TsVal);
      WriteU32BE(std::span<uint8_t>(opts).subspan(optLen + 4U, 4U), params.TsEcr);
      optLen += 8U;
    }

    opts.at(optLen++) = 1U; // NOP
    opts.at(optLen++) = 3U; // WSCALE
    opts.at(optLen++) = 3U;
    opts.at(optLen++) = params.Wscale;

    while ((optLen & 3U) != 0U) {
      opts.at(optLen++) = 1U;
    }
  } else {
    if (params.HasTs) {
      opts.at(optLen++) = 1U; // NOP
      opts.at(optLen++) = 1U; // NOP
      opts.at(optLen++) = 8U; // TS
      opts.at(optLen++) = 10U;
      WriteU32BE(std::span<uint8_t>(opts).subspan(optLen, 4U), params.TsVal);
      WriteU32BE(std::span<uint8_t>(opts).subspan(optLen + 4U, 4U), params.TsEcr);
      optLen += 8U;
    }
    const std::size_t sackCnt = std::min<std::size_t>(params.Sacks.size(), 3U);
    if (sackCnt > 0U) {
      opts.at(optLen++) = 1U; // NOP
      opts.at(optLen++) = 1U; // NOP
      opts.at(optLen++) = 5U; // SACK
      opts.at(optLen++) = static_cast<uint8_t>(2U + (8U * sackCnt));
      for (std::size_t idx = 0; idx < sackCnt; ++idx) {
        WriteU32BE(std::span<uint8_t>(opts).subspan(optLen, 4U), params.Sacks[idx].Begin);
        WriteU32BE(std::span<uint8_t>(opts).subspan(optLen + 4U, 4U), params.Sacks[idx].End);
        optLen += 8U;
      }
    }
    while ((optLen & 3U) != 0U) {
      opts.at(optLen++) = 1U;
    }
  }

  const std::size_t tcpHdrLen = kTcpBaseHeaderLen + optLen;
  const std::size_t tcpTotalLen = tcpHdrLen + params.Payload.size();
  const std::size_t ipTotalLen = kIpv4HeaderLen + tcpTotalLen;
  if (tcpHdrLen > kMaxTcpHeaderLen || ipTotalLen > outBuf.size() || ipTotalLen > 65535U) {
    return 0U;
  }

  auto ipSpan = outBuf.first(kIpv4HeaderLen);
  PacketBuilder<Ipv4FixedHeaderComponent, 0>{ipSpan}(uint8_t{0x45U}, uint8_t{0x00U}, static_cast<uint16_t>(ipTotalLen),
                                                     params.IpId, uint16_t{0x4000U}, uint8_t{64U}, uint8_t{6U},
                                                     uint16_t{0U}, params.SrcIp, params.DstIp);
  const uint16_t ipCsum = ComputeIpv4HeaderChecksum(ipSpan);
  WriteU16BE(ipSpan.subspan(10U, 2U), ipCsum);

  auto tcpSpan = outBuf.subspan(kIpv4HeaderLen, tcpTotalLen);
  const auto dataOffByte = static_cast<uint8_t>(((tcpHdrLen / 4U) & 0x0FU) << 4U);
  PacketBuilder<TcpFixedHeaderComponent, 0>{tcpSpan.first(kTcpBaseHeaderLen)}(
      params.SrcPort, params.DstPort, params.Seq, params.Ack, dataOffByte, params.Flags, params.Window, uint16_t{0U},
      uint16_t{0U});

  if (optLen > 0U) {
    std::ranges::copy(std::span<const uint8_t>(opts).first(optLen), tcpSpan.subspan(kTcpBaseHeaderLen, optLen).begin());
  }
  if (!params.Payload.empty()) {
    std::ranges::copy(params.Payload, tcpSpan.subspan(tcpHdrLen).begin());
  }

  const uint16_t tcpCsum = ComputeTcpChecksum(params.SrcIp, params.DstIp, tcpSpan);
  WriteU16BE(tcpSpan.subspan(16U, 2U), tcpCsum);
  return ipTotalLen;
}

// Parses an IPv4 + TCP packet (supports variable IPv4 IHL and TCP options).
// When verifyChecksum is true, validates both IPv4 header and TCP pseudo-header checksums.
[[nodiscard]] inline auto ParseIpv4TcpPacket(std::span<const uint8_t> raw, ParsedTcpPacket& out,
                                             bool verifyChecksum = true) -> bool {
  if (raw.size() < kIpv4HeaderLen + kTcpBaseHeaderLen) {
    return false;
  }

  uint8_t verIhl = 0;
  uint16_t totLen16 = 0;
  uint16_t flagsFrag = 0;
  uint8_t proto = 0;
  uint32_t srcIp = 0;
  uint32_t dstIp = 0;
  PacketParser<int, Ipv4FixedHeaderComponent, 0>{raw.first(kIpv4HeaderLen)}(
      [&](uint8_t vIhl, uint8_t /*tos*/, uint16_t tLen, uint16_t /*ipId*/, uint16_t frag, uint8_t /*ttl*/, uint8_t prt,
          uint16_t /*csum*/, uint32_t sIp, uint32_t dIp) -> int {
        verIhl = vIhl;
        totLen16 = tLen;
        flagsFrag = frag;
        proto = prt;
        srcIp = sIp;
        dstIp = dIp;
        return 0;
      });

  if ((verIhl >> 4U) != 4U || proto != 6U) {
    return false;
  }
  const auto ihl = static_cast<std::size_t>(verIhl & 0x0FU) * 4U;
  const auto totLen = static_cast<std::size_t>(totLen16);
  if (ihl < kIpv4HeaderLen || raw.size() < ihl + kTcpBaseHeaderLen || totLen < ihl + kTcpBaseHeaderLen ||
      totLen > raw.size()) {
    return false;
  }
  if ((flagsFrag & 0x3FFFU) != 0U) {
    return false;
  }
  if (verifyChecksum && ComputeIpv4HeaderChecksum(raw.first(ihl)) != 0U) {
    return false;
  }

  const auto tcpSpan = raw.subspan(ihl, totLen - ihl);
  uint16_t srcPort = 0;
  uint16_t dstPort = 0;
  uint32_t seq = 0;
  uint32_t ack = 0;
  uint8_t dataOffByte = 0;
  uint8_t flags = 0;
  uint16_t window = 0;
  PacketParser<int, TcpFixedHeaderComponent, 0>{tcpSpan.first(kTcpBaseHeaderLen)}(
      [&](uint16_t sPort, uint16_t dPort, uint32_t seqNum, uint32_t ackNum, uint8_t dOff, uint8_t flg, uint16_t win,
          uint16_t /*csum*/, uint16_t /*urg*/) -> int {
        srcPort = sPort;
        dstPort = dPort;
        seq = seqNum;
        ack = ackNum;
        dataOffByte = dOff;
        flags = flg;
        window = win;
        return 0;
      });

  const auto doff = static_cast<std::size_t>((dataOffByte >> 4U) & 0x0FU) * 4U;
  if (doff < kTcpBaseHeaderLen || doff > tcpSpan.size()) {
    return false;
  }
  if (verifyChecksum && ComputeTcpChecksum(srcIp, dstIp, tcpSpan) != 0U) {
    return false;
  }

  out = ParsedTcpPacket{};
  out.SrcIp = srcIp;
  out.DstIp = dstIp;
  out.SrcPort = srcPort;
  out.DstPort = dstPort;
  out.Seq = seq;
  out.Ack = ack;
  out.Flags = flags;
  out.Window = window;

  std::size_t off = kTcpBaseHeaderLen;
  while (off < doff) {
    const uint8_t kind = tcpSpan[off];
    if (kind == 0U) {
      break;
    }
    if (kind == 1U) {
      ++off;
      continue;
    }
    if (off + 2U > doff) {
      return false;
    }
    const auto optLen = static_cast<std::size_t>(tcpSpan[off + 1U]);
    if (optLen < 2U || off + optLen > doff) {
      return false;
    }
    if (kind == 2U && optLen == 4U) {
      out.HasMss = true;
      out.Mss = ReadU16BE(tcpSpan.subspan(off + 2U, 2U));
    } else if (kind == 3U && optLen == 3U) {
      out.HasWscale = true;
      out.Wscale = std::min<uint8_t>(tcpSpan[off + 2U], 14U);
    } else if (kind == 4U && optLen == 2U) {
      out.SackPerm = true;
    } else if (kind == 8U && optLen == 10U) {
      out.HasTs = true;
      out.TsVal = ReadU32BE(tcpSpan.subspan(off + 2U, 4U));
      out.TsEcr = ReadU32BE(tcpSpan.subspan(off + 6U, 4U));
    } else if (kind == 5U && optLen >= 10U && ((optLen - 2U) % 8U == 0U)) {
      const std::size_t blocks = (optLen - 2U) / 8U;
      for (std::size_t blk = 0; blk < blocks && out.SackCount < out.Sacks.size(); ++blk) {
        const uint32_t sackBeg = ReadU32BE(tcpSpan.subspan(off + 2U + (blk * 8U), 4U));
        const uint32_t sackEnd = ReadU32BE(tcpSpan.subspan(off + 6U + (blk * 8U), 4U));
        if (SeqLt(sackBeg, sackEnd)) {
          out.Sacks.at(out.SackCount++) = SeqRange{.Begin = sackBeg, .End = sackEnd};
        }
      }
    }
    off += optLen;
  }

  out.Payload = tcpSpan.subspan(doff);
  return true;
}

} // namespace gh::FakeTcpWire
