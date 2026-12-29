#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>

#include <boost/asio/ip/udp.hpp>

namespace gh {

inline constexpr uint64_t kDefaultStableHashSeed = 0x4772656174486f6cULL; // "GreatHol"

namespace detail {

[[nodiscard]] inline auto LoadU64LE(const uint8_t* ptr) noexcept -> uint64_t {
  uint64_t v = 0;
  std::memcpy(&v, ptr, sizeof(v));
  if constexpr (std::endian::native == std::endian::big) {
    v = std::byteswap(v);
  }
  return v;
}

[[nodiscard]] inline auto LoadU16BE(std::span<const uint8_t> buf, std::size_t offset) noexcept -> uint16_t {
  return static_cast<uint16_t>((static_cast<uint16_t>(buf[offset]) << 8U) | static_cast<uint16_t>(buf[offset + 1U]));
}

inline void SipRound(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
  v0 += v1;
  v1 = std::rotl(v1, 13);
  v1 ^= v0;
  v0 = std::rotl(v0, 32);
  v2 += v3;
  v3 = std::rotl(v3, 16);
  v3 ^= v2;
  v0 += v3;
  v3 = std::rotl(v3, 21);
  v3 ^= v0;
  v2 += v1;
  v1 = std::rotl(v1, 17);
  v1 ^= v2;
  v2 = std::rotl(v2, 32);
}

[[nodiscard]] inline auto MixSeed(uint64_t x) noexcept -> uint64_t {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30U)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27U)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31U);
}

[[nodiscard]] inline auto IsIpv4MappedV6(std::span<const uint8_t, 16> bytes) noexcept -> bool {
  for (std::size_t i = 0; i < 10U; ++i) {
    if (bytes[i] != 0U) {
      return false;
    }
  }
  return bytes[10] == 0xFFU && bytes[11] == 0xFFU;
}

} // namespace detail

// Deterministic SipHash-2-4 over arbitrary byte spans (stable across processes and architectures).
[[nodiscard]] inline auto StableHash64(std::span<const uint8_t> data,
                                       uint64_t seed = kDefaultStableHashSeed) noexcept -> uint64_t {
  const uint64_t k0 = seed;
  const uint64_t k1 = detail::MixSeed(seed);
  uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
  uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
  uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
  uint64_t v3 = 0x7465646279746573ULL ^ k1;

  const std::size_t fullBlocks = data.size() / 8U;
  for (std::size_t i = 0; i < fullBlocks; ++i) {
    const uint64_t m = detail::LoadU64LE(data.data() + (i * 8U));
    v3 ^= m;
    detail::SipRound(v0, v1, v2, v3);
    detail::SipRound(v0, v1, v2, v3);
    v0 ^= m;
  }

  uint64_t tail = static_cast<uint64_t>(data.size() & 0xFFU) << 56U;
  const std::size_t rem = data.size() & 7U;
  const std::size_t base = fullBlocks * 8U;
  for (std::size_t i = 0; i < rem; ++i) {
    tail |= static_cast<uint64_t>(data[base + i]) << (i * 8U);
  }
  v3 ^= tail;
  detail::SipRound(v0, v1, v2, v3);
  detail::SipRound(v0, v1, v2, v3);
  v0 ^= tail;

  v2 ^= 0xFFULL;
  detail::SipRound(v0, v1, v2, v3);
  detail::SipRound(v0, v1, v2, v3);
  detail::SipRound(v0, v1, v2, v3);
  detail::SipRound(v0, v1, v2, v3);
  return v0 ^ v1 ^ v2 ^ v3;
}

// Lamping & Veach Jump Consistent Hash: maps key to [0, numBuckets).
[[nodiscard]] inline auto JumpConsistentHash(uint64_t key, uint32_t numBuckets) noexcept -> uint32_t {
  if (numBuckets <= 1U) {
    return 0U;
  }
  int64_t b = -1;
  int64_t j = 0;
  const auto limit = static_cast<int64_t>(numBuckets);
  while (j < limit) {
    b = j;
    key = key * 2862933555777941757ULL + 1ULL;
    j = static_cast<int64_t>(static_cast<double>(b + 1) * (static_cast<double>(1LL << 31) /
                                                           static_cast<double>((key >> 33U) + 1ULL)));
  }
  return static_cast<uint32_t>(std::max<int64_t>(0, b));
}

// Computes a deterministic 5-tuple hash for an inner IPv4/IPv6 packet.
// When symmetric == true, canonicalizes endpoints so forward and reverse packets share the same hash.
[[nodiscard]] inline auto HashInnerFlow5Tuple(std::span<const uint8_t> ipPacket, bool symmetric = true,
                                              uint64_t seed = kDefaultStableHashSeed) noexcept
    -> std::optional<uint64_t> {
  if (ipPacket.empty()) {
    return std::nullopt;
  }
  const uint8_t version = static_cast<uint8_t>(ipPacket[0] >> 4U);
  if (version == 4U) {
    if (ipPacket.size() < 20U) {
      return std::nullopt;
    }
    const std::size_t ihl = static_cast<std::size_t>(ipPacket[0] & 0x0FU) * 4U;
    if (ihl < 20U || ipPacket.size() < ihl) {
      return std::nullopt;
    }
    const uint8_t proto = ipPacket[9];
    std::array<uint8_t, 4> srcIp{};
    std::array<uint8_t, 4> dstIp{};
    std::memcpy(srcIp.data(), ipPacket.data() + 12U, 4U);
    std::memcpy(dstIp.data(), ipPacket.data() + 16U, 4U);
    uint16_t srcPort = 0;
    uint16_t dstPort = 0;
    // Omit L4 ports/IDs on fragmented IPv4 packets (MF flag or non-zero fragment offset)
    // so first and subsequent fragments hash consistently to the same 3-tuple.
    const bool fragmented = (detail::LoadU16BE(ipPacket, 6U) & 0x3FFFU) != 0U;
    if (!fragmented) {
      if ((proto == 6U || proto == 17U) && ipPacket.size() >= ihl + 4U) {
        srcPort = detail::LoadU16BE(ipPacket, ihl);
        dstPort = detail::LoadU16BE(ipPacket, ihl + 2U);
      } else if (proto == 1U && ipPacket.size() >= ihl + 8U) {
        const uint8_t icmpType = ipPacket[ihl];
        if (icmpType == 0U || icmpType == 8U) {
          srcPort = dstPort = detail::LoadU16BE(ipPacket, ihl + 4U);
        }
      }
    }
    if (symmetric && (dstIp < srcIp || (dstIp == srcIp && dstPort < srcPort))) {
      std::swap(srcIp, dstIp);
      std::swap(srcPort, dstPort);
    }
    std::array<uint8_t, 13> key{};
    std::memcpy(key.data(), srcIp.data(), 4U);
    std::memcpy(key.data() + 4U, dstIp.data(), 4U);
    key[8] = static_cast<uint8_t>(srcPort >> 8U);
    key[9] = static_cast<uint8_t>(srcPort & 0xFFU);
    key[10] = static_cast<uint8_t>(dstPort >> 8U);
    key[11] = static_cast<uint8_t>(dstPort & 0xFFU);
    key[12] = proto;
    return StableHash64(key, seed);
  }
  if (version == 6U) {
    if (ipPacket.size() < 40U) {
      return std::nullopt;
    }
    uint8_t proto = ipPacket[6];
    std::size_t l4Offset = 40U;
    bool fragmented = false;
    // Walk standard IPv6 extension headers (bounded to prevent malicious loops).
    for (int extIdx = 0; extIdx < 8; ++extIdx) {
      if (proto == 44U) {
        fragmented = true;
        if (ipPacket.size() < l4Offset + 8U) {
          break;
        }
        proto = ipPacket[l4Offset];
        break;
      }
      if (proto == 0U || proto == 43U || proto == 60U) {
        if (ipPacket.size() < l4Offset + 2U) {
          break;
        }
        const uint8_t nextHeader = ipPacket[l4Offset];
        const std::size_t extLen = (static_cast<std::size_t>(ipPacket[l4Offset + 1U]) + 1U) * 8U;
        if (ipPacket.size() < l4Offset + extLen) {
          break;
        }
        l4Offset += extLen;
        proto = nextHeader;
        continue;
      }
      break;
    }
    std::array<uint8_t, 16> srcIp{};
    std::array<uint8_t, 16> dstIp{};
    std::memcpy(srcIp.data(), ipPacket.data() + 8U, 16U);
    std::memcpy(dstIp.data(), ipPacket.data() + 24U, 16U);
    uint16_t srcPort = 0;
    uint16_t dstPort = 0;
    if (!fragmented) {
      if ((proto == 6U || proto == 17U) && ipPacket.size() >= l4Offset + 4U) {
        srcPort = detail::LoadU16BE(ipPacket, l4Offset);
        dstPort = detail::LoadU16BE(ipPacket, l4Offset + 2U);
      } else if (proto == 58U && ipPacket.size() >= l4Offset + 8U) {
        const uint8_t icmpType = ipPacket[l4Offset];
        if (icmpType == 128U || icmpType == 129U) {
          srcPort = dstPort = detail::LoadU16BE(ipPacket, l4Offset + 4U);
        }
      }
    }
    if (symmetric && (dstIp < srcIp || (dstIp == srcIp && dstPort < srcPort))) {
      std::swap(srcIp, dstIp);
      std::swap(srcPort, dstPort);
    }
    std::array<uint8_t, 37> key{};
    std::memcpy(key.data(), srcIp.data(), 16U);
    std::memcpy(key.data() + 16U, dstIp.data(), 16U);
    key[32] = static_cast<uint8_t>(srcPort >> 8U);
    key[33] = static_cast<uint8_t>(srcPort & 0xFFU);
    key[34] = static_cast<uint8_t>(dstPort >> 8U);
    key[35] = static_cast<uint8_t>(dstPort & 0xFFU);
    key[36] = proto;
    return StableHash64(key, seed);
  }
  return std::nullopt;
}

// Computes a deterministic destination-IP hash (ideal for VpnServer peer pinning).
// Normalizes IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to their 4-byte IPv4 representation.
[[nodiscard]] inline auto HashInnerDestIp(std::span<const uint8_t> ipPacket,
                                          uint64_t seed = kDefaultStableHashSeed) noexcept -> std::optional<uint64_t> {
  if (ipPacket.empty()) {
    return std::nullopt;
  }
  const uint8_t version = static_cast<uint8_t>(ipPacket[0] >> 4U);
  if (version == 4U && ipPacket.size() >= 20U) {
    return StableHash64(ipPacket.subspan(16U, 4U), seed);
  }
  if (version == 6U && ipPacket.size() >= 40U) {
    const auto dst = ipPacket.subspan<24U, 16U>();
    if (detail::IsIpv4MappedV6(dst)) {
      return StableHash64(dst.subspan<12U, 4U>(), seed);
    }
    return StableHash64(dst, seed);
  }
  return std::nullopt;
}

// Extracts the big-endian 16-bit channelId header from a UdpDynMux wire payload (0 == control packet).
[[nodiscard]] inline auto ExtractUdpDynMuxChannelId(std::span<const uint8_t> udpPayload) noexcept
    -> std::optional<uint16_t> {
  if (udpPayload.size() < 2U) {
    return std::nullopt;
  }
  return detail::LoadU16BE(udpPayload, 0U);
}

// Extracts the 8-bit channel id header from a UdpMux wire payload.
[[nodiscard]] inline auto ExtractUdpMuxId(std::span<const uint8_t> udpPayload) noexcept -> std::optional<uint8_t> {
  if (udpPayload.empty()) {
    return std::nullopt;
  }
  return udpPayload[0];
}

// Hashes an outer UDP endpoint, normalizing IPv4-mapped IPv6 addresses to IPv4.
[[nodiscard]] inline auto HashOuterEndpoint(const boost::asio::ip::udp::endpoint& peer,
                                            uint64_t seed = kDefaultStableHashSeed) noexcept -> uint64_t {
  const auto addr = peer.address();
  const uint16_t port = peer.port();
  if (addr.is_v4() || (addr.is_v6() && addr.to_v6().is_v4_mapped())) {
    std::array<uint8_t, 4> v4{};
    if (addr.is_v4()) {
      v4 = addr.to_v4().to_bytes();
    } else {
      const auto v6Bytes = addr.to_v6().to_bytes();
      std::memcpy(v4.data(), v6Bytes.data() + 12U, 4U);
    }
    std::array<uint8_t, 6> key{};
    std::memcpy(key.data(), v4.data(), 4U);
    key[4] = static_cast<uint8_t>(port >> 8U);
    key[5] = static_cast<uint8_t>(port & 0xFFU);
    return StableHash64(key, seed);
  }
  const auto v6 = addr.to_v6().to_bytes();
  std::array<uint8_t, 18> key{};
  std::memcpy(key.data(), v6.data(), 16U);
  key[16] = static_cast<uint8_t>(port >> 8U);
  key[17] = static_cast<uint8_t>(port & 0xFFU);
  return StableHash64(key, seed);
}

} // namespace gh
