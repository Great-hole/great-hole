#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <tuple>

#include "ChaCha20Poly1305.hpp"
#include "MultiConnScheduler.hpp"
#include "TransportAuth.hpp"
#include "Utils/PacketBuilder.hpp"

namespace gh {

struct TcpPoolConfig {
  bool Bbr = true;
  TransportCipher Cipher = TransportCipher::kNone;
  bool ObfuscateLength = true;
  uint32_t TarpitMinMs = 3000;
  uint32_t TarpitMaxMs = 10000;
  std::size_t MaxTarpitConns = 16;
  uint32_t ReplayWindowSec = 300;
  std::size_t MaxServerConns = 64;
  uint32_t HandshakeTimeoutMs = 6000;
};

struct TcpPoolChannelConfig {
  std::size_t Conns = 8;
  FlowAffinity Affinity = FlowAffinity::kFiveTuple;
  int PrioMaxUnsent = 7340032; // 7.0 MB headroom for ICMP & small TCP SYN/ACK control
  int TcpMaxUnsent = 6815744;  // 6.5 MB headroom for inner TCP flows
  int UdpMaxUnsent = 1572864;  // 1.5 MB AQM tail-drop ceiling for inner UDP / non-IP
  int UdpSpillover = 1310720;  // 1.25 MB spillover threshold for heavy single-flow UDP
  uint32_t KeepaliveMs = 5000;
  uint32_t TimeoutMs = 18000;
  uint32_t StallMinMs = 600;
  uint32_t RotateSec = 0; // 0 = disabled; >0 staggered zero-downtime kGoAway rotation
  int RecvBuf = 0;        // 0 = preserve OS socket buffer autotuning
  int SendBuf = 0;
};

struct TcpPoolStatsSnapshot {
  uint64_t TxPackets = 0;
  uint64_t RxPackets = 0;
  uint64_t TxBytes = 0;
  uint64_t RxBytes = 0;
  uint64_t TxRecords = 0;
  uint64_t RxRecords = 0;
  uint64_t AqmDropsTcp = 0;
  uint64_t AqmDropsUdp = 0;
  uint64_t AuthFailures = 0;
  uint64_t TarpitActivations = 0;
  uint64_t Reconnects = 0;
  std::size_t ReadyConns = 0;
  uint64_t MinRttUs = 0;
  uint64_t MaxRttUs = 0;
};

namespace TcpPoolProto {

inline constexpr uint8_t kRecordContentType = 0x17;
inline constexpr uint8_t kRecordVersionMajor = 0x03;
inline constexpr uint8_t kRecordVersionMinor = 0x03;
inline constexpr std::size_t kRecordHeaderSize = 5;
inline constexpr std::size_t kMaxRecordPayload = 16384;
inline constexpr std::size_t kMaxCoalescePayload = 12288;
inline constexpr uint8_t kProtoVersion = 0x01;
inline constexpr std::size_t kMaxHandshakePad = 63;

inline constexpr std::string_view kLabelC2S = "GH-TCP-POOL-v1-C2S";
inline constexpr std::string_view kLabelS2C = "GH-TCP-POOL-v1-S2C";
inline constexpr std::string_view kLabelKeys = "GH-TCP-POOL-v1-KEYS";

[[nodiscard]] constexpr auto EncodeHandshakeFlags(TransportCipher cipher, bool obfuscateLen) noexcept -> uint8_t {
  const uint8_t obfBit = (cipher != TransportCipher::kNone && obfuscateLen) ? 0x80U : 0x00U;
  return static_cast<uint8_t>((static_cast<uint8_t>(cipher) & 0x0FU) | obfBit);
}

inline void DeriveTransportAeadPair(std::span<const uint8_t> psk,
                                    std::span<const uint8_t, kTransportNonceSize> clientNonce,
                                    std::span<const uint8_t, kTransportNonceSize> serverNonce,
                                    std::string_view hkdfInfo, bool isServer, TransportCipher cipher, bool obfuscateLen,
                                    TransportAeadSession& txOut, TransportAeadSession& rxOut) {
  if (cipher == TransportCipher::kNone) {
    txOut.InitPlain();
    rxOut.InitPlain();
    return;
  }
  std::array<uint8_t, kTransportNonceSize * 2U> salt{};
  std::ranges::copy(clientNonce, salt.begin());
  std::ranges::copy(serverNonce, std::span<uint8_t>(salt).subspan(kTransportNonceSize).begin());
  std::array<uint8_t, TransportAeadSession::kDirectionalMaterialBytes * 2U> keyMat{};
  HkdfSha256(psk, salt, hkdfInfo, keyMat);
  const auto c2sSpan = std::span<const uint8_t>(keyMat).first<TransportAeadSession::kDirectionalMaterialBytes>();
  const auto s2cSpan = std::span<const uint8_t>(keyMat)
                           .subspan(TransportAeadSession::kDirectionalMaterialBytes)
                           .first<TransportAeadSession::kDirectionalMaterialBytes>();
  if (isServer) {
    txOut.InitChaCha20Poly1305(s2cSpan, obfuscateLen);
    rxOut.InitChaCha20Poly1305(c2sSpan, obfuscateLen);
  } else {
    txOut.InitChaCha20Poly1305(c2sSpan, obfuscateLen);
    rxOut.InitChaCha20Poly1305(s2cSpan, obfuscateLen);
  }
  SecureZeroMemorySpan(keyMat);
}

enum class FrameType : uint8_t {
  kDataBatch = 0x01,
  kPing = 0x02,
  kPong = 0x03,
  kGoAway = 0x04,
};

using FieldU8 = PacketFieldNumeric<uint8_t>;
using FieldU16 = PacketFieldNumeric<uint16_t>;
using FieldU64 = PacketFieldNumeric<uint64_t>;
using FieldNonce = PacketFieldRaw<kTransportNonceSize>;

// Declarative PacketBuilder definitions for outer record header and handshake prefixes:
// Outer record header: [0x17][0x03][0x03][recordLen:2] (5 bytes)
using RecordHeaderComponent =
    PacketComponentContainer<std::tuple<FieldU8, FieldU8, FieldU8, FieldU16>, PacketComponentEnd>;

// ClientHello fixed prefix: [ver:1][flags:1][slotIdx:2][timestampSec:8][clientNonce:24][padLen:1] (37 bytes)
// Followed by [pad: 0..63][hmac: 32]
using ClientHelloPrefixComponent =
    PacketComponentContainer<std::tuple<FieldU8, FieldU8, FieldU16, FieldU64, FieldNonce, FieldU8>, PacketComponentEnd>;

// ServerAccept fixed prefix: [ver:1][flags:1][serverNonce:24][padLen:1] (27 bytes)
// Followed by [pad: 0..63][hmac: 32]
using ServerAcceptPrefixComponent =
    PacketComponentContainer<std::tuple<FieldU8, FieldU8, FieldNonce, FieldU8>, PacketComponentEnd>;

inline constexpr std::size_t kClientHelloPrefixLen = ClientHelloPrefixComponent::BuilderDataSize; // 37
inline constexpr std::size_t kClientHelloMinLen = kClientHelloPrefixLen + kSha256DigestSize;      // 69
inline constexpr std::size_t kClientHelloMaxLen = kClientHelloMinLen + kMaxHandshakePad;          // 132

inline constexpr std::size_t kServerAcceptPrefixLen = ServerAcceptPrefixComponent::BuilderDataSize; // 27
inline constexpr std::size_t kServerAcceptMinLen = kServerAcceptPrefixLen + kSha256DigestSize;      // 59
inline constexpr std::size_t kServerAcceptMaxLen = kServerAcceptMinLen + kMaxHandshakePad;          // 122

[[nodiscard]] inline auto AsBytes(std::string_view text) noexcept -> std::span<const uint8_t> {
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
}

[[nodiscard]] inline auto MonoMillis() noexcept -> uint64_t {
  using namespace std::chrono;
  return static_cast<uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

[[nodiscard]] inline auto MonoNanos() noexcept -> uint64_t {
  using namespace std::chrono;
  return static_cast<uint64_t>(duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count());
}

[[nodiscard]] inline auto UnixSeconds() noexcept -> uint64_t {
  using namespace std::chrono;
  return static_cast<uint64_t>(duration_cast<seconds>(system_clock::now().time_since_epoch()).count());
}

inline void WriteRecordHeader(std::span<uint8_t> dst, uint16_t payloadLen) {
  PacketBuilder<RecordHeaderComponent, 0>{dst}(kRecordContentType, kRecordVersionMajor, kRecordVersionMinor,
                                               payloadLen);
}

[[nodiscard]] inline auto ParseRecordHeader(std::span<const uint8_t> src, uint16_t& outLen) -> bool {
  if (!RecordHeaderComponent::Validate(src)) {
    return false;
  }
  bool valid = false;
  PacketParser<int, RecordHeaderComponent, 0>{src}(
      [&valid, &outLen](uint8_t contentType, uint8_t verMajor, uint8_t verMinor, uint16_t recLen) -> int {
        if (contentType == kRecordContentType && verMajor == kRecordVersionMajor && verMinor == kRecordVersionMinor) {
          outLen = recLen;
          valid = true;
        }
        return 0;
      });
  return valid;
}

inline void WriteU16BE(std::span<uint8_t> dst, uint16_t val) { FieldU16::Set(dst.first<2>(), val); }

[[nodiscard]] inline auto ReadU16BE(std::span<const uint8_t> src) -> uint16_t { return FieldU16::Get(src.first<2>()); }

inline void WriteU64BE(std::span<uint8_t> dst, uint64_t val) { FieldU64::Set(dst.first<8>(), val); }

[[nodiscard]] inline auto ReadU64BE(std::span<const uint8_t> src) -> uint64_t { return FieldU64::Get(src.first<8>()); }

} // namespace TcpPoolProto
} // namespace gh
