#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "TransportAuth.hpp"

namespace gh {

inline constexpr std::size_t kChaCha20KeySize = 32;
inline constexpr std::size_t kChaCha20NonceSize = 12;
inline constexpr std::size_t kChaCha20BlockSize = 64;
inline constexpr std::size_t kPoly1305KeySize = 32;
inline constexpr std::size_t kPoly1305TagSize = 16;

// Pure C++23 RFC 8439 IETF ChaCha20, Poly1305, and ChaCha20-Poly1305 AEAD
// (zero OpenSSL dependency; portable across Linux, Windows, and Android).
[[nodiscard]] auto ChaCha20Block(std::span<const uint8_t, kChaCha20KeySize> key, uint32_t counter,
                                 std::span<const uint8_t, kChaCha20NonceSize> nonce) noexcept
    -> std::array<uint8_t, kChaCha20BlockSize>;

void ChaCha20Xor(std::span<const uint8_t, kChaCha20KeySize> key, uint32_t initialCounter,
                 std::span<const uint8_t, kChaCha20NonceSize> nonce, std::span<const uint8_t> src,
                 std::span<uint8_t> dst) noexcept;

[[nodiscard]] auto Poly1305Mac(std::span<const uint8_t, kPoly1305KeySize> oneTimeKey,
                               std::span<const uint8_t> message) noexcept -> std::array<uint8_t, kPoly1305TagSize>;

void ChaCha20Poly1305Seal(std::span<const uint8_t, kChaCha20KeySize> key,
                          std::span<const uint8_t, kChaCha20NonceSize> nonce, std::span<const uint8_t> aad,
                          std::span<const uint8_t> plaintext, std::span<uint8_t> ciphertextOut,
                          std::span<uint8_t, kPoly1305TagSize> tagOut) noexcept;

[[nodiscard]] auto ChaCha20Poly1305Open(std::span<const uint8_t, kChaCha20KeySize> key,
                                        std::span<const uint8_t, kChaCha20NonceSize> nonce,
                                        std::span<const uint8_t> aad, std::span<const uint8_t> ciphertext,
                                        std::span<const uint8_t, kPoly1305TagSize> expectedTag,
                                        std::span<uint8_t> plaintextOut) noexcept -> bool;

// Deterministic 5-byte / 2-byte header & length obfuscation PRF mask keyed by a 32-byte subkey and
// 64-bit record/byte sequence offset (O(1) random-access for 0-RTT out-of-order FakeTcp frames).
[[nodiscard]] auto ComputeHeaderMask5(std::span<const uint8_t, kChaCha20KeySize> maskKey,
                                      uint64_t seqOrOffset64) noexcept -> std::array<uint8_t, 5>;

[[nodiscard]] auto ComputeLengthMask16(std::span<const uint8_t, kChaCha20KeySize> maskKey,
                                       uint64_t seqOrOffset64) noexcept -> uint16_t;

// Directional AEAD + length-obfuscation session state shared by TcpPool and FakeTcp.
class TransportAeadSession final {
public:
  static constexpr std::size_t kDirectionalMaterialBytes =
      kChaCha20KeySize + kChaCha20NonceSize + kChaCha20KeySize; // 76 bytes

  TransportAeadSession() = default;
  ~TransportAeadSession() { Reset(); }

  TransportAeadSession(const TransportAeadSession&) = delete;
  auto operator=(const TransportAeadSession&) -> TransportAeadSession& = delete;
  TransportAeadSession(TransportAeadSession&&) = default;
  auto operator=(TransportAeadSession&&) -> TransportAeadSession& = default;

  void InitPlain() noexcept {
    Reset();
    _Cipher = TransportCipher::kNone;
    _ObfuscateLength = false;
  }

  void InitChaCha20Poly1305(std::span<const uint8_t, kDirectionalMaterialBytes> material,
                            bool obfuscateLength) noexcept;

  void Reset() noexcept;

  [[nodiscard]] auto Cipher() const noexcept -> TransportCipher { return _Cipher; }
  [[nodiscard]] auto ObfuscateLength() const noexcept -> bool { return _ObfuscateLength; }
  [[nodiscard]] auto TagOverhead() const noexcept -> std::size_t {
    return (_Cipher == TransportCipher::kNone) ? 0U : kPoly1305TagSize;
  }

  // Computes masked/unmasked 5-byte TcpPool record header [0x17 0x03 0x03 wireLen16]
  void MaskTcpPoolHeader(uint64_t recordSeq64, std::span<uint8_t, 5> headerInOut) const noexcept;

  // Seals TcpPool record body [plainBody] -> [ciphertext + 16B tag] (or plain copy when kNone).
  // Returns wire body bytes written into dstOut.
  [[nodiscard]] auto SealTcpPoolBody(uint64_t recordSeq64, std::span<const uint8_t> plainBody,
                                     std::span<uint8_t> dstOut) const noexcept -> std::size_t;

  // Opens TcpPool record body [wireBody] -> [plainOut]. Returns true and sets plainLenOut on success.
  [[nodiscard]] auto OpenTcpPoolBody(uint64_t recordSeq64, std::span<const uint8_t> wireBody,
                                     std::span<uint8_t> plainOut, std::size_t& plainLenOut) const noexcept -> bool;

  // Seals FakeTcp segment-aligned frame at 64-bit stream byte offset relSeq64:
  // Writes [obfPlainLen16: 2B][ciphertext(frameType || inner)][tag16 (if AEAD)] into dstOut.
  // Returns total wire bytes written, or 0 if dstOut is too small.
  [[nodiscard]] auto SealFakeTcpFrame(uint64_t relSeq64, uint8_t frameType, std::span<const uint8_t> inner,
                                      std::span<uint8_t> dstOut) const noexcept -> std::size_t;

  // Opens FakeTcp segment-aligned frame at 64-bit stream byte offset relSeq64.
  [[nodiscard]] auto OpenFakeTcpFrame(uint64_t relSeq64, std::span<const uint8_t> wireAvail, uint8_t& frameTypeOut,
                                      std::span<uint8_t> plainInnerOut, std::size_t& innerLenOut,
                                      std::size_t& wireConsumedOut) const noexcept -> bool;

private:
  [[nodiscard]] auto MakeNonce(uint64_t seqOrOffset64) const noexcept -> std::array<uint8_t, kChaCha20NonceSize>;

  TransportCipher _Cipher = TransportCipher::kNone;
  bool _ObfuscateLength = false;
  std::array<uint8_t, kChaCha20KeySize> _Key{};
  std::array<uint8_t, kChaCha20NonceSize> _BaseIv{};
  std::array<uint8_t, kChaCha20KeySize> _LenMaskKey{};
};

} // namespace gh
