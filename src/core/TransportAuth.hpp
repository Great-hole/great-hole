#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string_view>

namespace gh {

inline constexpr std::size_t kSha256DigestSize = 32;
inline constexpr std::size_t kTransportNonceSize = 24;
inline constexpr std::size_t kMinTransportPskSize = 16;
inline constexpr std::size_t kMaxTransportPskSize = 64;

enum class TransportCipher : uint8_t {
  kNone = 0,
  kChaCha20Poly1305 = 1,
};

[[nodiscard]] auto ParseTransportCipher(std::string_view text) -> TransportCipher;

// Pure C++23 RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, and RFC 5869 HKDF-SHA256
// (zero OpenSSL dependency; portable across Linux, Windows, and Android).
[[nodiscard]] auto Sha256(std::span<const uint8_t> data) -> std::array<uint8_t, kSha256DigestSize>;

[[nodiscard]] auto HmacSha256(std::span<const uint8_t> key, std::initializer_list<std::span<const uint8_t>> segments)
    -> std::array<uint8_t, kSha256DigestSize>;

void HkdfSha256(std::span<const uint8_t> ikm, std::span<const uint8_t> salt, std::string_view info,
                std::span<uint8_t> okm);

[[nodiscard]] auto ConstantTimeEqual(std::span<const uint8_t> lhs, std::span<const uint8_t> rhs) noexcept -> bool;

[[nodiscard]] auto ConstantTimeEqual32(std::span<const uint8_t, kSha256DigestSize> lhs,
                                       std::span<const uint8_t, kSha256DigestSize> rhs) noexcept -> bool;

void SecureZeroMemorySpan(std::span<uint8_t> sensitive) noexcept;

void FillRandomBytes(std::span<uint8_t> dst);

// Bounded 512-slot circular nonce replay detector shared by TcpPool and FakeTcp handshakes.
class ReplayWindow final {
public:
  static constexpr std::size_t kCapacity = 512;

  ReplayWindow() = default;

  [[nodiscard]] auto CheckAndRecord(std::span<const uint8_t, kTransportNonceSize> nonce, uint64_t nowSec,
                                    uint32_t windowSec) noexcept -> bool;

private:
  struct Entry {
    std::array<uint8_t, kTransportNonceSize> Nonce{};
    uint64_t TimestampSec = 0;
  };

  std::array<Entry, kCapacity> _Ring{};
  std::size_t _Cursor = 0;
};

} // namespace gh
