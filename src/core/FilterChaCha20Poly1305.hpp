#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

#include "Cancel.hpp"
#include "ChaCha20Poly1305.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Filter.hpp"
#include "Packet.hpp"

namespace gh {

// Packet-self-contained RFC 8439 ChaCha20-Poly1305 AEAD Filter for PipelineGraph, VpnClient,
// and VpnServer:
// - Outbound Pipe(): prepends 12-byte nonce [randomEpochSalt:4B][seq64BE:8B], encrypts payload,
//   and appends 16-byte Poly1305 authentication tag (28-byte total overhead).
// - Inbound PipeReverse(): verifies Poly1305 tag in constant time, enforces per-epoch 64-packet
//   sliding anti-replay window (optional, enabled by default, out-of-order & multi-conn safe),
//   decrypts payload, and strips nonce/tag.
class FilterChaCha20Poly1305 final : public Filter {
public:
  static constexpr std::size_t kNonceHeaderSize = kChaCha20NonceSize;             // 12 bytes
  static constexpr std::size_t kTagFooterSize = kPoly1305TagSize;                 // 16 bytes
  static constexpr std::size_t kWireOverhead = kNonceHeaderSize + kTagFooterSize; // 28 bytes

  struct Options {
    bool ReplayProtection = true;
  };

  explicit FilterChaCha20Poly1305(std::span<const uint8_t> keyMaterial);
  FilterChaCha20Poly1305(std::span<const uint8_t> keyMaterial, Options options);
  ~FilterChaCha20Poly1305() override;

  FilterChaCha20Poly1305(const FilterChaCha20Poly1305&) = delete;
  auto operator=(const FilterChaCha20Poly1305&) -> FilterChaCha20Poly1305& = delete;
  FilterChaCha20Poly1305(FilterChaCha20Poly1305&&) = delete;
  auto operator=(FilterChaCha20Poly1305&&) -> FilterChaCha20Poly1305& = delete;

  auto Pipe(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto PipeReverse(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  [[nodiscard]] auto GetRequiredHeadroom(bool reverse = false) const -> std::size_t override { return reverse ? 0 : kNonceHeaderSize; }
  [[nodiscard]] auto Clone() const -> std::shared_ptr<Filter> override;

  [[nodiscard]] auto SealInPlace(Packet& packet) noexcept -> ErrorCode;
  [[nodiscard]] auto OpenInPlace(Packet& packet) noexcept -> ErrorCode;

  [[nodiscard]] auto AuthDrops() const noexcept -> uint64_t { return _AuthDrops; }
  [[nodiscard]] auto ReplayDrops() const noexcept -> uint64_t { return _ReplayDrops; }

private:
  struct EpochWindow {
    uint32_t EpochSalt = 0;
    uint64_t HighestSeq = 0;
    uint64_t Bitmap = 0;
    uint64_t LastAccessOrder = 0;
    bool Initialized = false;
  };

  struct RawAeadKeyTag {};
  FilterChaCha20Poly1305(RawAeadKeyTag /*tag*/, std::array<uint8_t, kChaCha20KeySize> aeadKey, Options options);

  void RotateTxEpoch() noexcept;
  [[nodiscard]] auto CheckAndRecordReplay(uint32_t epochSalt, uint64_t seq64) noexcept -> bool;

  std::array<uint8_t, kChaCha20KeySize> _AeadKey{};
  Options _Options{};

  std::array<uint8_t, 4> _TxEpochSalt{};
  uint64_t _TxCounter = 1;

  std::array<EpochWindow, 8> _RxEpochs{};
  uint64_t _AccessTick = 0;
  uint64_t _AuthDrops = 0;
  uint64_t _ReplayDrops = 0;
};

} // namespace gh
