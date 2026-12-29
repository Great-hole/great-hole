#include "FilterChaCha20Poly1305.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>

#include "Cancel.hpp"
#include "ChaCha20Poly1305.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Packet.hpp"
#include "TransportAuth.hpp"

namespace gh {

namespace {

[[nodiscard]] constexpr auto ReadU32BE(std::span<const uint8_t, 4> src) noexcept -> uint32_t {
  return (static_cast<uint32_t>(src[0]) << 24U) | (static_cast<uint32_t>(src[1]) << 16U) |
         (static_cast<uint32_t>(src[2]) << 8U) | static_cast<uint32_t>(src[3]);
}

[[nodiscard]] constexpr auto ReadU64BE(std::span<const uint8_t, 8> src) noexcept -> uint64_t {
  uint64_t val = 0;
  for (std::size_t idx = 0; idx < 8U; ++idx) {
    val = (val << 8U) | static_cast<uint64_t>(src[idx]);
  }
  return val;
}

constexpr void WriteU64BE(std::span<uint8_t, 8> dst, uint64_t val) noexcept {
  for (std::size_t idx = 0; idx < 8U; ++idx) {
    const auto shift = static_cast<uint32_t>((7U - idx) * 8U);
    dst[idx] = static_cast<uint8_t>((val >> shift) & 0xFFULL);
  }
}

} // namespace

FilterChaCha20Poly1305::FilterChaCha20Poly1305(std::span<const uint8_t> keyMaterial)
    : FilterChaCha20Poly1305(keyMaterial, Options{}) {}

FilterChaCha20Poly1305::FilterChaCha20Poly1305(std::span<const uint8_t> keyMaterial, Options options)
    : _Options(options) {
  if (keyMaterial.size() < kMinTransportPskSize) {
    throw std::invalid_argument("FilterChaCha20Poly1305: key must be at least 16 bytes");
  }
  HkdfSha256(keyMaterial, {}, "GH-FILTER-CHACHA20-POLY1305-v1", _AeadKey);
  RotateTxEpoch();
}

FilterChaCha20Poly1305::FilterChaCha20Poly1305(RawAeadKeyTag /*tag*/,
                                               std::array<uint8_t, kChaCha20KeySize> aeadKey, Options options)
    : _AeadKey(aeadKey), _Options(options) {
  RotateTxEpoch();
}

FilterChaCha20Poly1305::~FilterChaCha20Poly1305() { SecureZeroMemorySpan(_AeadKey); }

auto FilterChaCha20Poly1305::Clone() const -> std::shared_ptr<Filter> {
  return std::shared_ptr<FilterChaCha20Poly1305>(new FilterChaCha20Poly1305(RawAeadKeyTag{}, _AeadKey, _Options));
}

void FilterChaCha20Poly1305::RotateTxEpoch() noexcept {
  FillRandomBytes(_TxEpochSalt);
  if (ReadU32BE(_TxEpochSalt) == 0U) {
    _TxEpochSalt[3] = 1U;
  }
  _TxCounter = 1;
}

auto FilterChaCha20Poly1305::CheckAndRecordReplay(uint32_t epochSalt, uint64_t seq64) noexcept -> bool {
  if (seq64 == 0U) {
    return false;
  }
  EpochWindow* target = nullptr;
  for (auto& win : _RxEpochs) {
    if (win.Initialized && win.EpochSalt == epochSalt) {
      target = &win;
      break;
    }
  }

  if (target == nullptr) {
    EpochWindow* lru = _RxEpochs.data();
    for (auto& win : _RxEpochs) {
      if (!win.Initialized) {
        lru = &win;
        break;
      }
      if (win.LastAccessOrder < lru->LastAccessOrder) {
        lru = &win;
      }
    }
    lru->EpochSalt = epochSalt;
    lru->HighestSeq = seq64;
    lru->Bitmap = 1ULL;
    lru->LastAccessOrder = ++_AccessTick;
    lru->Initialized = true;
    return true;
  }

  target->LastAccessOrder = ++_AccessTick;
  if (seq64 > target->HighestSeq) {
    const uint64_t shift = seq64 - target->HighestSeq;
    if (shift >= 64ULL) {
      target->Bitmap = 1ULL;
    } else {
      target->Bitmap = (target->Bitmap << shift) | 1ULL;
    }
    target->HighestSeq = seq64;
    return true;
  }

  const uint64_t back = target->HighestSeq - seq64;
  if (back >= 64ULL) {
    return false;
  }
  const uint64_t mask = 1ULL << back;
  if ((target->Bitmap & mask) != 0ULL) {
    return false;
  }
  target->Bitmap |= mask;
  return true;
}

auto FilterChaCha20Poly1305::SealInPlace(Packet& packet) noexcept -> ErrorCode {
  if (_TxCounter == UINT64_MAX) {
    RotateTxEpoch();
  }
  const uint64_t seq = _TxCounter++;

  std::array<uint8_t, kNonceHeaderSize> nonce{};
  std::ranges::copy(_TxEpochSalt, nonce.begin());
  WriteU64BE(std::span<uint8_t>(nonce).subspan<4U, 8U>(), seq);

  const std::size_t plainLen = packet.DataSize();
  if (packet.FrontSpace() >= kNonceHeaderSize && packet.BackSpace() >= kTagFooterSize) {
    auto plainSpan = packet.Data();
    std::array<uint8_t, kTagFooterSize> tag{};
    ChaCha20Poly1305Seal(_AeadKey, nonce, nonce, plainSpan, plainSpan, tag);
    packet.PushFront(nonce);
    packet.PushBack(tag);
    return ErrorCode{};
  }

  const std::size_t newOffset = std::max<std::size_t>(packet._Offset, kNonceHeaderSize);
  Packet outPkt(plainLen + kWireOverhead, newOffset - kNonceHeaderSize);
  if (packet.HasMark()) {
    outPkt.SetMark(packet._Mark);
  }
  auto dst = outPkt.Data();
  std::ranges::copy(nonce, dst.first(kNonceHeaderSize).begin());
  auto cipherDst = dst.subspan(kNonceHeaderSize, plainLen);
  auto tagDst = dst.subspan(kNonceHeaderSize + plainLen, kTagFooterSize).first<kTagFooterSize>();
  ChaCha20Poly1305Seal(_AeadKey, nonce, nonce, packet.Data(), cipherDst, tagDst);
  packet = std::move(outPkt);
  return ErrorCode{};
}

auto FilterChaCha20Poly1305::OpenInPlace(Packet& packet) noexcept -> ErrorCode {
  if (packet.DataSize() < kWireOverhead) {
    ++_AuthDrops;
    return Error(AppMinorErrorCategory::kInvalidPacketSize);
  }

  const auto raw = packet.Data();
  const auto nonce = raw.first<kNonceHeaderSize>();
  const std::size_t cipherLen = raw.size() - kWireOverhead;
  const auto cipherSpan = raw.subspan(kNonceHeaderSize, cipherLen);
  const auto tagSpan = raw.subspan(kNonceHeaderSize + cipherLen, kTagFooterSize).first<kTagFooterSize>();

  // Verify Poly1305 tag BEFORE mutating replay state or plaintext buffer
  auto mutableCipher = packet.Data().subspan(kNonceHeaderSize, cipherLen);
  if (!ChaCha20Poly1305Open(_AeadKey, nonce, nonce, cipherSpan, tagSpan, mutableCipher)) {
    ++_AuthDrops;
    return Error(AppMinorErrorCategory::kPacketDropped);
  }

  if (_Options.ReplayProtection) {
    const uint32_t epochSalt = ReadU32BE(nonce.first<4U>());
    const uint64_t seq64 = ReadU64BE(nonce.subspan<4U, 8U>());
    if (!CheckAndRecordReplay(epochSalt, seq64)) {
      ++_ReplayDrops;
      return Error(AppMinorErrorCategory::kPacketDropped);
    }
  }

  (void)packet.PopFront<kNonceHeaderSize>();
  packet._Length -= kTagFooterSize;
  return ErrorCode{};
}

auto FilterChaCha20Poly1305::Pipe(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return SealInPlace(packet);
}

auto FilterChaCha20Poly1305::PipeReverse(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return OpenInPlace(packet);
}

} // namespace gh
