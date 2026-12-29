#include "TransportAuth.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <mutex>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace gh {

namespace {

constexpr std::size_t kSha256BlockSize = 64;

constexpr std::array<uint32_t, 64> kSha256RoundConstants = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

class Sha256Context final {
public:
  void Update(std::span<const uint8_t> input) noexcept {
    _TotalBits += static_cast<uint64_t>(input.size()) * 8ULL;
    std::size_t pos = 0;
    if (_BufLen > 0U) {
      const std::size_t take = std::min(kSha256BlockSize - _BufLen, input.size());
      std::ranges::copy(input.first(take), std::span<uint8_t>(_Buffer).subspan(_BufLen).begin());
      _BufLen += take;
      pos += take;
      if (_BufLen == kSha256BlockSize) {
        TransformBlock(_Buffer);
        _BufLen = 0;
      }
    }
    while (pos + kSha256BlockSize <= input.size()) {
      TransformBlock(input.subspan(pos, kSha256BlockSize));
      pos += kSha256BlockSize;
    }
    if (pos < input.size()) {
      const auto tail = input.subspan(pos);
      std::ranges::copy(tail, _Buffer.begin());
      _BufLen = tail.size();
    }
  }

  [[nodiscard]] auto Finalize() noexcept -> std::array<uint8_t, kSha256DigestSize> {
    _Buffer.at(_BufLen++) = 0x80U;
    if (_BufLen > 56U) {
      while (_BufLen < kSha256BlockSize) {
        _Buffer.at(_BufLen++) = 0U;
      }
      TransformBlock(_Buffer);
      _BufLen = 0;
    }
    while (_BufLen < 56U) {
      _Buffer.at(_BufLen++) = 0U;
    }
    for (std::size_t idx = 0; idx < 8U; ++idx) {
      const auto shift = static_cast<uint32_t>((7U - idx) * 8U);
      _Buffer.at(56U + idx) = static_cast<uint8_t>((_TotalBits >> shift) & 0xFFULL);
    }
    TransformBlock(_Buffer);

    std::array<uint8_t, kSha256DigestSize> out{};
    for (std::size_t idx = 0; idx < 8U; ++idx) {
      const uint32_t word = _State.at(idx);
      out.at(idx * 4U) = static_cast<uint8_t>((word >> 24U) & 0xFFU);
      out.at((idx * 4U) + 1U) = static_cast<uint8_t>((word >> 16U) & 0xFFU);
      out.at((idx * 4U) + 2U) = static_cast<uint8_t>((word >> 8U) & 0xFFU);
      out.at((idx * 4U) + 3U) = static_cast<uint8_t>(word & 0xFFU);
    }
    return out;
  }

private:
  void TransformBlock(std::span<const uint8_t> block) noexcept {
    std::array<uint32_t, 64> words{};
    for (std::size_t idx = 0; idx < 16U; ++idx) {
      const std::size_t base = idx * 4U;
      words.at(idx) = (static_cast<uint32_t>(block[base]) << 24U) | (static_cast<uint32_t>(block[base + 1U]) << 16U) |
                      (static_cast<uint32_t>(block[base + 2U]) << 8U) | static_cast<uint32_t>(block[base + 3U]);
    }
    for (std::size_t idx = 16U; idx < 64U; ++idx) {
      const uint32_t prev15 = words.at(idx - 15U);
      const uint32_t prev2 = words.at(idx - 2U);
      const uint32_t sig0 = std::rotr(prev15, 7) ^ std::rotr(prev15, 18) ^ (prev15 >> 3U);
      const uint32_t sig1 = std::rotr(prev2, 17) ^ std::rotr(prev2, 19) ^ (prev2 >> 10U);
      words.at(idx) = words.at(idx - 16U) + sig0 + words.at(idx - 7U) + sig1;
    }

    uint32_t regA = _State.at(0);
    uint32_t regB = _State.at(1);
    uint32_t regC = _State.at(2);
    uint32_t regD = _State.at(3);
    uint32_t regE = _State.at(4);
    uint32_t regF = _State.at(5);
    uint32_t regG = _State.at(6);
    uint32_t regH = _State.at(7);

    for (std::size_t idx = 0; idx < 64U; ++idx) {
      const uint32_t sum1 = std::rotr(regE, 6) ^ std::rotr(regE, 11) ^ std::rotr(regE, 25);
      const uint32_t choose = (regE & regF) ^ ((~regE) & regG);
      const uint32_t temp1 = regH + sum1 + choose + kSha256RoundConstants.at(idx) + words.at(idx);
      const uint32_t sum0 = std::rotr(regA, 2) ^ std::rotr(regA, 13) ^ std::rotr(regA, 22);
      const uint32_t maj = (regA & regB) ^ (regA & regC) ^ (regB & regC);
      const uint32_t temp2 = sum0 + maj;

      regH = regG;
      regG = regF;
      regF = regE;
      regE = regD + temp1;
      regD = regC;
      regC = regB;
      regB = regA;
      regA = temp1 + temp2;
    }

    _State.at(0) += regA;
    _State.at(1) += regB;
    _State.at(2) += regC;
    _State.at(3) += regD;
    _State.at(4) += regE;
    _State.at(5) += regF;
    _State.at(6) += regG;
    _State.at(7) += regH;
  }

  std::array<uint32_t, 8> _State = {
      0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
  };
  std::array<uint8_t, kSha256BlockSize> _Buffer{};
  std::size_t _BufLen = 0;
  uint64_t _TotalBits = 0;
};

[[nodiscard]] auto ConstantTimeEqualSpan(std::span<const uint8_t> lhs, std::span<const uint8_t> rhs) noexcept -> bool {
  if (lhs.size() != rhs.size()) {
    return false;
  }
  uint8_t diff = 0;
  for (std::size_t idx = 0; idx < lhs.size(); ++idx) {
    diff = static_cast<uint8_t>(diff | (lhs[idx] ^ rhs[idx]));
  }
  return diff == 0U;
}

} // namespace

auto Sha256(std::span<const uint8_t> data) -> std::array<uint8_t, kSha256DigestSize> {
  Sha256Context ctx;
  ctx.Update(data);
  return ctx.Finalize();
}

auto HmacSha256(std::span<const uint8_t> key, std::initializer_list<std::span<const uint8_t>> segments)
    -> std::array<uint8_t, kSha256DigestSize> {
  std::array<uint8_t, kSha256BlockSize> keyBlock{};
  if (key.size() > kSha256BlockSize) {
    const auto hashedKey = Sha256(key);
    std::ranges::copy(hashedKey, keyBlock.begin());
  } else {
    std::ranges::copy(key, keyBlock.begin());
  }

  std::array<uint8_t, kSha256BlockSize> ipad{};
  std::array<uint8_t, kSha256BlockSize> opad{};
  for (std::size_t idx = 0; idx < kSha256BlockSize; ++idx) {
    ipad.at(idx) = static_cast<uint8_t>(keyBlock.at(idx) ^ 0x36U);
    opad.at(idx) = static_cast<uint8_t>(keyBlock.at(idx) ^ 0x5CU);
  }

  Sha256Context inner;
  inner.Update(ipad);
  for (const auto& seg : segments) {
    if (!seg.empty()) {
      inner.Update(seg);
    }
  }
  const auto innerDigest = inner.Finalize();

  Sha256Context outer;
  outer.Update(opad);
  outer.Update(innerDigest);
  return outer.Finalize();
}

auto ParseTransportCipher(std::string_view text) -> TransportCipher {
  if (text.empty() || text == "none" || text == "plain") {
    return TransportCipher::kNone;
  }
  if (text == "chacha20-poly1305" || text == "chacha20_poly1305" || text == "chacha20") {
    return TransportCipher::kChaCha20Poly1305;
  }
  throw std::invalid_argument("unknown transport cipher '" + std::string(text) + "'");
}

auto ConstantTimeEqual(std::span<const uint8_t> lhs, std::span<const uint8_t> rhs) noexcept -> bool {
  return ConstantTimeEqualSpan(lhs, rhs);
}

void SecureZeroMemorySpan(std::span<uint8_t> sensitive) noexcept {
  volatile uint8_t* ptr = sensitive.data();
  for (std::size_t idx = 0; idx < sensitive.size(); ++idx) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    ptr[idx] = 0U;
  }
}

void HkdfSha256(std::span<const uint8_t> ikm, std::span<const uint8_t> salt, std::string_view info,
                std::span<uint8_t> okm) {
  if (okm.empty()) {
    return;
  }
  if (okm.size() > 255U * kSha256DigestSize) {
    throw std::invalid_argument("HkdfSha256: output length exceeds RFC 5869 limit");
  }
  static constexpr std::array<uint8_t, kSha256DigestSize> kZeroSalt{};
  const std::span<const uint8_t> effectiveSalt = salt.empty() ? std::span<const uint8_t>(kZeroSalt) : salt;
  auto prk = HmacSha256(effectiveSalt, {ikm});

  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  const std::span<const uint8_t> infoBytes(reinterpret_cast<const uint8_t*>(info.data()), info.size());
  std::array<uint8_t, kSha256DigestSize> prevT{};
  std::size_t generated = 0;
  uint8_t blockIndex = 1;

  while (generated < okm.size()) {
    const std::span<const uint8_t> prevSpan =
        (blockIndex == 1U) ? std::span<const uint8_t>{} : std::span<const uint8_t>(prevT);
    const std::array<uint8_t, 1> counterByte = {blockIndex};
    prevT = HmacSha256(prk, {prevSpan, infoBytes, counterByte});
    const std::size_t take = std::min<std::size_t>(kSha256DigestSize, okm.size() - generated);
    std::ranges::copy(std::span<const uint8_t>(prevT).first(take), okm.subspan(generated, take).begin());
    generated += take;
    ++blockIndex;
  }

  SecureZeroMemorySpan(prk);
  SecureZeroMemorySpan(prevT);
}

auto ConstantTimeEqual32(std::span<const uint8_t, kSha256DigestSize> lhs,
                         std::span<const uint8_t, kSha256DigestSize> rhs) noexcept -> bool {
  return ConstantTimeEqualSpan(lhs, rhs);
}

void FillRandomBytes(std::span<uint8_t> dst) {
  if (dst.empty()) {
    return;
  }
  thread_local std::mt19937_64 tlRng([]() {
    std::random_device randDev;
    std::seed_seq seq{randDev(), randDev(), randDev(), randDev(), randDev(), randDev(), randDev(), randDev()};
    return std::mt19937_64(seq);
  }());

  std::size_t pos = 0;
  while (pos < dst.size()) {
    const uint64_t word = tlRng();
    const std::size_t take = std::min<std::size_t>(8U, dst.size() - pos);
    for (std::size_t idx = 0; idx < take; ++idx) {
      dst[pos + idx] = static_cast<uint8_t>((word >> (idx * 8U)) & 0xFFULL);
    }
    pos += take;
  }
}

auto ReplayWindow::CheckAndRecord(std::span<const uint8_t, kTransportNonceSize> nonce, uint64_t nowSec,
                                  uint32_t windowSec) noexcept -> bool {
  const auto win = static_cast<uint64_t>(windowSec);
  for (const auto& entry : _Ring) {
    if (entry.TimestampSec != 0U && nowSec <= entry.TimestampSec + win && entry.TimestampSec <= nowSec + win) {
      if (ConstantTimeEqualSpan(entry.Nonce, nonce)) {
        return false;
      }
    }
  }
  auto& slot = _Ring.at(_Cursor);
  std::ranges::copy(nonce, slot.Nonce.begin());
  slot.TimestampSec = nowSec;
  _Cursor = (_Cursor + 1U) % _Ring.size();
  return true;
}

} // namespace gh
