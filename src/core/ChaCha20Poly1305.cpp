#include "ChaCha20Poly1305.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>

#include "TransportAuth.hpp"

namespace gh {

namespace {

[[nodiscard]] inline auto ReadU32LE(const uint8_t* src) noexcept -> uint32_t {
  uint32_t val = 0;
  std::memcpy(&val, src, sizeof(val));
  if constexpr (std::endian::native == std::endian::big) {
    return std::byteswap(val);
  }
  return val;
}

[[nodiscard]] inline auto ReadU32LE(std::span<const uint8_t> src) noexcept -> uint32_t { return ReadU32LE(src.data()); }

inline void WriteU32LE(uint8_t* dst, uint32_t val) noexcept {
  if constexpr (std::endian::native == std::endian::big) {
    val = std::byteswap(val);
  }
  std::memcpy(dst, &val, sizeof(val));
}

inline void WriteU32LE(std::span<uint8_t> dst, uint32_t val) noexcept { WriteU32LE(dst.data(), val); }

constexpr void WriteU64LE(std::span<uint8_t> dst, uint64_t val) noexcept {
  for (std::size_t idx = 0; idx < 8U; ++idx) {
    dst[idx] = static_cast<uint8_t>((val >> (idx * 8U)) & 0xFFULL);
  }
}

[[nodiscard]] constexpr auto ReadU16BE(std::span<const uint8_t> src) noexcept -> uint16_t {
  return static_cast<uint16_t>((static_cast<uint16_t>(src[0]) << 8U) | static_cast<uint16_t>(src[1]));
}

constexpr void WriteU16BE(std::span<uint8_t> dst, uint16_t val) noexcept {
  dst[0] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
  dst[1] = static_cast<uint8_t>(val & 0xFFU);
}

constexpr void WriteU64BE(std::span<uint8_t> dst, uint64_t val) noexcept {
  for (std::size_t idx = 0; idx < 8U; ++idx) {
    const auto shift = static_cast<uint32_t>((7U - idx) * 8U);
    dst[idx] = static_cast<uint8_t>((val >> shift) & 0xFFULL);
  }
}

inline void QrRegs(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) noexcept {
  a += b;
  d = std::rotl(d ^ a, 16);
  c += d;
  b = std::rotl(b ^ c, 12);
  a += b;
  d = std::rotl(d ^ a, 8);
  c += d;
  b = std::rotl(b ^ c, 7);
}

inline void ChaCha20Core(std::array<uint32_t, 16>& outWords, const std::array<uint32_t, 16>& init) noexcept {
  uint32_t s0 = init[0];
  uint32_t s1 = init[1];
  uint32_t s2 = init[2];
  uint32_t s3 = init[3];
  uint32_t s4 = init[4];
  uint32_t s5 = init[5];
  uint32_t s6 = init[6];
  uint32_t s7 = init[7];
  uint32_t s8 = init[8];
  uint32_t s9 = init[9];
  uint32_t s10 = init[10];
  uint32_t s11 = init[11];
  uint32_t s12 = init[12];
  uint32_t s13 = init[13];
  uint32_t s14 = init[14];
  uint32_t s15 = init[15];

  for (int round = 0; round < 10; ++round) {
    QrRegs(s0, s4, s8, s12);
    QrRegs(s1, s5, s9, s13);
    QrRegs(s2, s6, s10, s14);
    QrRegs(s3, s7, s11, s15);
    QrRegs(s0, s5, s10, s15);
    QrRegs(s1, s6, s11, s12);
    QrRegs(s2, s7, s8, s13);
    QrRegs(s3, s4, s9, s14);
  }

  outWords[0] = s0 + init[0];
  outWords[1] = s1 + init[1];
  outWords[2] = s2 + init[2];
  outWords[3] = s3 + init[3];
  outWords[4] = s4 + init[4];
  outWords[5] = s5 + init[5];
  outWords[6] = s6 + init[6];
  outWords[7] = s7 + init[7];
  outWords[8] = s8 + init[8];
  outWords[9] = s9 + init[9];
  outWords[10] = s10 + init[10];
  outWords[11] = s11 + init[11];
  outWords[12] = s12 + init[12];
  outWords[13] = s13 + init[13];
  outWords[14] = s14 + init[14];
  outWords[15] = s15 + init[15];
}

[[nodiscard]] inline auto InitChaCha20State(std::span<const uint8_t, kChaCha20KeySize> key, uint32_t counter,
                                            std::span<const uint8_t, kChaCha20NonceSize> nonce) noexcept
    -> std::array<uint32_t, 16> {
  const uint8_t* kp = key.data();
  const uint8_t* np = nonce.data();
  return {
      0x61707865U,
      0x3320646eU,
      0x79622d32U,
      0x6b206574U,
      ReadU32LE(kp + 0U),
      ReadU32LE(kp + 4U),
      ReadU32LE(kp + 8U),
      ReadU32LE(kp + 12U),
      ReadU32LE(kp + 16U),
      ReadU32LE(kp + 20U),
      ReadU32LE(kp + 24U),
      ReadU32LE(kp + 28U),
      counter,
      ReadU32LE(np + 0U),
      ReadU32LE(np + 4U),
      ReadU32LE(np + 8U),
  };
}

// Streaming 5-limb radix-2^26 Poly1305 authenticator (portable pure 64-bit integer arithmetic).
class Poly1305State final {
public:
  explicit Poly1305State(std::span<const uint8_t, kPoly1305KeySize> oneTimeKey) noexcept
      : _Pad0(ReadU32LE(oneTimeKey.subspan(16U, 4U))), _Pad1(ReadU32LE(oneTimeKey.subspan(20U, 4U))),
        _Pad2(ReadU32LE(oneTimeKey.subspan(24U, 4U))), _Pad3(ReadU32LE(oneTimeKey.subspan(28U, 4U))) {
    std::array<uint8_t, 16> clampedR{};
    std::ranges::copy(oneTimeKey.first(16U), clampedR.begin());
    clampedR[3] &= 15U;
    clampedR[7] &= 15U;
    clampedR[11] &= 15U;
    clampedR[15] &= 15U;
    clampedR[4] &= 252U;
    clampedR[8] &= 252U;
    clampedR[12] &= 252U;

    const uint32_t word0 = ReadU32LE(std::span<const uint8_t>(clampedR).subspan(0U, 4U));
    const uint32_t word1 = ReadU32LE(std::span<const uint8_t>(clampedR).subspan(4U, 4U));
    const uint32_t word2 = ReadU32LE(std::span<const uint8_t>(clampedR).subspan(8U, 4U));
    const uint32_t word3 = ReadU32LE(std::span<const uint8_t>(clampedR).subspan(12U, 4U));

    _R0 = word0 & 0x3ffffffU;
    _R1 = ((word0 >> 26U) | (word1 << 6U)) & 0x3ffff03U;
    _R2 = ((word1 >> 20U) | (word2 << 12U)) & 0x3ffc0ffU;
    _R3 = ((word2 >> 14U) | (word3 << 18U)) & 0x3f03fffU;
    _R4 = (word3 >> 8U) & 0x00fffffU;
  }

  void Update(std::span<const uint8_t> data) noexcept {
    std::size_t pos = 0;
    if (_BufLen > 0U) {
      const std::size_t take = std::min<std::size_t>(16U - _BufLen, data.size());
      std::ranges::copy(data.first(take), std::span<uint8_t>(_Buf).subspan(_BufLen).begin());
      _BufLen += take;
      pos += take;
      if (_BufLen == 16U) {
        ProcessBlock(_Buf, 1U << 24U);
        _BufLen = 0;
      }
    }
    while (pos + 16U <= data.size()) {
      ProcessBlock(data.subspan(pos, 16U), 1U << 24U);
      pos += 16U;
    }
    if (pos < data.size()) {
      const auto tail = data.subspan(pos);
      std::ranges::copy(tail, _Buf.begin());
      _BufLen = tail.size();
    }
  }

  void PadTo16() noexcept {
    if (_BufLen == 0U) {
      return;
    }
    static constexpr std::array<uint8_t, 16> kZeros{};
    Update(std::span<const uint8_t>(kZeros).first(16U - _BufLen));
  }

  [[nodiscard]] auto Finalize() noexcept -> std::array<uint8_t, kPoly1305TagSize> {
    if (_BufLen > 0U) {
      _Buf[_BufLen++] = 1U;
      while (_BufLen < 16U) {
        _Buf[_BufLen++] = 0U;
      }
      ProcessBlock(_Buf, 0U);
      _BufLen = 0;
    }

    uint32_t carry = _H1 >> 26U;
    _H1 &= 0x3ffffffU;
    _H2 += carry;
    carry = _H2 >> 26U;
    _H2 &= 0x3ffffffU;
    _H3 += carry;
    carry = _H3 >> 26U;
    _H3 &= 0x3ffffffU;
    _H4 += carry;
    carry = _H4 >> 26U;
    _H4 &= 0x3ffffffU;
    _H0 += carry * 5U;
    carry = _H0 >> 26U;
    _H0 &= 0x3ffffffU;
    _H1 += carry;

    // Compute g = h + 5 - 2^130
    uint32_t sub0 = _H0 + 5U;
    carry = sub0 >> 26U;
    sub0 &= 0x3ffffffU;
    uint32_t sub1 = _H1 + carry;
    carry = sub1 >> 26U;
    sub1 &= 0x3ffffffU;
    uint32_t sub2 = _H2 + carry;
    carry = sub2 >> 26U;
    sub2 &= 0x3ffffffU;
    uint32_t sub3 = _H3 + carry;
    carry = sub3 >> 26U;
    sub3 &= 0x3ffffffU;
    uint32_t sub4 = _H4 + carry - (1U << 26U);

    // Select h if sub4 underflowed (top bit 1), else select g (top bit 0)
    uint32_t mask = (sub4 >> 31U) - 1U;
    sub0 &= mask;
    sub1 &= mask;
    sub2 &= mask;
    sub3 &= mask;
    sub4 &= mask;
    mask = ~mask;
    _H0 = (_H0 & mask) | sub0;
    _H1 = (_H1 & mask) | sub1;
    _H2 = (_H2 & mask) | sub2;
    _H3 = (_H3 & mask) | sub3;
    _H4 = (_H4 & mask) | sub4;

    // Pack 5 x 26-bit limbs back into 4 x 32-bit words and add s modulo 2^128
    const uint64_t acc0 = static_cast<uint64_t>(_H0 | (_H1 << 26U)) + static_cast<uint64_t>(_Pad0);
    const uint64_t acc1 =
        static_cast<uint64_t>((_H1 >> 6U) | (_H2 << 20U)) + static_cast<uint64_t>(_Pad1) + (acc0 >> 32U);
    const uint64_t acc2 =
        static_cast<uint64_t>((_H2 >> 12U) | (_H3 << 14U)) + static_cast<uint64_t>(_Pad2) + (acc1 >> 32U);
    const uint64_t acc3 =
        static_cast<uint64_t>((_H3 >> 18U) | (_H4 << 8U)) + static_cast<uint64_t>(_Pad3) + (acc2 >> 32U);

    std::array<uint8_t, kPoly1305TagSize> tag{};
    WriteU32LE(std::span<uint8_t>(tag).subspan(0U, 4U), static_cast<uint32_t>(acc0 & 0xFFFFFFFFULL));
    WriteU32LE(std::span<uint8_t>(tag).subspan(4U, 4U), static_cast<uint32_t>(acc1 & 0xFFFFFFFFULL));
    WriteU32LE(std::span<uint8_t>(tag).subspan(8U, 4U), static_cast<uint32_t>(acc2 & 0xFFFFFFFFULL));
    WriteU32LE(std::span<uint8_t>(tag).subspan(12U, 4U), static_cast<uint32_t>(acc3 & 0xFFFFFFFFULL));
    return tag;
  }

private:
  void ProcessBlock(std::span<const uint8_t> blk, uint32_t hiBit) noexcept {
    const uint32_t mul1 = _R1 * 5U;
    const uint32_t mul2 = _R2 * 5U;
    const uint32_t mul3 = _R3 * 5U;
    const uint32_t mul4 = _R4 * 5U;

    const uint8_t* bp = blk.data();
    const uint32_t blk0 = ReadU32LE(bp + 0U);
    const uint32_t blk1 = ReadU32LE(bp + 4U);
    const uint32_t blk2 = ReadU32LE(bp + 8U);
    const uint32_t blk3 = ReadU32LE(bp + 12U);

    _H0 += blk0 & 0x3ffffffU;
    _H1 += ((blk0 >> 26U) | (blk1 << 6U)) & 0x3ffffffU;
    _H2 += ((blk1 >> 20U) | (blk2 << 12U)) & 0x3ffffffU;
    _H3 += ((blk2 >> 14U) | (blk3 << 18U)) & 0x3ffffffU;
    _H4 += (blk3 >> 8U) | hiBit;

    const uint64_t prod0 = (static_cast<uint64_t>(_H0) * _R0) + (static_cast<uint64_t>(_H1) * mul4) +
                           (static_cast<uint64_t>(_H2) * mul3) + (static_cast<uint64_t>(_H3) * mul2) +
                           (static_cast<uint64_t>(_H4) * mul1);
    uint64_t prod1 = (static_cast<uint64_t>(_H0) * _R1) + (static_cast<uint64_t>(_H1) * _R0) +
                     (static_cast<uint64_t>(_H2) * mul4) + (static_cast<uint64_t>(_H3) * mul3) +
                     (static_cast<uint64_t>(_H4) * mul2);
    uint64_t prod2 = (static_cast<uint64_t>(_H0) * _R2) + (static_cast<uint64_t>(_H1) * _R1) +
                     (static_cast<uint64_t>(_H2) * _R0) + (static_cast<uint64_t>(_H3) * mul4) +
                     (static_cast<uint64_t>(_H4) * mul3);
    uint64_t prod3 = (static_cast<uint64_t>(_H0) * _R3) + (static_cast<uint64_t>(_H1) * _R2) +
                     (static_cast<uint64_t>(_H2) * _R1) + (static_cast<uint64_t>(_H3) * _R0) +
                     (static_cast<uint64_t>(_H4) * mul4);
    uint64_t prod4 = (static_cast<uint64_t>(_H0) * _R4) + (static_cast<uint64_t>(_H1) * _R3) +
                     (static_cast<uint64_t>(_H2) * _R2) + (static_cast<uint64_t>(_H3) * _R1) +
                     (static_cast<uint64_t>(_H4) * _R0);

    auto carry = static_cast<uint32_t>(prod0 >> 26U);
    _H0 = static_cast<uint32_t>(prod0) & 0x3ffffffU;
    prod1 += carry;
    carry = static_cast<uint32_t>(prod1 >> 26U);
    _H1 = static_cast<uint32_t>(prod1) & 0x3ffffffU;
    prod2 += carry;
    carry = static_cast<uint32_t>(prod2 >> 26U);
    _H2 = static_cast<uint32_t>(prod2) & 0x3ffffffU;
    prod3 += carry;
    carry = static_cast<uint32_t>(prod3 >> 26U);
    _H3 = static_cast<uint32_t>(prod3) & 0x3ffffffU;
    prod4 += carry;
    carry = static_cast<uint32_t>(prod4 >> 26U);
    _H4 = static_cast<uint32_t>(prod4) & 0x3ffffffU;
    _H0 += carry * 5U;
    carry = _H0 >> 26U;
    _H0 &= 0x3ffffffU;
    _H1 += carry;
  }

  uint32_t _R0 = 0;
  uint32_t _R1 = 0;
  uint32_t _R2 = 0;
  uint32_t _R3 = 0;
  uint32_t _R4 = 0;
  uint32_t _Pad0 = 0;
  uint32_t _Pad1 = 0;
  uint32_t _Pad2 = 0;
  uint32_t _Pad3 = 0;
  uint32_t _H0 = 0;
  uint32_t _H1 = 0;
  uint32_t _H2 = 0;
  uint32_t _H3 = 0;
  uint32_t _H4 = 0;
  std::array<uint8_t, 16> _Buf{};
  std::size_t _BufLen = 0;
};

[[nodiscard]] auto ComputeAeadTag(std::span<const uint8_t, kPoly1305KeySize> otk, std::span<const uint8_t> aad,
                                  std::span<const uint8_t> ciphertext) noexcept
    -> std::array<uint8_t, kPoly1305TagSize> {
  Poly1305State mac(otk);
  if (!aad.empty()) {
    mac.Update(aad);
    mac.PadTo16();
  }
  if (!ciphertext.empty()) {
    mac.Update(ciphertext);
    mac.PadTo16();
  }
  std::array<uint8_t, 16> lengths{};
  WriteU64LE(std::span<uint8_t>(lengths).subspan(0U, 8U), aad.size());
  WriteU64LE(std::span<uint8_t>(lengths).subspan(8U, 8U), ciphertext.size());
  mac.Update(lengths);
  return mac.Finalize();
}

} // namespace

auto ChaCha20Block(std::span<const uint8_t, kChaCha20KeySize> key, uint32_t counter,
                   std::span<const uint8_t, kChaCha20NonceSize> nonce) noexcept
    -> std::array<uint8_t, kChaCha20BlockSize> {
  const auto init = InitChaCha20State(key, counter, nonce);
  std::array<uint32_t, 16> words{};
  ChaCha20Core(words, init);

  std::array<uint8_t, kChaCha20BlockSize> out{};
  uint8_t* op = out.data();
  for (std::size_t idx = 0; idx < 16U; ++idx) {
    WriteU32LE(op + (idx * 4U), words[idx]);
  }
  return out;
}

void ChaCha20Xor(std::span<const uint8_t, kChaCha20KeySize> key, uint32_t initialCounter,
                 std::span<const uint8_t, kChaCha20NonceSize> nonce, std::span<const uint8_t> src,
                 std::span<uint8_t> dst) noexcept {
  auto init = InitChaCha20State(key, initialCounter, nonce);
  std::array<uint32_t, 16> words{};
  const uint8_t* srcPtr = src.data();
  uint8_t* dstPtr = dst.data();
  const std::size_t total = src.size();
  std::size_t pos = 0;
  while (pos + kChaCha20BlockSize <= total) {
    ChaCha20Core(words, init);
    ++init[12];
    const uint8_t* sp = srcPtr + pos;
    uint8_t* dp = dstPtr + pos;
    for (std::size_t idx = 0; idx < 16U; ++idx) {
      WriteU32LE(dp + (idx * 4U), ReadU32LE(sp + (idx * 4U)) ^ words[idx]);
    }
    pos += kChaCha20BlockSize;
  }
  if (pos < total) {
    ChaCha20Core(words, init);
    std::array<uint8_t, kChaCha20BlockSize> tailStream{};
    uint8_t* tp = tailStream.data();
    for (std::size_t idx = 0; idx < 16U; ++idx) {
      WriteU32LE(tp + (idx * 4U), words[idx]);
    }
    const std::size_t rem = total - pos;
    for (std::size_t idx = 0; idx < rem; ++idx) {
      dstPtr[pos + idx] = static_cast<uint8_t>(srcPtr[pos + idx] ^ tp[idx]);
    }
  }
}

auto Poly1305Mac(std::span<const uint8_t, kPoly1305KeySize> oneTimeKey, std::span<const uint8_t> message) noexcept
    -> std::array<uint8_t, kPoly1305TagSize> {
  Poly1305State mac(oneTimeKey);
  mac.Update(message);
  return mac.Finalize();
}

void ChaCha20Poly1305Seal(std::span<const uint8_t, kChaCha20KeySize> key,
                          std::span<const uint8_t, kChaCha20NonceSize> nonce, std::span<const uint8_t> aad,
                          std::span<const uint8_t> plaintext, std::span<uint8_t> ciphertextOut,
                          std::span<uint8_t, kPoly1305TagSize> tagOut) noexcept {
  auto block0 = ChaCha20Block(key, 0U, nonce);
  const auto otk = std::span<const uint8_t>(block0).first<kPoly1305KeySize>();
  if (!plaintext.empty()) {
    ChaCha20Xor(key, 1U, nonce, plaintext, ciphertextOut.first(plaintext.size()));
  }
  const auto tag = ComputeAeadTag(otk, aad, ciphertextOut.first(plaintext.size()));
  std::ranges::copy(tag, tagOut.begin());
  SecureZeroMemorySpan(block0);
}

auto ChaCha20Poly1305Open(std::span<const uint8_t, kChaCha20KeySize> key,
                          std::span<const uint8_t, kChaCha20NonceSize> nonce, std::span<const uint8_t> aad,
                          std::span<const uint8_t> ciphertext, std::span<const uint8_t, kPoly1305TagSize> expectedTag,
                          std::span<uint8_t> plaintextOut) noexcept -> bool {
  auto block0 = ChaCha20Block(key, 0U, nonce);
  const auto otk = std::span<const uint8_t>(block0).first<kPoly1305KeySize>();
  const auto computedTag = ComputeAeadTag(otk, aad, ciphertext);
  SecureZeroMemorySpan(block0);
  if (!ConstantTimeEqual(computedTag, expectedTag)) {
    return false;
  }
  if (!ciphertext.empty()) {
    ChaCha20Xor(key, 1U, nonce, ciphertext, plaintextOut.first(ciphertext.size()));
  }
  return true;
}

auto ComputeHeaderMask5(std::span<const uint8_t, kChaCha20KeySize> maskKey, uint64_t seqOrOffset64) noexcept
    -> std::array<uint8_t, 5> {
  std::array<uint8_t, kChaCha20NonceSize> nonce{};
  WriteU32LE(std::span<uint8_t>(nonce).subspan(0U, 4U), 0x4D41534BU); // "MASK"
  WriteU64BE(std::span<uint8_t>(nonce).subspan(4U, 8U), seqOrOffset64);
  const auto blk = ChaCha20Block(maskKey, 0U, nonce);
  return {blk[0], blk[1], blk[2], blk[3], blk[4]};
}

auto ComputeLengthMask16(std::span<const uint8_t, kChaCha20KeySize> maskKey, uint64_t seqOrOffset64) noexcept
    -> uint16_t {
  const auto mask5 = ComputeHeaderMask5(maskKey, seqOrOffset64);
  return static_cast<uint16_t>((static_cast<uint16_t>(mask5[0]) << 8U) | static_cast<uint16_t>(mask5[1]));
}

// ==================== TransportAeadSession ====================

void TransportAeadSession::InitChaCha20Poly1305(std::span<const uint8_t, kDirectionalMaterialBytes> material,
                                                bool obfuscateLength) noexcept {
  _Cipher = TransportCipher::kChaCha20Poly1305;
  _ObfuscateLength = obfuscateLength;
  std::ranges::copy(material.subspan(0U, kChaCha20KeySize), _Key.begin());
  std::ranges::copy(material.subspan(kChaCha20KeySize, kChaCha20NonceSize), _BaseIv.begin());
  std::ranges::copy(material.subspan(kChaCha20KeySize + kChaCha20NonceSize, kChaCha20KeySize), _LenMaskKey.begin());
}

void TransportAeadSession::Reset() noexcept {
  SecureZeroMemorySpan(_Key);
  SecureZeroMemorySpan(_BaseIv);
  SecureZeroMemorySpan(_LenMaskKey);
  _Cipher = TransportCipher::kNone;
  _ObfuscateLength = false;
}

auto TransportAeadSession::MakeNonce(uint64_t seqOrOffset64) const noexcept -> std::array<uint8_t, kChaCha20NonceSize> {
  std::array<uint8_t, kChaCha20NonceSize> nonce = _BaseIv;
  std::array<uint8_t, 8> seqBe{};
  WriteU64BE(seqBe, seqOrOffset64);
  for (std::size_t idx = 0; idx < 8U; ++idx) {
    nonce.at(4U + idx) ^= seqBe.at(idx);
  }
  return nonce;
}

void TransportAeadSession::MaskTcpPoolHeader(uint64_t recordSeq64, std::span<uint8_t, 5> headerInOut) const noexcept {
  if (_Cipher == TransportCipher::kNone || !_ObfuscateLength) {
    return;
  }
  const auto mask = ComputeHeaderMask5(_LenMaskKey, recordSeq64);
  for (std::size_t idx = 0; idx < 5U; ++idx) {
    headerInOut[idx] = static_cast<uint8_t>(headerInOut[idx] ^ mask.at(idx));
  }
}

auto TransportAeadSession::SealTcpPoolBody(uint64_t recordSeq64, std::span<const uint8_t> plainBody,
                                           std::span<uint8_t> dstOut) const noexcept -> std::size_t {
  const std::size_t wireLen = plainBody.size() + TagOverhead();
  if (dstOut.size() < wireLen) {
    return 0U;
  }
  if (_Cipher == TransportCipher::kNone) {
    if (!plainBody.empty()) {
      std::ranges::copy(plainBody, dstOut.begin());
    }
    return plainBody.size();
  }

  const auto nonce = MakeNonce(recordSeq64);
  std::array<uint8_t, 10> aad{};
  WriteU16BE(std::span<uint8_t>(aad).subspan(0U, 2U), static_cast<uint16_t>(wireLen));
  WriteU64BE(std::span<uint8_t>(aad).subspan(2U, 8U), recordSeq64);

  auto tagSpan = dstOut.subspan(plainBody.size(), kPoly1305TagSize).first<kPoly1305TagSize>();
  ChaCha20Poly1305Seal(_Key, nonce, aad, plainBody, dstOut.first(plainBody.size()), tagSpan);
  return wireLen;
}

auto TransportAeadSession::OpenTcpPoolBody(uint64_t recordSeq64, std::span<const uint8_t> wireBody,
                                           std::span<uint8_t> plainOut, std::size_t& plainLenOut) const noexcept
    -> bool {
  const std::size_t tagLen = TagOverhead();
  if (wireBody.size() < tagLen + 1U) {
    return false;
  }
  const std::size_t plainLen = wireBody.size() - tagLen;
  if (plainOut.size() < plainLen) {
    return false;
  }
  if (_Cipher == TransportCipher::kNone) {
    std::ranges::copy(wireBody, plainOut.begin());
    plainLenOut = plainLen;
    return true;
  }

  const auto nonce = MakeNonce(recordSeq64);
  std::array<uint8_t, 10> aad{};
  WriteU16BE(std::span<uint8_t>(aad).subspan(0U, 2U), static_cast<uint16_t>(wireBody.size()));
  WriteU64BE(std::span<uint8_t>(aad).subspan(2U, 8U), recordSeq64);

  const auto cipherPart = wireBody.first(plainLen);
  const auto tagPart = wireBody.subspan(plainLen, kPoly1305TagSize).first<kPoly1305TagSize>();
  if (!ChaCha20Poly1305Open(_Key, nonce, aad, cipherPart, tagPart, plainOut.first(plainLen))) {
    return false;
  }
  plainLenOut = plainLen;
  return true;
}

auto TransportAeadSession::SealFakeTcpFrame(uint64_t relSeq64, uint8_t frameType, std::span<const uint8_t> inner,
                                            std::span<uint8_t> dstOut) const noexcept -> std::size_t {
  const std::size_t plainLen = 1U + inner.size();
  const std::size_t tagLen = TagOverhead();
  const std::size_t wireTotal = 2U + plainLen + tagLen;
  if (plainLen > 2048U || dstOut.size() < wireTotal) {
    return 0U;
  }

  const auto plainLen16 = static_cast<uint16_t>(plainLen);
  const uint16_t obfLen16 = (_Cipher != TransportCipher::kNone && _ObfuscateLength)
                                ? static_cast<uint16_t>(plainLen16 ^ ComputeLengthMask16(_LenMaskKey, relSeq64))
                                : plainLen16;
  WriteU16BE(dstOut.first(2U), obfLen16);

  if (_Cipher == TransportCipher::kNone) {
    dstOut[2] = frameType;
    if (!inner.empty()) {
      std::ranges::copy(inner, dstOut.subspan(3U).begin());
    }
    return wireTotal;
  }

  const auto nonce = MakeNonce(relSeq64);
  std::array<uint8_t, 10> aad{};
  WriteU16BE(std::span<uint8_t>(aad).subspan(0U, 2U), plainLen16);
  WriteU64BE(std::span<uint8_t>(aad).subspan(2U, 8U), relSeq64);

  auto cipherOut = dstOut.subspan(2U, plainLen);
  cipherOut[0] = frameType;
  if (!inner.empty()) {
    std::memcpy(cipherOut.data() + 1U, inner.data(), inner.size());
  }
  auto tagOut = dstOut.subspan(2U + plainLen, kPoly1305TagSize).first<kPoly1305TagSize>();
  ChaCha20Poly1305Seal(_Key, nonce, aad, cipherOut, cipherOut, tagOut);
  return wireTotal;
}

auto TransportAeadSession::OpenFakeTcpFrame(uint64_t relSeq64, std::span<const uint8_t> wireAvail,
                                            uint8_t& frameTypeOut, std::span<uint8_t> plainInnerOut,
                                            std::size_t& innerLenOut, std::size_t& wireConsumedOut) const noexcept
    -> bool {
  const std::size_t tagLen = TagOverhead();
  if (wireAvail.size() < 2U + 1U + tagLen) {
    return false;
  }

  const uint16_t obfLen16 = ReadU16BE(wireAvail.first(2U));
  const uint16_t plainLen16 = (_Cipher != TransportCipher::kNone && _ObfuscateLength)
                                  ? static_cast<uint16_t>(obfLen16 ^ ComputeLengthMask16(_LenMaskKey, relSeq64))
                                  : obfLen16;
  if (plainLen16 < 1U || plainLen16 > 2048U) {
    return false;
  }
  const std::size_t wireTotal = 2U + static_cast<std::size_t>(plainLen16) + tagLen;
  if (wireTotal > wireAvail.size() || plainInnerOut.size() < static_cast<std::size_t>(plainLen16) - 1U) {
    return false;
  }

  if (_Cipher == TransportCipher::kNone) {
    const uint8_t rawType = wireAvail[2];
    if (rawType != 1U && rawType != 2U && rawType != 3U) {
      return false;
    }
    frameTypeOut = rawType;
    innerLenOut = static_cast<std::size_t>(plainLen16) - 1U;
    if (innerLenOut > 0U) {
      std::ranges::copy(wireAvail.subspan(3U, innerLenOut), plainInnerOut.begin());
    }
    wireConsumedOut = wireTotal;
    return true;
  }

  const auto nonce = MakeNonce(relSeq64);
  std::array<uint8_t, 10> aad{};
  WriteU16BE(std::span<uint8_t>(aad).subspan(0U, 2U), plainLen16);
  WriteU64BE(std::span<uint8_t>(aad).subspan(2U, 8U), relSeq64);

  const auto cipherSpan = wireAvail.subspan(2U, plainLen16);
  const auto tagSpan = wireAvail.subspan(2U + plainLen16, kPoly1305TagSize).first<kPoly1305TagSize>();
  auto block0 = ChaCha20Block(_Key, 0U, nonce);
  const auto otk = std::span<const uint8_t>(block0).first<kPoly1305KeySize>();
  const auto computedTag = ComputeAeadTag(otk, aad, cipherSpan);
  SecureZeroMemorySpan(block0);
  if (!ConstantTimeEqual(computedTag, tagSpan)) {
    return false;
  }

  const auto block1 = ChaCha20Block(_Key, 1U, nonce);
  frameTypeOut = static_cast<uint8_t>(cipherSpan[0] ^ block1[0]);
  innerLenOut = static_cast<std::size_t>(plainLen16) - 1U;
  const std::size_t firstCopy = std::min<std::size_t>(kChaCha20BlockSize - 1U, innerLenOut);
  for (std::size_t idx = 0; idx < firstCopy; ++idx) {
    plainInnerOut[idx] = static_cast<uint8_t>(cipherSpan[1U + idx] ^ block1[1U + idx]);
  }
  if (plainLen16 > kChaCha20BlockSize) {
    ChaCha20Xor(_Key, 2U, nonce, cipherSpan.subspan(kChaCha20BlockSize),
                plainInnerOut.subspan(kChaCha20BlockSize - 1U, plainLen16 - kChaCha20BlockSize));
  }
  wireConsumedOut = wireTotal;
  return true;
}

} // namespace gh
