#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace gh {

// GF(256) Cauchy systematic Reed-Solomon over primitive polynomial 0x11D.
//
// Strictly Maximum Distance Separable (MDS) for all srcCount + repairCount <= 256:
// - Systematic: the first srcCount shards are raw source payloads sent with zero batch latency.
// - Repair shards are Cauchy GF(256) linear combinations:
//     repair_j[pos] = SUM_i C[j][i] * src_i[pos], where C[j][i] = inv((srcCount + j) ^ i).
//   Every square submatrix of [I | C^T] over GF(256) is guaranteed non-singular, so ANY srcCount
//   received shards out of (srcCount + repairCount) always decode without singular-matrix failure.
class RS256 final {
public:
  RS256() = delete;

  // Multiplies two elements in GF(256) (polynomial 0x11D).
  [[nodiscard]] static auto Mul(uint8_t lhs, uint8_t rhs) -> uint8_t;

  // Cauchy coefficient row for repair index repairIdx of a srcCount-source batch:
  // C[repairIdx][col] = inv((srcCount + repairIdx) ^ col) for col in [0, srcCount).
  [[nodiscard]] static auto RepairRow(uint32_t srcCount, uint32_t repairIdx) -> std::vector<uint8_t>;

  // Row-major Cauchy coefficient matrix for repair indices [0, repairCount) (repairCount * srcCount bytes).
  [[nodiscard]] static auto BuildCoeffs(uint32_t srcCount, uint32_t repairCount) -> std::vector<uint8_t>;

  // Generates repairCount repair shards from srcCount source shards (each symSize bytes).
  // coeffs must contain repairCount * srcCount bytes produced by BuildCoeffs(srcCount, repairCount).
  static void EncodeRepair(const std::vector<std::vector<uint8_t>>& srcShards, uint32_t symSize,
                           std::span<const uint8_t> coeffs, std::vector<std::vector<uint8_t>>& outRepairs);

  // Recovers all srcCount source shards from any srcCount linearly independent known shards.
  // knownRows[idx] is the coefficient row of knownShards[idx]:
  // - source shard srcIdx -> unit vector e_{srcIdx} (srcCount bytes, 1 at srcIdx)
  // - repair shard repIdx -> RepairRow(srcCount, repIdx)
  [[nodiscard]] static auto Decode(const std::vector<std::vector<uint8_t>>& knownShards, uint32_t symSize,
                                   const std::vector<std::vector<uint8_t>>& knownRows,
                                   std::vector<std::vector<uint8_t>>& outSrcShards) -> bool;
};

} // namespace gh
