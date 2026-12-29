#include "RS256.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <utility>
#include <vector>

namespace gh {

namespace {

struct GfTables {
  std::array<uint8_t, 512> Exp{};
  std::array<uint8_t, 256> Log{};
  std::array<uint8_t, 256> Inv{};
  std::array<std::array<uint8_t, 256>, 256> Mul{};
};

auto MakeGfTables() -> GfTables {
  GfTables tables{};
  uint16_t cur = 1;
  for (std::size_t idx = 0; idx < 255; ++idx) {
    tables.Exp.at(idx) = static_cast<uint8_t>(cur);
    tables.Log.at(cur) = static_cast<uint8_t>(idx);
    cur = static_cast<uint16_t>(cur << 1U);
    if ((cur & 0x100U) != 0U) {
      cur = static_cast<uint16_t>(cur ^ 0x11DU);
    }
  }
  for (std::size_t idx = 255; idx < 512; ++idx) {
    tables.Exp.at(idx) = tables.Exp.at(idx - 255);
  }
  tables.Inv.at(0) = 0;
  for (std::size_t idx = 1; idx < 256; ++idx) {
    tables.Inv.at(idx) = tables.Exp.at(255U - static_cast<std::size_t>(tables.Log.at(idx)));
  }
  for (std::size_t lhs = 0; lhs < 256; ++lhs) {
    for (std::size_t rhs = 0; rhs < 256; ++rhs) {
      if (lhs == 0 || rhs == 0) {
        tables.Mul.at(lhs).at(rhs) = 0;
      } else {
        const std::size_t sum =
            static_cast<std::size_t>(tables.Log.at(lhs)) + static_cast<std::size_t>(tables.Log.at(rhs));
        tables.Mul.at(lhs).at(rhs) = tables.Exp.at(sum);
      }
    }
  }
  return tables;
}

auto GetGfTables() -> const GfTables& {
  static const GfTables kTables = MakeGfTables();
  return kTables;
}

void ScaleAssignRow(std::span<uint8_t> dst, std::span<const uint8_t> src, uint8_t coeff) {
  const std::size_t len = dst.size();
  if (coeff == 0U) {
    std::ranges::fill(dst, uint8_t{0U});
    return;
  }
  if (coeff == 1U) {
    if (len > 0U) {
      std::memcpy(dst.data(), src.data(), len);
    }
    return;
  }
  const auto* __restrict mulRow = GetGfTables().Mul[coeff].data();
  uint8_t* __restrict dstPtr = dst.data();
  const uint8_t* __restrict srcPtr = src.data();
  std::size_t pos = 0;
  for (; pos + 8 <= len; pos += 8) {
    dstPtr[pos] = mulRow[srcPtr[pos]];
    dstPtr[pos + 1] = mulRow[srcPtr[pos + 1]];
    dstPtr[pos + 2] = mulRow[srcPtr[pos + 2]];
    dstPtr[pos + 3] = mulRow[srcPtr[pos + 3]];
    dstPtr[pos + 4] = mulRow[srcPtr[pos + 4]];
    dstPtr[pos + 5] = mulRow[srcPtr[pos + 5]];
    dstPtr[pos + 6] = mulRow[srcPtr[pos + 6]];
    dstPtr[pos + 7] = mulRow[srcPtr[pos + 7]];
  }
  for (; pos < len; ++pos) {
    dstPtr[pos] = mulRow[srcPtr[pos]];
  }
}

void ScaleXorRow(std::span<uint8_t> dst, std::span<const uint8_t> src, uint8_t coeff) {
  if (coeff == 0U) {
    return;
  }
  const std::size_t len = dst.size();
  uint8_t* __restrict dstPtr = dst.data();
  const uint8_t* __restrict srcPtr = src.data();
  std::size_t pos = 0;
  if (coeff == 1U) {
    for (; pos + 8 <= len; pos += 8) {
      uint64_t dstWord = 0;
      uint64_t srcWord = 0;
      std::memcpy(&dstWord, dstPtr + pos, sizeof(dstWord));
      std::memcpy(&srcWord, srcPtr + pos, sizeof(srcWord));
      dstWord ^= srcWord;
      std::memcpy(dstPtr + pos, &dstWord, sizeof(dstWord));
    }
    for (; pos < len; ++pos) {
      dstPtr[pos] ^= srcPtr[pos];
    }
    return;
  }
  const auto* __restrict mulRow = GetGfTables().Mul[coeff].data();
  for (; pos + 8 <= len; pos += 8) {
    dstPtr[pos] ^= mulRow[srcPtr[pos]];
    dstPtr[pos + 1] ^= mulRow[srcPtr[pos + 1]];
    dstPtr[pos + 2] ^= mulRow[srcPtr[pos + 2]];
    dstPtr[pos + 3] ^= mulRow[srcPtr[pos + 3]];
    dstPtr[pos + 4] ^= mulRow[srcPtr[pos + 4]];
    dstPtr[pos + 5] ^= mulRow[srcPtr[pos + 5]];
    dstPtr[pos + 6] ^= mulRow[srcPtr[pos + 6]];
    dstPtr[pos + 7] ^= mulRow[srcPtr[pos + 7]];
  }
  for (; pos < len; ++pos) {
    dstPtr[pos] ^= mulRow[srcPtr[pos]];
  }
}

// Gaussian elimination on augmented [mat | inv] over GF(256).
[[nodiscard]] auto InvertMatrix(std::vector<std::vector<uint8_t>>& mat, std::vector<std::vector<uint8_t>>& inv)
    -> bool {
  const std::size_t dim = mat.size();
  for (std::size_t col = 0; col < dim; ++col) {
    std::size_t pivot = dim;
    for (std::size_t row = col; row < dim; ++row) {
      if (mat[row][col] != 0U) {
        pivot = row;
        break;
      }
    }
    if (pivot == dim) {
      return false;
    }
    if (pivot != col) {
      std::swap(mat[pivot], mat[col]);
      std::swap(inv[pivot], inv[col]);
    }
    const uint8_t invPivot = GetGfTables().Inv.at(mat[col][col]);
    const auto& pivotMul = GetGfTables().Mul.at(invPivot);
    for (std::size_t idx = col; idx < dim; ++idx) {
      mat[col][idx] = pivotMul.at(mat[col][idx]);
    }
    for (std::size_t idx = 0; idx < dim; ++idx) {
      inv[col][idx] = pivotMul.at(inv[col][idx]);
    }
    for (std::size_t row = 0; row < dim; ++row) {
      if (row == col || mat[row][col] == 0U) {
        continue;
      }
      const auto& facMul = GetGfTables().Mul.at(mat[row][col]);
      for (std::size_t idx = col; idx < dim; ++idx) {
        mat[row][idx] = static_cast<uint8_t>(mat[row][idx] ^ facMul.at(mat[col][idx]));
      }
      for (std::size_t idx = 0; idx < dim; ++idx) {
        inv[row][idx] = static_cast<uint8_t>(inv[row][idx] ^ facMul.at(inv[col][idx]));
      }
    }
  }
  return true;
}

} // namespace

auto RS256::Mul(uint8_t lhs, uint8_t rhs) -> uint8_t { return GetGfTables().Mul.at(lhs).at(rhs); }

auto RS256::RepairRow(uint32_t srcCount, uint32_t repairIdx) -> std::vector<uint8_t> {
  std::vector<uint8_t> row(srcCount, 0);
  if (srcCount == 0U || srcCount + repairIdx >= 256U) {
    return row;
  }
  const auto xPoint = static_cast<uint8_t>(srcCount + repairIdx);
  for (uint32_t col = 0; col < srcCount; ++col) {
    row[col] = GetGfTables().Inv.at(static_cast<uint8_t>(xPoint ^ static_cast<uint8_t>(col)));
  }
  return row;
}

auto RS256::BuildCoeffs(uint32_t srcCount, uint32_t repairCount) -> std::vector<uint8_t> {
  std::vector<uint8_t> coeffs;
  coeffs.reserve(static_cast<std::size_t>(repairCount) * srcCount);
  for (uint32_t repIdx = 0; repIdx < repairCount; ++repIdx) {
    auto row = RepairRow(srcCount, repIdx);
    coeffs.insert(coeffs.end(), row.begin(), row.end());
  }
  return coeffs;
}

void RS256::EncodeRepair(const std::vector<std::vector<uint8_t>>& srcShards, uint32_t symSize,
                         std::span<const uint8_t> coeffs, std::vector<std::vector<uint8_t>>& outRepairs) {
  const auto srcCount = static_cast<uint32_t>(srcShards.size());
  if (srcCount == 0U) {
    outRepairs.clear();
    return;
  }
  const auto repairCount = static_cast<uint32_t>(coeffs.size() / srcCount);
  outRepairs.resize(repairCount);
  for (uint32_t repIdx = 0; repIdx < repairCount; ++repIdx) {
    auto& outRow = outRepairs[repIdx];
    outRow.assign(symSize, 0);
    const auto coeffRow = coeffs.subspan(static_cast<std::size_t>(repIdx) * srcCount, srcCount);
    std::size_t firstCol = srcCount;
    for (std::size_t col = 0; col < srcCount; ++col) {
      if (coeffRow[col] != 0U && srcShards[col].size() >= symSize) {
        firstCol = col;
        break;
      }
    }
    if (firstCol >= srcCount) {
      continue;
    }
    ScaleAssignRow(outRow, std::span<const uint8_t>(srcShards[firstCol]).first(symSize), coeffRow[firstCol]);
    for (std::size_t col = firstCol + 1; col < srcCount; ++col) {
      if (coeffRow[col] != 0U && srcShards[col].size() >= symSize) {
        ScaleXorRow(outRow, std::span<const uint8_t>(srcShards[col]).first(symSize), coeffRow[col]);
      }
    }
  }
}

auto RS256::Decode(const std::vector<std::vector<uint8_t>>& knownShards, uint32_t symSize,
                   const std::vector<std::vector<uint8_t>>& knownRows, std::vector<std::vector<uint8_t>>& outSrcShards)
    -> bool {
  const std::size_t dim = knownShards.size();
  if (dim == 0U || knownRows.size() != dim) {
    return false;
  }
  std::vector<std::vector<uint8_t>> mat(dim, std::vector<uint8_t>(dim, 0));
  for (std::size_t row = 0; row < dim; ++row) {
    if (knownRows[row].size() != dim || knownShards[row].size() < symSize) {
      return false;
    }
    std::ranges::copy(knownRows[row], mat[row].begin());
  }
  std::vector<std::vector<uint8_t>> inv(dim, std::vector<uint8_t>(dim, 0));
  for (std::size_t idx = 0; idx < dim; ++idx) {
    inv[idx][idx] = 1U;
  }
  if (!InvertMatrix(mat, inv)) {
    return false;
  }
  outSrcShards.assign(dim, std::vector<uint8_t>(symSize, 0));
  for (std::size_t outIdx = 0; outIdx < dim; ++outIdx) {
    std::size_t firstRow = dim;
    for (std::size_t row = 0; row < dim; ++row) {
      if (inv[outIdx][row] != 0U) {
        firstRow = row;
        break;
      }
    }
    if (firstRow >= dim) {
      continue;
    }
    ScaleAssignRow(outSrcShards[outIdx], std::span<const uint8_t>(knownShards[firstRow]).first(symSize),
                   inv[outIdx][firstRow]);
    for (std::size_t row = firstRow + 1; row < dim; ++row) {
      if (inv[outIdx][row] != 0U) {
        ScaleXorRow(outSrcShards[outIdx], std::span<const uint8_t>(knownShards[row]).first(symSize), inv[outIdx][row]);
      }
    }
  }
  return true;
}

} // namespace gh
