#include "AdaptiveOverhead.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace gh {

namespace {

[[nodiscard]] auto BinomialTailGt(uint32_t totalShards, double lossProb, uint32_t maxLosses) -> double {
  if (lossProb <= 0.0) {
    return 0.0;
  }
  if (lossProb >= 1.0) {
    return (maxLosses < totalShards) ? 1.0 : 0.0;
  }
  if (maxLosses >= totalShards) {
    return 0.0;
  }
  const double keepProb = 1.0 - lossProb;
  const double ratio = lossProb / keepProb;
  double term = std::pow(keepProb, static_cast<double>(totalShards));
  double cdf = term;
  for (uint32_t losses = 1; losses <= maxLosses; ++losses) {
    term *= static_cast<double>(totalShards - losses + 1U) / static_cast<double>(losses) * ratio;
    cdf += term;
    if (cdf >= 1.0) {
      return 0.0;
    }
  }
  return std::max(0.0, 1.0 - cdf);
}

} // namespace

auto AdaptiveOverhead::ComputeFiniteBlockRepairs(uint32_t srcCount, float effLoss, float burstLen, float minOh,
                                                 float maxOh, float targetBatchFail, bool& outHitMax) -> uint32_t {
  outHitMax = false;
  if (srcCount == 0U) {
    return 0U;
  }

  // Subtract 1e-5 before ceil to prevent IEEE-754 float overshoot (e.g. 20 * 0.60f = 12.00000048 -> 12).
  const uint32_t minRepairs =
      (minOh > 0.0F) ? static_cast<uint32_t>(std::ceil((static_cast<double>(srcCount) * minOh) - 1e-5)) : 0U;
  uint32_t maxRepairs =
      (maxOh > 0.0F) ? static_cast<uint32_t>(std::ceil((static_cast<double>(srcCount) * maxOh) - 1e-5)) : 0U;
  if (srcCount < 255U) {
    maxRepairs = std::min<uint32_t>(maxRepairs, 255U - srcCount);
  } else {
    maxRepairs = 0U;
  }
  const uint32_t floorRepairs = std::min(minRepairs, maxRepairs);
  if (maxRepairs == 0U) {
    return 0U;
  }

  const double lossProb = std::clamp(static_cast<double>(effLoss), 0.0, 0.95);
  if (lossProb <= 0.001) {
    return floorRepairs;
  }

  uint32_t repairs = std::max<uint32_t>(floorRepairs, 1U);
  while (repairs < maxRepairs &&
         BinomialTailGt(srcCount + repairs, lossProb, repairs) > static_cast<double>(targetBatchFail)) {
    ++repairs;
  }

  // Burst-aware variance inflation capped at B <= 2.5 to avoid self-amplifying congestion saturation.
  const double burstFactor = std::clamp(static_cast<double>(burstLen), 1.0, 2.5);
  if (burstFactor > 1.05) {
    constexpr double kBurstZ = 1.96;
    const uint32_t minBurstRepairs = (lossProb >= 0.02) ? static_cast<uint32_t>(std::ceil(burstFactor - 1e-5)) : 0U;
    while (repairs < maxRepairs) {
      const auto total = static_cast<double>(srcCount + repairs);
      const double mean = total * lossProb;
      const double stdBurst = std::sqrt(total * lossProb * (1.0 - lossProb) * burstFactor);
      auto need = static_cast<uint32_t>(std::ceil(mean + (kBurstZ * stdBurst) - 1e-5));
      need = std::max(need, minBurstRepairs);
      if (repairs >= need) {
        break;
      }
      ++repairs;
    }
  }

  if (repairs >= maxRepairs) {
    const bool binomStillHigh =
        BinomialTailGt(srcCount + maxRepairs, lossProb, maxRepairs) > static_cast<double>(targetBatchFail);
    bool burstStillHigh = false;
    if (burstFactor > 1.05) {
      const auto total = static_cast<double>(srcCount + maxRepairs);
      const double stdBurst = std::sqrt(total * lossProb * (1.0 - lossProb) * burstFactor);
      const auto need = static_cast<uint32_t>(std::ceil((total * lossProb) + (1.96 * stdBurst) - 1e-5));
      burstStillHigh = (need > maxRepairs);
    }
    outHitMax = binomStillHigh || burstStillHigh;
  }

  return std::min(repairs, maxRepairs);
}

auto AdaptiveOverhead::Create(uint8_t algo, float initialOverhead, float maxOverhead, float safety, float alpha)
    -> gsl::not_null<std::shared_ptr<AdaptiveOverhead>> {
  const float clampedAlpha = std::clamp(alpha, 0.02F, 0.8F);
  switch (algo) {
  case static_cast<uint8_t>(OverheadAlgo::kStatic):
    return std::make_shared<AlgoStatic>(initialOverhead);
  case static_cast<uint8_t>(OverheadAlgo::kEwmaStatic):
    return std::make_shared<AlgoEwmaStatic>(initialOverhead, maxOverhead, clampedAlpha, safety);
  case static_cast<uint8_t>(OverheadAlgo::kEwmaDynamic):
    return std::make_shared<AlgoEwmaDynamic>(initialOverhead, maxOverhead, clampedAlpha, 0.2F, safety * 0.6F, 2.0F);
  case static_cast<uint8_t>(OverheadAlgo::kPi):
    return std::make_shared<AlgoPi>(initialOverhead, maxOverhead, 2.0F, 0.5F, safety * 0.5F, maxOverhead);
  case static_cast<uint8_t>(OverheadAlgo::kMimd):
    return std::make_shared<AlgoMimd>(initialOverhead, maxOverhead, safety, 0.25F, 0.05F, 15U);
  case static_cast<uint8_t>(OverheadAlgo::kQuantile):
    return std::make_shared<AlgoQuantile>(initialOverhead, maxOverhead, 64U, 95, safety);
  case static_cast<uint8_t>(OverheadAlgo::kBurstAware): {
    const float alphaSlow = std::clamp(clampedAlpha * 0.8F, 0.05F, 0.10F);
    return std::make_shared<AlgoBurstAware>(initialOverhead, maxOverhead, alphaSlow, 0.55F, 0.03F, safety);
  }
  case static_cast<uint8_t>(OverheadAlgo::kGradient):
    return std::make_shared<AlgoGradient>(initialOverhead, maxOverhead, 0.02F, 20U);
  default:
    return std::make_shared<AlgoEwmaStatic>(initialOverhead, maxOverhead, clampedAlpha, safety);
  }
}

AlgoEwmaStatic::AlgoEwmaStatic(float initialOverhead, float maxOverhead, float alpha, float safety)
    : _MaxOverhead(maxOverhead), _Alpha(alpha), _Safety(safety) {
  const float impliedLoss = (initialOverhead - safety) / (1.0F + initialOverhead - safety);
  if (impliedLoss > 0.0F) {
    _EwmaLoss = impliedLoss;
    _Initialized = true;
  }
}

void AlgoEwmaStatic::Update(float lossSample) {
  const float sample = std::clamp(lossSample, 0.0F, 1.0F);
  if (!_Initialized) {
    _EwmaLoss = sample;
    _Initialized = true;
  } else {
    _EwmaLoss = _Alpha * sample + (1.0F - _Alpha) * _EwmaLoss;
  }
  ++_SampleCount;
}

auto AlgoEwmaStatic::GetOverhead() const -> float {
  if (_EwmaLoss >= 0.999F) {
    return _MaxOverhead;
  }
  const float overhead = (_EwmaLoss / (1.0F - _EwmaLoss)) + _Safety;
  return std::clamp(overhead, 0.0F, _MaxOverhead);
}

void AlgoEwmaStatic::Reset() {
  _EwmaLoss = 0.0F;
  _Initialized = false;
  _SampleCount = 0;
}

AlgoEwmaDynamic::AlgoEwmaDynamic(float initialOverhead, float maxOverhead, float alpha, float beta, float safetyBase,
                                 float gamma)
    : _MaxOverhead(maxOverhead), _Alpha(alpha), _Beta(beta), _SafetyBase(safetyBase), _Gamma(gamma) {
  const float impliedLoss = (initialOverhead - safetyBase) / (1.0F + initialOverhead - safetyBase);
  if (impliedLoss > 0.0F) {
    _EwmaLoss = impliedLoss;
    _Initialized = true;
  }
}

void AlgoEwmaDynamic::Update(float lossSample) {
  const float sample = std::clamp(lossSample, 0.0F, 1.0F);
  if (!_Initialized) {
    _EwmaLoss = sample;
    _Variance = 0.0F;
    _Initialized = true;
    return;
  }
  const float oldEwma = _EwmaLoss;
  _EwmaLoss = _Alpha * sample + (1.0F - _Alpha) * _EwmaLoss;
  const float deviation = sample - oldEwma;
  _Variance = _Beta * (deviation * deviation) + (1.0F - _Beta) * _Variance;
}

auto AlgoEwmaDynamic::GetEffectiveLoss() const -> float {
  return std::clamp(_EwmaLoss + (_Gamma * std::sqrt(_Variance)), 0.0F, 0.95F);
}

auto AlgoEwmaDynamic::GetOverhead() const -> float {
  if (_EwmaLoss >= 0.999F) {
    return _MaxOverhead;
  }
  const float dynamicSafety = _SafetyBase + (_Gamma * std::sqrt(_Variance));
  const float overhead = (_EwmaLoss / (1.0F - _EwmaLoss)) + dynamicSafety;
  return std::clamp(overhead, 0.0F, _MaxOverhead);
}

void AlgoEwmaDynamic::Reset() {
  _EwmaLoss = 0.0F;
  _Variance = 0.0F;
  _Initialized = false;
}

AlgoPi::AlgoPi(float initialOverhead, float maxOverhead, float gainP, float gainI, float targetLoss, float integralMax)
    : _MaxOverhead(maxOverhead), _InitialOverhead(initialOverhead), _GainP(gainP), _GainI(gainI),
      _TargetLoss(targetLoss), _IntegralMax(integralMax), _Overhead(initialOverhead) {}

void AlgoPi::Update(float lossSample) {
  const float sample = std::clamp(lossSample, 0.0F, 1.0F);
  _LastLoss = sample;
  const float err = sample - _TargetLoss;
  _Integral = std::clamp(_Integral + err, 0.0F, _IntegralMax);
  const float nextOh = _InitialOverhead + (_GainP * err) + (_GainI * _Integral);
  _Overhead = std::clamp(nextOh, _InitialOverhead, _MaxOverhead);
}

void AlgoPi::Reset() {
  _Integral = 0.0F;
  _Overhead = _InitialOverhead;
  _LastLoss = 0.0F;
}

AlgoMimd::AlgoMimd(float initialOverhead, float maxOverhead, float minOverhead, float lambdaUp, float lambdaDown,
                   uint32_t stableCount)
    : _MaxOverhead(maxOverhead), _InitialOverhead(initialOverhead), _MinOverhead(minOverhead), _LambdaUp(lambdaUp),
      _LambdaDown(lambdaDown), _StableCount(stableCount), _Overhead(initialOverhead) {}

void AlgoMimd::Update(float lossSample) {
  const float sample = std::clamp(lossSample, 0.0F, 1.0F);
  _LastLoss = sample;
  if (sample > 0.004F) {
    _Overhead = std::min(_Overhead * (1.0F + _LambdaUp), _MaxOverhead);
    _SuccessStreak = 0;
  } else {
    ++_SuccessStreak;
    if (_SuccessStreak >= _StableCount) {
      _Overhead = std::max(_Overhead * (1.0F - _LambdaDown), _MinOverhead);
    }
  }
}

void AlgoMimd::Reset() {
  _Overhead = _InitialOverhead;
  _SuccessStreak = 0;
  _LastLoss = 0.0F;
}

AlgoQuantile::AlgoQuantile(float initialOverhead, float maxOverhead, std::size_t windowSize, int percentile,
                           float safety)
    : _MaxOverhead(maxOverhead), _WindowSize(windowSize), _Percentile(percentile), _Safety(safety) {
  const float impliedLoss = (initialOverhead - safety) / (1.0F + initialOverhead - safety);
  if (impliedLoss > 0.0F) {
    for (std::size_t idx = 0; idx < _WindowSize; ++idx) {
      _Window.push_back(impliedLoss);
    }
  }
}

void AlgoQuantile::Update(float lossSample) {
  const float sample = std::clamp(lossSample, 0.0F, 1.0F);
  if (_Window.size() >= _WindowSize) {
    _Window.pop_front();
  }
  _Window.push_back(sample);
}

auto AlgoQuantile::ComputePercentile() const -> float {
  if (_Window.empty()) {
    return 0.0F;
  }
  std::vector<float> sorted(_Window.begin(), _Window.end());
  std::ranges::sort(sorted);
  const auto rawIdx =
      static_cast<std::size_t>(std::ceil(static_cast<float>(_Percentile) / 100.0F * static_cast<float>(sorted.size())));
  const std::size_t idx = (rawIdx == 0U) ? 0U : std::min(rawIdx - 1U, sorted.size() - 1U);
  return sorted[idx];
}

auto AlgoQuantile::GetOverhead() const -> float {
  const float pctLoss = ComputePercentile();
  if (pctLoss >= 0.999F) {
    return _MaxOverhead;
  }
  const float overhead = (pctLoss / (1.0F - pctLoss)) + _Safety;
  return std::clamp(overhead, 0.0F, _MaxOverhead);
}

void AlgoQuantile::Reset() { _Window.clear(); }

AlgoBurstAware::AlgoBurstAware(float initialOverhead, float maxOverhead, float alphaSlow, float alphaFast,
                               float burstThreshold, float safety)
    : _MaxOverhead(maxOverhead), _InitialOverhead(initialOverhead), _AlphaSlow(std::clamp(alphaSlow, 0.02F, 0.5F)),
      _AlphaFast(std::clamp(alphaFast, 0.1F, 0.95F)), _BurstThreshold(burstThreshold), _Safety(safety) {
  const float impliedLoss = (initialOverhead - safety) / (1.0F + initialOverhead - safety);
  if (impliedLoss > 0.0F) {
    _BgEwma = impliedLoss;
    _Initialized = true;
  }
}

void AlgoBurstAware::Update(float lossSample) {
  const float sample = std::clamp(lossSample, 0.0F, 1.0F);
  if (!_Initialized) {
    _BgEwma = sample;
    _BurstEwma = sample;
    _Initialized = true;
    return;
  }

  if (sample > _BurstEwma) {
    if (sample > _BgEwma + _BurstThreshold) {
      _BurstEwma = sample;
    } else {
      _BurstEwma = _AlphaFast * sample + (1.0F - _AlphaFast) * _BurstEwma;
    }
    _InBurst = true;
  } else {
    _InBurst = false;
    _BurstEwma = (1.0F - _AlphaSlow) * _BurstEwma + _AlphaSlow * sample;
  }

  const float alphaBg = (sample > _BgEwma) ? std::max(_AlphaSlow * 4.0F, 0.25F) : _AlphaSlow;
  _BgEwma = alphaBg * sample + (1.0F - alphaBg) * _BgEwma;
}

auto AlgoBurstAware::GetOverhead() const -> float {
  const float effLoss = std::max(_BgEwma, _BurstEwma);
  if (effLoss >= 0.999F) {
    return _MaxOverhead;
  }
  const float overhead = (effLoss / (1.0F - effLoss)) + _Safety;
  return std::clamp(overhead, 0.0F, _MaxOverhead);
}

void AlgoBurstAware::Reset() {
  const float impliedLoss = (_InitialOverhead - _Safety) / (1.0F + _InitialOverhead - _Safety);
  _BgEwma = (impliedLoss > 0.0F) ? impliedLoss : 0.0F;
  _BurstEwma = 0.0F;
  _InBurst = false;
  _Initialized = (impliedLoss > 0.0F);
}

AlgoGradient::AlgoGradient(float initialOverhead, float maxOverhead, float delta, uint32_t evalInterval)
    : _MaxOverhead(maxOverhead), _InitialOverhead(initialOverhead), _Delta(delta),
      _EvalInterval(std::max(evalInterval, 1U)), _Overhead(initialOverhead), _BestOverhead(initialOverhead) {}

void AlgoGradient::Update(float lossSample) {
  const float sample = std::clamp(lossSample, 0.0F, 1.0F);
  _LastLoss = sample;
  ++_Tick;
  if ((_Tick % _EvalInterval) != 0U) {
    return;
  }

  const float curThroughput = (1.0F - _Overhead) * (1.0F - sample);
  if (curThroughput > _BestThroughput) {
    _BestThroughput = curThroughput;
    _BestOverhead = _Overhead;
  }

  float candidate = _Overhead + (static_cast<float>(_Direction) * _Delta);
  if (candidate < 0.0F || candidate > _MaxOverhead) {
    _Direction = -_Direction;
    candidate = _Overhead + (static_cast<float>(_Direction) * _Delta);
  }
  _Overhead = std::clamp(candidate, 0.0F, _MaxOverhead);

  if ((_Tick % (10U * _EvalInterval)) == 0U && _BestThroughput > 0.0F) {
    _Overhead = _BestOverhead;
    _Direction = (_Direction > 0) ? -1 : 1;
  }
}

void AlgoGradient::Reset() {
  _Overhead = _InitialOverhead;
  _BestOverhead = _InitialOverhead;
  _BestThroughput = 0.0F;
  _LastLoss = 0.0F;
  _Tick = 0;
  _Direction = 1;
}

} // namespace gh
