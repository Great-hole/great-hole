#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>

#include <gsl/pointers>

namespace gh {

enum class OverheadAlgo : uint8_t {
  kStatic = 0,
  kEwmaStatic = 1,
  kEwmaDynamic = 2,
  kPi = 3,
  kMimd = 4,
  kQuantile = 5,
  kBurstAware = 6,
  kGradient = 7,
};

// Base interface for adaptive FEC redundancy controllers.
// Receives raw pre-recovery wire loss samples in [0, 1] via Update() and computes
// recommended overhead plus an effective loss estimate for finite-block RS repair sizing.
class AdaptiveOverhead {
public:
  AdaptiveOverhead() = default;
  virtual ~AdaptiveOverhead() = default;
  AdaptiveOverhead(const AdaptiveOverhead&) = default;
  auto operator=(const AdaptiveOverhead&) -> AdaptiveOverhead& = default;
  AdaptiveOverhead(AdaptiveOverhead&&) = default;
  auto operator=(AdaptiveOverhead&&) -> AdaptiveOverhead& = default;

  virtual void Update(float lossSample) = 0;
  [[nodiscard]] virtual auto GetOverhead() const -> float = 0;
  [[nodiscard]] virtual auto GetEffectiveLoss() const -> float { return 0.0F; }
  virtual void Reset() = 0;
  [[nodiscard]] virtual auto Name() const -> std::string = 0;

  [[nodiscard]] static auto Create(uint8_t algo, float initialOverhead, float maxOverhead, float safety = 0.01F,
                                   float alpha = 0.1F) -> gsl::not_null<std::shared_ptr<AdaptiveOverhead>>;

  // Exact finite-block-length Binomial tail + Gilbert burst-variance RS repair count.
  // Finds smallest repairCount in [ceil(srcCount * minOh), min(255 - srcCount, ceil(srcCount * maxOh))]
  // satisfying P(Bin(srcCount + repairCount, effLoss) > repairCount) <= targetBatchFail and covering
  // Markov burst variance inflation (capped at B <= 2.5).
  [[nodiscard]] static auto ComputeFiniteBlockRepairs(uint32_t srcCount, float effLoss, float burstLen, float minOh,
                                                      float maxOh, float targetBatchFail, bool& outHitMax) -> uint32_t;

  [[nodiscard]] static auto ComputeFiniteBlockRepairs(uint32_t srcCount, float effLoss, float burstLen, float minOh,
                                                      float maxOh, float targetBatchFail = 0.005F) -> uint32_t {
    bool ignoredHitMax = false;
    return ComputeFiniteBlockRepairs(srcCount, effLoss, burstLen, minOh, maxOh, targetBatchFail, ignoredHitMax);
  }
};

class AlgoStatic final : public AdaptiveOverhead {
public:
  explicit AlgoStatic(float overhead) : _Overhead(overhead) {}
  void Update(float /*lossSample*/) override {}
  [[nodiscard]] auto GetOverhead() const -> float override { return _Overhead; }
  [[nodiscard]] auto GetEffectiveLoss() const -> float override { return 0.0F; }
  void Reset() override {}
  [[nodiscard]] auto Name() const -> std::string override { return "Static"; }

private:
  float _Overhead;
};

class AlgoEwmaStatic final : public AdaptiveOverhead {
public:
  AlgoEwmaStatic(float initialOverhead, float maxOverhead, float alpha, float safety);
  void Update(float lossSample) override;
  [[nodiscard]] auto GetOverhead() const -> float override;
  [[nodiscard]] auto GetEffectiveLoss() const -> float override { return _EwmaLoss; }
  void Reset() override;
  [[nodiscard]] auto Name() const -> std::string override { return "EWMA+StaticSafety"; }

private:
  float _MaxOverhead;
  float _Alpha;
  float _Safety;
  float _EwmaLoss = 0.0F;
  bool _Initialized = false;
  uint32_t _SampleCount = 0;
};

class AlgoEwmaDynamic final : public AdaptiveOverhead {
public:
  AlgoEwmaDynamic(float initialOverhead, float maxOverhead, float alpha, float beta, float safetyBase, float gamma);
  void Update(float lossSample) override;
  [[nodiscard]] auto GetOverhead() const -> float override;
  [[nodiscard]] auto GetEffectiveLoss() const -> float override;
  void Reset() override;
  [[nodiscard]] auto Name() const -> std::string override { return "EWMA+DynamicSafety"; }

private:
  float _MaxOverhead;
  float _Alpha;
  float _Beta;
  float _SafetyBase;
  float _Gamma;
  float _EwmaLoss = 0.0F;
  float _Variance = 0.0F;
  bool _Initialized = false;
};

class AlgoPi final : public AdaptiveOverhead {
public:
  AlgoPi(float initialOverhead, float maxOverhead, float gainP, float gainI, float targetLoss, float integralMax);
  void Update(float lossSample) override;
  [[nodiscard]] auto GetOverhead() const -> float override { return _Overhead; }
  [[nodiscard]] auto GetEffectiveLoss() const -> float override { return _LastLoss; }
  void Reset() override;
  [[nodiscard]] auto Name() const -> std::string override { return "PI"; }

private:
  float _MaxOverhead;
  float _InitialOverhead;
  float _GainP;
  float _GainI;
  float _TargetLoss;
  float _IntegralMax;
  float _Integral = 0.0F;
  float _Overhead;
  float _LastLoss = 0.0F;
};

class AlgoMimd final : public AdaptiveOverhead {
public:
  AlgoMimd(float initialOverhead, float maxOverhead, float minOverhead, float lambdaUp, float lambdaDown,
           uint32_t stableCount);
  void Update(float lossSample) override;
  [[nodiscard]] auto GetOverhead() const -> float override { return _Overhead; }
  [[nodiscard]] auto GetEffectiveLoss() const -> float override { return _LastLoss; }
  void Reset() override;
  [[nodiscard]] auto Name() const -> std::string override { return "MIMD"; }

private:
  float _MaxOverhead;
  float _InitialOverhead;
  float _MinOverhead;
  float _LambdaUp;
  float _LambdaDown;
  uint32_t _StableCount;
  float _Overhead;
  uint32_t _SuccessStreak = 0;
  float _LastLoss = 0.0F;
};

class AlgoQuantile final : public AdaptiveOverhead {
public:
  AlgoQuantile(float initialOverhead, float maxOverhead, std::size_t windowSize, int percentile, float safety);
  void Update(float lossSample) override;
  [[nodiscard]] auto GetOverhead() const -> float override;
  [[nodiscard]] auto GetEffectiveLoss() const -> float override { return ComputePercentile(); }
  void Reset() override;
  [[nodiscard]] auto Name() const -> std::string override { return "Quantile"; }

private:
  [[nodiscard]] auto ComputePercentile() const -> float;

  float _MaxOverhead;
  std::size_t _WindowSize;
  int _Percentile;
  float _Safety;
  std::deque<float> _Window;
};

class AlgoBurstAware final : public AdaptiveOverhead {
public:
  AlgoBurstAware(float initialOverhead, float maxOverhead, float alphaSlow, float alphaFast, float burstThreshold,
                 float safety);
  void Update(float lossSample) override;
  [[nodiscard]] auto GetOverhead() const -> float override;
  [[nodiscard]] auto GetEffectiveLoss() const -> float override { return std::max(_BgEwma, _BurstEwma); }
  void Reset() override;
  [[nodiscard]] auto Name() const -> std::string override { return "BurstAware"; }

private:
  float _MaxOverhead;
  float _InitialOverhead;
  float _AlphaSlow;
  float _AlphaFast;
  float _BurstThreshold;
  float _Safety;
  float _BgEwma = 0.0F;
  float _BurstEwma = 0.0F;
  bool _InBurst = false;
  bool _Initialized = false;
};

class AlgoGradient final : public AdaptiveOverhead {
public:
  AlgoGradient(float initialOverhead, float maxOverhead, float delta, uint32_t evalInterval);
  void Update(float lossSample) override;
  [[nodiscard]] auto GetOverhead() const -> float override { return _Overhead; }
  [[nodiscard]] auto GetEffectiveLoss() const -> float override { return _LastLoss; }
  void Reset() override;
  [[nodiscard]] auto Name() const -> std::string override { return "Gradient"; }

private:
  float _MaxOverhead;
  float _InitialOverhead;
  float _Delta;
  uint32_t _EvalInterval;
  float _Overhead;
  float _BestOverhead;
  float _BestThroughput = 0.0F;
  float _LastLoss = 0.0F;
  uint32_t _Tick = 0;
  int _Direction = 1;
};

} // namespace gh
