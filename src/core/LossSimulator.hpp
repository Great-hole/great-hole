#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <random>
#include <string>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Filter.hpp"
#include "Packet.hpp"

namespace gh {

enum class LossModel : uint8_t {
  kDisabled = 0,
  kBernoulli = 1,
  kGilbert = 2,
  kGilbertElliott = 3,
  kSinusoidal = 4,
  kStep = 5,
  kCongestionWave = 6,
};

struct LossSimulatorConfig {
  uint8_t Pattern = 0;
  float Rate = 0.0F;
  float Rate2 = 0.0F;
  uint32_t BurstOrPeriod = 1;
  uint32_t Seed = 0; // 0 = random_device, non-zero = deterministic seed
  bool DropFecControlFrames = false;
};

class LossPattern {
public:
  LossPattern() = default;
  virtual ~LossPattern() = default;
  LossPattern(const LossPattern&) = default;
  auto operator=(const LossPattern&) -> LossPattern& = default;
  LossPattern(LossPattern&&) = default;
  auto operator=(LossPattern&&) -> LossPattern& = default;

  [[nodiscard]] virtual auto ShouldDrop(uint64_t packetSeq, double elapsedSeconds) -> bool = 0;
  [[nodiscard]] virtual auto CurrentRate() const -> float = 0;
  [[nodiscard]] virtual auto Name() const -> std::string = 0;

  [[nodiscard]] static auto Create(uint8_t pattern, float rate, float rate2, uint32_t burstOrPeriod, uint32_t seed = 0)
      -> std::unique_ptr<LossPattern>;
  [[nodiscard]] static auto Create(const LossSimulatorConfig& cfg) -> std::unique_ptr<LossPattern> {
    return Create(cfg.Pattern, cfg.Rate, cfg.Rate2, cfg.BurstOrPeriod, cfg.Seed);
  }
};

class PatternDisabled final : public LossPattern {
public:
  [[nodiscard]] auto ShouldDrop(uint64_t /*packetSeq*/, double /*elapsedSeconds*/) -> bool override { return false; }
  [[nodiscard]] auto CurrentRate() const -> float override { return 0.0F; }
  [[nodiscard]] auto Name() const -> std::string override { return "Disabled"; }
};

class PatternBernoulli final : public LossPattern {
public:
  explicit PatternBernoulli(float prob, uint32_t seed = 0);
  [[nodiscard]] auto ShouldDrop(uint64_t packetSeq, double elapsedSeconds) -> bool override;
  [[nodiscard]] auto CurrentRate() const -> float override { return _Prob; }
  [[nodiscard]] auto Name() const -> std::string override { return "Bernoulli"; }

private:
  float _Prob;
  std::mt19937 _Rng;
  std::uniform_real_distribution<float> _Dist{0.0F, 1.0F};
};

class PatternGilbert final : public LossPattern {
public:
  PatternGilbert(float targetRate, uint32_t targetBurstLen, uint32_t seed = 0);
  [[nodiscard]] auto ShouldDrop(uint64_t packetSeq, double elapsedSeconds) -> bool override;
  [[nodiscard]] auto CurrentRate() const -> float override { return _SteadyRate; }
  [[nodiscard]] auto Name() const -> std::string override { return "Gilbert"; }

private:
  bool _InBad = false;
  float _ProbGoodToBad = 0.0F;
  float _ProbBadToGood = 1.0F;
  float _SteadyRate = 0.0F;
  std::mt19937 _Rng;
  std::uniform_real_distribution<float> _Dist{0.0F, 1.0F};
};

class PatternGilbertElliott final : public LossPattern {
public:
  PatternGilbertElliott(float targetRate, float bgLoss, uint32_t targetBurstLen, uint32_t seed = 0);
  [[nodiscard]] auto ShouldDrop(uint64_t packetSeq, double elapsedSeconds) -> bool override;
  [[nodiscard]] auto CurrentRate() const -> float override { return _SteadyRate; }
  [[nodiscard]] auto Name() const -> std::string override { return "GilbertElliott"; }

private:
  bool _InBad = false;
  float _ProbGoodToBad = 0.0F;
  float _ProbBadToGood = 1.0F;
  float _GoodLoss = 0.0F;
  float _BadLoss = 0.0F;
  float _SteadyRate = 0.0F;
  std::mt19937 _Rng;
  std::uniform_real_distribution<float> _Dist{0.0F, 1.0F};
};

class PatternSinusoidal final : public LossPattern {
public:
  PatternSinusoidal(float peakRate, float troughRate, uint32_t periodSec, uint32_t seed = 0);
  [[nodiscard]] auto ShouldDrop(uint64_t packetSeq, double elapsedSeconds) -> bool override;
  [[nodiscard]] auto CurrentRate() const -> float override { return _CurrentRate; }
  [[nodiscard]] auto Name() const -> std::string override { return "Sinusoidal"; }

private:
  float _Baseline;
  float _Amplitude;
  uint32_t _PeriodSec;
  float _CurrentRate;
  std::mt19937 _Rng;
  std::uniform_real_distribution<float> _Dist{0.0F, 1.0F};
};

class PatternStep final : public LossPattern {
public:
  PatternStep(float afterRate, float beforeRate, uint32_t stepTimeSec, uint32_t seed = 0);
  [[nodiscard]] auto ShouldDrop(uint64_t packetSeq, double elapsedSeconds) -> bool override;
  [[nodiscard]] auto CurrentRate() const -> float override { return _AfterRate; }
  [[nodiscard]] auto Name() const -> std::string override { return "Step"; }

private:
  float _BeforeRate;
  float _AfterRate;
  uint32_t _StepTimeSec;
  std::mt19937 _Rng;
  std::uniform_real_distribution<float> _Dist{0.0F, 1.0F};
};

class PatternCongestionWave final : public LossPattern {
public:
  PatternCongestionWave(float peakRate, float baseRate, uint32_t periodSec, uint32_t seed = 0);
  [[nodiscard]] auto ShouldDrop(uint64_t packetSeq, double elapsedSeconds) -> bool override;
  [[nodiscard]] auto CurrentRate() const -> float override { return _CurrentRate; }
  [[nodiscard]] auto Name() const -> std::string override { return "CongestionWave"; }

private:
  [[nodiscard]] static auto Triangle(double phase) -> double;

  float _MinRate;
  float _MaxRate;
  uint32_t _PeriodSec;
  float _CurrentRate;
  std::mt19937 _Rng;
  std::uniform_real_distribution<float> _Dist{0.0F, 1.0F};
};

// Pipeline-composable packet loss simulator implementing gh::Filter.
// Drops packets cleanly by returning AppMinorErrorCategory::kPacketDropped.
class FilterLossSimulator final : public Filter {
public:
  explicit FilterLossSimulator(const LossSimulatorConfig& cfg);
  explicit FilterLossSimulator(std::unique_ptr<LossPattern> pattern, bool dropFecControlFrames = false);
  ~FilterLossSimulator() override = default;

  FilterLossSimulator(const FilterLossSimulator&) = delete;
  auto operator=(const FilterLossSimulator&) -> FilterLossSimulator& = delete;
  FilterLossSimulator(FilterLossSimulator&&) = delete;
  auto operator=(FilterLossSimulator&&) -> FilterLossSimulator& = delete;

  auto Pipe(Packet& pkt, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

  [[nodiscard]] auto GetSeenPackets() const -> uint64_t { return _SeenPackets.load(std::memory_order_relaxed); }
  [[nodiscard]] auto GetDroppedPackets() const -> uint64_t { return _DroppedPackets.load(std::memory_order_relaxed); }
  [[nodiscard]] auto GetPatternName() const -> std::string { return _Pattern ? _Pattern->Name() : "Disabled"; }

private:
  std::unique_ptr<LossPattern> _Pattern;
  bool _DropFecControlFrames = false;
  std::chrono::steady_clock::time_point _StartTime{std::chrono::steady_clock::now()};
  std::atomic<uint64_t> _SeenPackets{0};
  std::atomic<uint64_t> _DroppedPackets{0};
};

} // namespace gh
