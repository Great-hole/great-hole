#include "LossSimulator.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <memory>
#include <numbers>
#include <random>
#include <utility>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "FecProtocol.hpp"
#include "Packet.hpp"

namespace gh {

namespace {

[[nodiscard]] auto ResolveSeed(uint32_t seed) -> uint32_t {
  if (seed != 0U) {
    return seed;
  }
  return std::random_device{}();
}

} // namespace

auto LossPattern::Create(uint8_t pattern, float rate, float rate2, uint32_t burstOrPeriod, uint32_t seed)
    -> std::unique_ptr<LossPattern> {
  switch (pattern) {
  case static_cast<uint8_t>(LossModel::kDisabled):
    return std::make_unique<PatternDisabled>();
  case static_cast<uint8_t>(LossModel::kBernoulli):
    return std::make_unique<PatternBernoulli>(rate, seed);
  case static_cast<uint8_t>(LossModel::kGilbert):
    return std::make_unique<PatternGilbert>(rate, burstOrPeriod, seed);
  case static_cast<uint8_t>(LossModel::kGilbertElliott):
    return std::make_unique<PatternGilbertElliott>(rate, rate2, burstOrPeriod, seed);
  case static_cast<uint8_t>(LossModel::kSinusoidal):
    return std::make_unique<PatternSinusoidal>(rate, rate2, burstOrPeriod, seed);
  case static_cast<uint8_t>(LossModel::kStep):
    return std::make_unique<PatternStep>(rate, rate2, burstOrPeriod, seed);
  case static_cast<uint8_t>(LossModel::kCongestionWave):
    return std::make_unique<PatternCongestionWave>(rate, rate2, burstOrPeriod, seed);
  default:
    return std::make_unique<PatternDisabled>();
  }
}

PatternBernoulli::PatternBernoulli(float prob, uint32_t seed)
    : _Prob(std::clamp(prob, 0.0F, 1.0F)), _Rng(ResolveSeed(seed)) {}

auto PatternBernoulli::ShouldDrop(uint64_t /*packetSeq*/, double /*elapsedSeconds*/) -> bool {
  return _Dist(_Rng) < _Prob;
}

PatternGilbert::PatternGilbert(float targetRate, uint32_t targetBurstLen, uint32_t seed)
    : _SteadyRate(std::clamp(targetRate, 0.0F, 1.0F)), _Rng(ResolveSeed(seed)) {
  const uint32_t burstLen = std::max(targetBurstLen, 1U);
  const float exitProb = 1.0F / static_cast<float>(burstLen);
  if (_SteadyRate >= 0.999F) {
    _ProbBadToGood = 0.0F;
    _ProbGoodToBad = 1.0F;
  } else if (_SteadyRate <= 0.001F) {
    _ProbBadToGood = 1.0F;
    _ProbGoodToBad = 0.0F;
  } else {
    _ProbBadToGood = std::clamp(exitProb, 0.0F, 1.0F);
    _ProbGoodToBad = std::clamp(exitProb * _SteadyRate / (1.0F - _SteadyRate), 0.0F, 1.0F);
  }
}

auto PatternGilbert::ShouldDrop(uint64_t /*packetSeq*/, double /*elapsedSeconds*/) -> bool {
  const float sample = _Dist(_Rng);
  if (_InBad) {
    if (sample < _ProbBadToGood) {
      _InBad = false;
    }
  } else {
    if (sample < _ProbGoodToBad) {
      _InBad = true;
    }
  }
  return _InBad;
}

PatternGilbertElliott::PatternGilbertElliott(float targetRate, float bgLoss, uint32_t targetBurstLen, uint32_t seed)
    : _GoodLoss(std::clamp(bgLoss, 0.0F, 0.3F)), _SteadyRate(std::clamp(targetRate, 0.0F, 1.0F)),
      _Rng(ResolveSeed(seed)) {
  const uint32_t burstLen = std::max(targetBurstLen, 1U);
  const float exitProb = 1.0F / static_cast<float>(burstLen);
  if (_SteadyRate <= _GoodLoss + 0.001F) {
    _ProbBadToGood = 1.0F;
    _ProbGoodToBad = 0.0F;
    _BadLoss = _GoodLoss;
  } else {
    _BadLoss = 0.8F;
    const float piBad = std::clamp((_SteadyRate - _GoodLoss) / (_BadLoss - _GoodLoss), 0.0F, 1.0F);
    _ProbBadToGood = std::clamp(exitProb, 0.0F, 1.0F);
    if (piBad < 0.999F) {
      _ProbGoodToBad = std::clamp(exitProb * piBad / (1.0F - piBad), 0.0F, 1.0F);
    } else {
      _ProbGoodToBad = 1.0F;
    }
  }
}

auto PatternGilbertElliott::ShouldDrop(uint64_t /*packetSeq*/, double /*elapsedSeconds*/) -> bool {
  const float stateSample = _Dist(_Rng);
  if (_InBad) {
    if (stateSample < _ProbBadToGood) {
      _InBad = false;
    }
  } else {
    if (stateSample < _ProbGoodToBad) {
      _InBad = true;
    }
  }
  const float dropProb = _InBad ? _BadLoss : _GoodLoss;
  return _Dist(_Rng) < dropProb;
}

PatternSinusoidal::PatternSinusoidal(float peakRate, float troughRate, uint32_t periodSec, uint32_t seed)
    : _Baseline(std::clamp(troughRate, 0.0F, 1.0F)), _Amplitude(std::clamp(peakRate - troughRate, 0.0F, 1.0F)),
      _PeriodSec(periodSec > 0U ? periodSec : 60U), _CurrentRate(_Baseline), _Rng(ResolveSeed(seed)) {}

auto PatternSinusoidal::ShouldDrop(uint64_t /*packetSeq*/, double elapsedSeconds) -> bool {
  const double phase = 2.0 * std::numbers::pi * elapsedSeconds / static_cast<double>(_PeriodSec);
  _CurrentRate = std::max(0.0F, _Baseline + (_Amplitude * static_cast<float>(std::sin(phase))));
  return _Dist(_Rng) < _CurrentRate;
}

PatternStep::PatternStep(float afterRate, float beforeRate, uint32_t stepTimeSec, uint32_t seed)
    : _BeforeRate(std::clamp(beforeRate, 0.0F, 1.0F)), _AfterRate(std::clamp(afterRate, 0.0F, 1.0F)),
      _StepTimeSec(stepTimeSec > 0U ? stepTimeSec : 30U), _Rng(ResolveSeed(seed)) {}

auto PatternStep::ShouldDrop(uint64_t /*packetSeq*/, double elapsedSeconds) -> bool {
  const float rate = (elapsedSeconds >= static_cast<double>(_StepTimeSec)) ? _AfterRate : _BeforeRate;
  return _Dist(_Rng) < rate;
}

PatternCongestionWave::PatternCongestionWave(float peakRate, float baseRate, uint32_t periodSec, uint32_t seed)
    : _MinRate(std::clamp(baseRate, 0.0F, 1.0F)),
      _MaxRate(std::clamp(peakRate, std::clamp(baseRate, 0.0F, 1.0F), 1.0F)),
      _PeriodSec(periodSec > 0U ? periodSec : 120U), _CurrentRate(_MinRate), _Rng(ResolveSeed(seed)) {}

auto PatternCongestionWave::Triangle(double phase) -> double {
  double frac = std::fmod(phase, 1.0);
  if (frac < 0.0) {
    frac += 1.0;
  }
  return 2.0 * std::abs((2.0 * frac) - 1.0);
}

auto PatternCongestionWave::ShouldDrop(uint64_t /*packetSeq*/, double elapsedSeconds) -> bool {
  const double tri = Triangle(elapsedSeconds / static_cast<double>(_PeriodSec));
  _CurrentRate = _MinRate + (_MaxRate - _MinRate) * static_cast<float>(1.0 - tri);
  return _Dist(_Rng) < _CurrentRate;
}

FilterLossSimulator::FilterLossSimulator(const LossSimulatorConfig& cfg)
    : _Pattern(LossPattern::Create(cfg)), _DropFecControlFrames(cfg.DropFecControlFrames) {}

FilterLossSimulator::FilterLossSimulator(std::unique_ptr<LossPattern> pattern, bool dropFecControlFrames)
    : _Pattern(std::move(pattern)), _DropFecControlFrames(dropFecControlFrames) {}

auto FilterLossSimulator::Pipe(Packet& pkt, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  if (!_Pattern) {
    co_return ErrorCode{};
  }
  if (!_DropFecControlFrames) {
    if (const auto parsed = ParseFecFrame(pkt.Data()); parsed.has_value() && parsed->IsControl()) {
      co_return ErrorCode{};
    }
  }
  const uint64_t seq = _SeenPackets.fetch_add(1, std::memory_order_relaxed);
  const auto now = std::chrono::steady_clock::now();
  const double elapsed = std::chrono::duration<double>(now - _StartTime).count();
  if (_Pattern->ShouldDrop(seq, elapsed)) {
    _DroppedPackets.fetch_add(1, std::memory_order_relaxed);
    co_return Error(AppMinorErrorCategory::kPacketDropped);
  }
  co_return ErrorCode{};
}

} // namespace gh
