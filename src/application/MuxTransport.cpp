#include "MuxTransport.hpp"

#include <algorithm>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "ChaCha20Poly1305.hpp" // IWYU pragma: keep
#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointFakeTcp.hpp"
#include "EndpointTcpPool.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "Resolver.hpp"
#include "ServiceBase.hpp"
#include "TransportAuth.hpp"
#include "Utils/Overload.hpp"

namespace gh {

namespace {

constexpr std::string_view kUdpDynMuxSubkeyInfo = "GH-UDPDYNMUX-PSK16-v1";

auto NormalizeUdpDynMuxPsk(std::span<const uint8_t> psk) -> std::optional<UdpDynMux::PskType> {
  if (psk.size() < UdpDynMux::kPskSize || psk.size() > kMaxTransportPskSize) {
    return std::nullopt;
  }
  UdpDynMux::PskType out{};
  if (psk.size() == UdpDynMux::kPskSize) {
    std::ranges::copy(psk, out.begin());
    return out;
  }
  HkdfSha256(psk, {}, kUdpDynMuxSubkeyInfo, out);
  return out;
}

} // namespace

auto MuxTransport::QueryEndpointRoundTripTimeMs(const std::shared_ptr<Endpoint>& channel) -> int64_t {
  if (!channel) {
    return 0;
  }
  if (const auto udpCh = std::dynamic_pointer_cast<UdpDynMux::Channel>(channel)) {
    return udpCh->GetRoundTripTime().count();
  }
  if (const auto tcpCh = std::dynamic_pointer_cast<TcpPool::Channel>(channel)) {
    const auto snap = tcpCh->GetStatsSnapshot();
    if (snap.MinRttUs == 0U) {
      return 0;
    }
    constexpr uint64_t kHalfMsInUs = 500ULL;
    constexpr uint64_t kUsPerMs = 1000ULL;
    return static_cast<int64_t>((snap.MinRttUs + kHalfMsInUs) / kUsPerMs);
  }
  if (const auto fakeCh = std::dynamic_pointer_cast<FakeTcp::Channel>(channel)) {
    return static_cast<int64_t>(fakeCh->GetStatsSnapshot().SrttMs);
  }
  return 0;
}

// ==================== UdpDynMuxMuxTransport ====================

UdpDynMuxMuxTransport::UdpDynMuxMuxTransport(std::shared_ptr<UdpDynMux> udpDynMux) : _UdpDynMux(std::move(udpDynMux)) {
  if (!_UdpDynMux) {
    throw std::invalid_argument("UdpDynMuxMuxTransport: udpDynMux must not be null");
  }
}

auto UdpDynMuxMuxTransport::GetName() const -> std::string { return _UdpDynMux->GetName(); }

auto UdpDynMuxMuxTransport::GetResolveFor() -> ResolveFor& { return _UdpDynMux->GetResolveFor(); }

auto UdpDynMuxMuxTransport::GetLocalPort() const -> std::optional<uint16_t> {
  try {
    const auto port = _UdpDynMux->LocalEndpoint().port();
    if (port == 0U) {
      return std::nullopt;
    }
    return port;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

void UdpDynMuxMuxTransport::SetChannelNotification(UdpDynMux::ChannelNotification& notification) {
  _UdpDynMux->SetChannelNotification(notification);
}

auto UdpDynMuxMuxTransport::Start() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_UdpDynMux->GetState() == ServiceBase::State::kRunning) {
    co_return ErrorCode{};
  }
  co_return co_await _UdpDynMux->Start();
}

auto UdpDynMuxMuxTransport::Stop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_UdpDynMux->GetState() != ServiceBase::State::kRunning) {
    co_return ErrorCode{};
  }
  co_return co_await _UdpDynMux->Stop();
}

auto UdpDynMuxMuxTransport::CreateMuxChannel(std::span<const uint8_t> psk, UdpDynMux::ChannelNotificationTarget& target,
                                             std::shared_ptr<ResolverEndpoint> resolver)
    -> Omni::Fiber::Coroutine<std::shared_ptr<Endpoint>> {
  const auto normalized = NormalizeUdpDynMuxPsk(psk);
  if (!normalized.has_value()) {
    co_return nullptr;
  }
  if (resolver) {
    co_return co_await _UdpDynMux->CreateChannel(*normalized, target, std::move(resolver));
  }
  co_return co_await _UdpDynMux->CreateChannel(*normalized, target);
}

auto UdpDynMuxMuxTransport::RemoveMuxChannel(std::shared_ptr<Endpoint> channel) -> Omni::Fiber::Coroutine<void> {
  if (auto udpCh = std::dynamic_pointer_cast<UdpDynMux::Channel>(std::move(channel))) {
    co_await _UdpDynMux->RemoveChannel(std::move(udpCh));
  }
}

auto UdpDynMuxMuxTransport::ShouldBypassConnection(const ConnectionTracker::ConnectionKey& key) const -> bool {
  const auto localPort = GetLocalPort();
  if (!localPort.has_value()) {
    return false;
  }
  return std::visit(
      Overload{
          [&](const ConnectionTracker::Ip4UdpKey& udpKey) -> bool { return udpKey.LocalPort == *localPort; },
          [&](const ConnectionTracker::Ip6UdpKey& udpKey) -> bool { return udpKey.LocalPort == *localPort; },
          [](const auto&) -> bool { return false; },
      },
      key);
}

// ==================== TcpPoolMuxTransport ====================

TcpPoolMuxTransport::TcpPoolMuxTransport(std::shared_ptr<TcpPool> tcpPool, TcpPoolChannelConfig channelConfig)
    : _TcpPool(std::move(tcpPool)), _ChannelConfig(channelConfig) {
  if (!_TcpPool) {
    throw std::invalid_argument("TcpPoolMuxTransport: tcpPool must not be null");
  }
}

auto TcpPoolMuxTransport::GetName() const -> std::string { return _TcpPool->GetName(); }

auto TcpPoolMuxTransport::GetResolveFor() -> ResolveFor& { return _TcpPool->GetResolveFor(); }

auto TcpPoolMuxTransport::GetLocalPort() const -> std::optional<uint16_t> { return _TcpPool->LocalBoundPort(); }

void TcpPoolMuxTransport::SetChannelNotification(UdpDynMux::ChannelNotification& notification) {
  _TcpPool->SetChannelNotification(notification);
}

auto TcpPoolMuxTransport::Start() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_TcpPool->GetState() == ServiceBase::State::kRunning) {
    co_return ErrorCode{};
  }
  co_return co_await _TcpPool->Start();
}

auto TcpPoolMuxTransport::Stop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_TcpPool->GetState() != ServiceBase::State::kRunning) {
    co_return ErrorCode{};
  }
  co_return co_await _TcpPool->Stop();
}

auto TcpPoolMuxTransport::CreateMuxChannel(std::span<const uint8_t> psk, UdpDynMux::ChannelNotificationTarget& target,
                                           std::shared_ptr<ResolverEndpoint> resolver)
    -> Omni::Fiber::Coroutine<std::shared_ptr<Endpoint>> {
  if (psk.size() < kMinTransportPskSize || psk.size() > kMaxTransportPskSize) {
    co_return nullptr;
  }
  std::vector<uint8_t> pskVec(psk.begin(), psk.end());
  try {
    co_return co_await _TcpPool->CreateChannel(std::move(pskVec), std::move(resolver), _ChannelConfig, &target);
  } catch (const std::exception&) {
    co_return nullptr;
  }
}

auto TcpPoolMuxTransport::RemoveMuxChannel(std::shared_ptr<Endpoint> channel) -> Omni::Fiber::Coroutine<void> {
  if (auto tcpCh = std::dynamic_pointer_cast<TcpPool::Channel>(std::move(channel))) {
    co_await _TcpPool->RemoveChannel(std::move(tcpCh));
  }
}

auto TcpPoolMuxTransport::ShouldBypassConnection(const ConnectionTracker::ConnectionKey& key) const -> bool {
  return std::visit(
      Overload{
          [&](const ConnectionTracker::Ip4TcpKey& tcpKey) -> bool {
            return _TcpPool->MatchesOuterTcpFlow(tcpKey.RemoteAddress, tcpKey.LocalPort, tcpKey.RemotePort);
          },
          [&](const ConnectionTracker::Ip6TcpKey& tcpKey) -> bool {
            return _TcpPool->MatchesOuterTcpFlow(tcpKey.RemoteAddress, tcpKey.LocalPort, tcpKey.RemotePort);
          },
          [](const auto&) -> bool { return false; },
      },
      key);
}

// ==================== FakeTcpMuxTransport ====================

FakeTcpMuxTransport::FakeTcpMuxTransport(std::shared_ptr<FakeTcp> fakeTcp, FakeTcpChannelConfig channelConfig,
                                         std::shared_ptr<Endpoint> ownedCarrier)
    : _FakeTcp(std::move(fakeTcp)), _ChannelConfig(channelConfig), _OwnedCarrier(std::move(ownedCarrier)) {
  if (!_FakeTcp) {
    throw std::invalid_argument("FakeTcpMuxTransport: fakeTcp must not be null");
  }
}

auto FakeTcpMuxTransport::GetName() const -> std::string { return _FakeTcp->GetName(); }

auto FakeTcpMuxTransport::GetResolveFor() -> ResolveFor& { return _FakeTcp->GetResolveFor(); }

auto FakeTcpMuxTransport::GetLocalPort() const -> std::optional<uint16_t> { return _FakeTcp->LocalBoundPort(); }

void FakeTcpMuxTransport::SetChannelNotification(UdpDynMux::ChannelNotification& notification) {
  _FakeTcp->SetChannelNotification(notification);
}

auto FakeTcpMuxTransport::Start() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_OwnedCarrier && _OwnedCarrier->GetState() != ServiceBase::State::kRunning) {
    const auto carrierErr = co_await _OwnedCarrier->Start();
    if (carrierErr) {
      co_return carrierErr;
    }
    _CarrierStartedByTransport = true;
  }
  if (_FakeTcp->GetState() == ServiceBase::State::kRunning) {
    co_return ErrorCode{};
  }
  const auto err = co_await _FakeTcp->Start();
  if (err && _OwnedCarrier && _CarrierStartedByTransport) {
    _CarrierStartedByTransport = false;
    (void)co_await _OwnedCarrier->Stop();
  }
  co_return err;
}

auto FakeTcpMuxTransport::Stop() -> Omni::Fiber::Coroutine<ErrorCode> {
  ErrorCode firstErr;
  if (_FakeTcp->GetState() == ServiceBase::State::kRunning) {
    firstErr = co_await _FakeTcp->Stop();
  }
  if (_OwnedCarrier && _CarrierStartedByTransport) {
    _CarrierStartedByTransport = false;
    const auto carrierErr = co_await _OwnedCarrier->Stop();
    if (!firstErr && carrierErr) {
      firstErr = carrierErr;
    }
  }
  co_return firstErr;
}

auto FakeTcpMuxTransport::CreateMuxChannel(std::span<const uint8_t> psk, UdpDynMux::ChannelNotificationTarget& target,
                                           std::shared_ptr<ResolverEndpoint> resolver)
    -> Omni::Fiber::Coroutine<std::shared_ptr<Endpoint>> {
  if (psk.size() < kMinTransportPskSize || psk.size() > kMaxTransportPskSize) {
    co_return nullptr;
  }
  std::vector<uint8_t> pskVec(psk.begin(), psk.end());
  try {
    co_return co_await _FakeTcp->CreateChannel(std::move(pskVec), std::move(resolver), _ChannelConfig, &target);
  } catch (const std::exception&) {
    co_return nullptr;
  }
}

auto FakeTcpMuxTransport::RemoveMuxChannel(std::shared_ptr<Endpoint> channel) -> Omni::Fiber::Coroutine<void> {
  if (auto fakeCh = std::dynamic_pointer_cast<FakeTcp::Channel>(std::move(channel))) {
    co_await _FakeTcp->RemoveChannel(std::move(fakeCh));
  }
}

auto FakeTcpMuxTransport::ShouldBypassConnection(const ConnectionTracker::ConnectionKey& key) const -> bool {
  return std::visit(
      Overload{
          [&](const ConnectionTracker::Ip4TcpKey& tcpKey) -> bool {
            return _FakeTcp->MatchesOuterTcpFlow(tcpKey.RemoteAddress, tcpKey.LocalPort, tcpKey.RemotePort);
          },
          [&](const ConnectionTracker::Ip6TcpKey& tcpKey) -> bool {
            return _FakeTcp->MatchesOuterTcpFlow(tcpKey.RemoteAddress, tcpKey.LocalPort, tcpKey.RemotePort);
          },
          [](const auto&) -> bool { return false; },
      },
      key);
}

} // namespace gh
