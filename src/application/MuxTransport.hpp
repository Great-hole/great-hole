#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>

#include "ConnectionTracker.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointFakeTcp.hpp"
#include "EndpointTcpPool.hpp"
#include "EndpointUdpDynMux.hpp"
#include "ErrorCode.hpp"
#include "Resolver.hpp"

namespace gh {

// Unified multiplexed session transport abstraction for VpnServer and VpnClient.
// Bridges UdpDynMux (16-byte PSK UDP dynamic multiplexing), TcpPool (16..64-byte PSK
// multi-connection framed TCP pool), and FakeTcp (16..64-byte PSK user-space stateful
// TCP over an L3 carrier Endpoint) behind a uniform lifecycle, channel factory,
// self-loop bypass predicate, and RTT reporting contract.
class MuxTransport {
public:
  MuxTransport() = default;
  virtual ~MuxTransport() = default;

  MuxTransport(const MuxTransport&) = delete;
  auto operator=(const MuxTransport&) -> MuxTransport& = delete;
  MuxTransport(MuxTransport&&) = delete;
  auto operator=(MuxTransport&&) -> MuxTransport& = delete;

  [[nodiscard]] virtual auto GetName() const -> std::string = 0;
  [[nodiscard]] virtual auto GetResolveFor() -> ResolveFor& = 0;
  [[nodiscard]] virtual auto GetLocalPort() const -> std::optional<uint16_t> = 0;

  virtual void SetChannelNotification(UdpDynMux::ChannelNotification& notification) = 0;

  virtual auto Start() -> Omni::Fiber::Coroutine<ErrorCode> = 0;
  virtual auto Stop() -> Omni::Fiber::Coroutine<ErrorCode> = 0;

  virtual auto CreateMuxChannel(std::span<const uint8_t> psk, UdpDynMux::ChannelNotificationTarget& target,
                                std::shared_ptr<ResolverEndpoint> resolver = nullptr)
      -> Omni::Fiber::Coroutine<std::shared_ptr<Endpoint>> = 0;

  virtual auto RemoveMuxChannel(std::shared_ptr<Endpoint> channel) -> Omni::Fiber::Coroutine<void> = 0;

  [[nodiscard]] virtual auto ShouldBypassConnection(const ConnectionTracker::ConnectionKey& key) const -> bool = 0;

  [[nodiscard]] virtual auto GetChannelRoundTripTimeMs(const std::shared_ptr<Endpoint>& channel) const -> int64_t {
    return QueryEndpointRoundTripTimeMs(channel);
  }

  [[nodiscard]] static auto QueryEndpointRoundTripTimeMs(const std::shared_ptr<Endpoint>& channel) -> int64_t;
};

class UdpDynMuxMuxTransport final : public MuxTransport {
public:
  explicit UdpDynMuxMuxTransport(std::shared_ptr<UdpDynMux> udpDynMux);
  ~UdpDynMuxMuxTransport() override = default;

  UdpDynMuxMuxTransport(const UdpDynMuxMuxTransport&) = delete;
  auto operator=(const UdpDynMuxMuxTransport&) -> UdpDynMuxMuxTransport& = delete;
  UdpDynMuxMuxTransport(UdpDynMuxMuxTransport&&) = delete;
  auto operator=(UdpDynMuxMuxTransport&&) -> UdpDynMuxMuxTransport& = delete;

  [[nodiscard]] auto GetUdpDynMux() const noexcept -> const std::shared_ptr<UdpDynMux>& { return _UdpDynMux; }

  [[nodiscard]] auto GetName() const -> std::string override;
  [[nodiscard]] auto GetResolveFor() -> ResolveFor& override;
  [[nodiscard]] auto GetLocalPort() const -> std::optional<uint16_t> override;

  void SetChannelNotification(UdpDynMux::ChannelNotification& notification) override;

  auto Start() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Stop() -> Omni::Fiber::Coroutine<ErrorCode> override;

  auto CreateMuxChannel(std::span<const uint8_t> psk, UdpDynMux::ChannelNotificationTarget& target,
                        std::shared_ptr<ResolverEndpoint> resolver = nullptr)
      -> Omni::Fiber::Coroutine<std::shared_ptr<Endpoint>> override;

  auto RemoveMuxChannel(std::shared_ptr<Endpoint> channel) -> Omni::Fiber::Coroutine<void> override;

  [[nodiscard]] auto ShouldBypassConnection(const ConnectionTracker::ConnectionKey& key) const -> bool override;

private:
  std::shared_ptr<UdpDynMux> _UdpDynMux;
};

class TcpPoolMuxTransport final : public MuxTransport {
public:
  explicit TcpPoolMuxTransport(std::shared_ptr<TcpPool> tcpPool, TcpPoolChannelConfig channelConfig = {});
  ~TcpPoolMuxTransport() override = default;

  TcpPoolMuxTransport(const TcpPoolMuxTransport&) = delete;
  auto operator=(const TcpPoolMuxTransport&) -> TcpPoolMuxTransport& = delete;
  TcpPoolMuxTransport(TcpPoolMuxTransport&&) = delete;
  auto operator=(TcpPoolMuxTransport&&) -> TcpPoolMuxTransport& = delete;

  [[nodiscard]] auto GetTcpPool() const noexcept -> const std::shared_ptr<TcpPool>& { return _TcpPool; }
  [[nodiscard]] auto GetChannelConfig() const noexcept -> const TcpPoolChannelConfig& { return _ChannelConfig; }

  [[nodiscard]] auto GetName() const -> std::string override;
  [[nodiscard]] auto GetResolveFor() -> ResolveFor& override;
  [[nodiscard]] auto GetLocalPort() const -> std::optional<uint16_t> override;

  void SetChannelNotification(UdpDynMux::ChannelNotification& notification) override;

  auto Start() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Stop() -> Omni::Fiber::Coroutine<ErrorCode> override;

  auto CreateMuxChannel(std::span<const uint8_t> psk, UdpDynMux::ChannelNotificationTarget& target,
                        std::shared_ptr<ResolverEndpoint> resolver = nullptr)
      -> Omni::Fiber::Coroutine<std::shared_ptr<Endpoint>> override;

  auto RemoveMuxChannel(std::shared_ptr<Endpoint> channel) -> Omni::Fiber::Coroutine<void> override;

  [[nodiscard]] auto ShouldBypassConnection(const ConnectionTracker::ConnectionKey& key) const -> bool override;

private:
  std::shared_ptr<TcpPool> _TcpPool;
  TcpPoolChannelConfig _ChannelConfig;
};

class FakeTcpMuxTransport final : public MuxTransport {
public:
  explicit FakeTcpMuxTransport(std::shared_ptr<FakeTcp> fakeTcp, FakeTcpChannelConfig channelConfig = {},
                               std::shared_ptr<Endpoint> ownedCarrier = nullptr);
  ~FakeTcpMuxTransport() override = default;

  FakeTcpMuxTransport(const FakeTcpMuxTransport&) = delete;
  auto operator=(const FakeTcpMuxTransport&) -> FakeTcpMuxTransport& = delete;
  FakeTcpMuxTransport(FakeTcpMuxTransport&&) = delete;
  auto operator=(FakeTcpMuxTransport&&) -> FakeTcpMuxTransport& = delete;

  [[nodiscard]] auto GetFakeTcp() const noexcept -> const std::shared_ptr<FakeTcp>& { return _FakeTcp; }
  [[nodiscard]] auto GetChannelConfig() const noexcept -> const FakeTcpChannelConfig& { return _ChannelConfig; }

  [[nodiscard]] auto GetName() const -> std::string override;
  [[nodiscard]] auto GetResolveFor() -> ResolveFor& override;
  [[nodiscard]] auto GetLocalPort() const -> std::optional<uint16_t> override;

  void SetChannelNotification(UdpDynMux::ChannelNotification& notification) override;

  auto Start() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Stop() -> Omni::Fiber::Coroutine<ErrorCode> override;

  auto CreateMuxChannel(std::span<const uint8_t> psk, UdpDynMux::ChannelNotificationTarget& target,
                        std::shared_ptr<ResolverEndpoint> resolver = nullptr)
      -> Omni::Fiber::Coroutine<std::shared_ptr<Endpoint>> override;

  auto RemoveMuxChannel(std::shared_ptr<Endpoint> channel) -> Omni::Fiber::Coroutine<void> override;

  [[nodiscard]] auto ShouldBypassConnection(const ConnectionTracker::ConnectionKey& key) const -> bool override;

private:
  std::shared_ptr<FakeTcp> _FakeTcp;
  FakeTcpChannelConfig _ChannelConfig;
  std::shared_ptr<Endpoint> _OwnedCarrier;
  bool _CarrierStartedByTransport = false;
};

} // namespace gh
