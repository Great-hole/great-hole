#pragma once

#include <cstdint>
#include <expected>
#include <vector>

#include <boost/asio/ip/udp.hpp>

#include "ErrorCode.hpp"

namespace gh {

enum class UdpReusePortSteering : uint8_t {
  kKernelDefault,
  kUdpDynMuxChannelIdMod,
  kUdpMuxIdMod,
  kOuterFlowHash,
};

// Opens a deterministic group of SO_REUSEPORT UDP sockets bound to the same port,
// optionally attaching a classic BPF steering filter (Linux SO_ATTACH_REUSEPORT_CBPF)
// so packets with the same channelId / id / flow hash always land on the same worker socket
// without cross-thread hops or NAT-drift breakage.
// Note: There is a brief startup window between bind() and SO_ATTACH_REUSEPORT_CBPF attachment
// during which packets are steered by the kernel default 4-tuple hash; callers should handle
// occasional mis-steered initial packets (e.g., via control retry/ignore) during port bind.
// Note: kOuterFlowHash uses SKF_AD_RXHASH (falling back to SKF_AD_CPU when 0) and benefits from RSS.
class UdpMultiQueueGroup final {
public:
  UdpMultiQueueGroup() = default;
  ~UdpMultiQueueGroup();

  UdpMultiQueueGroup(const UdpMultiQueueGroup&) = delete;
  auto operator=(const UdpMultiQueueGroup&) -> UdpMultiQueueGroup& = delete;
  UdpMultiQueueGroup(UdpMultiQueueGroup&& other) noexcept;
  auto operator=(UdpMultiQueueGroup&& other) noexcept -> UdpMultiQueueGroup&;

  [[nodiscard]] static auto Create(const boost::asio::ip::udp::endpoint& bindEndpoint, uint32_t queueCount,
                                   UdpReusePortSteering steering = UdpReusePortSteering::kKernelDefault)
      -> std::expected<UdpMultiQueueGroup, ErrorCode>;

  [[nodiscard]] auto QueueCount() const noexcept -> uint32_t { return static_cast<uint32_t>(_Fds.size()); }
  [[nodiscard]] auto LocalEndpoint() const noexcept -> const boost::asio::ip::udp::endpoint& { return _LocalEndpoint; }
  [[nodiscard]] auto IsCbpfAttached() const noexcept -> bool { return _CbpfAttached; }

  // Transfers ownership of socket fd at index to the caller (returns -1 if already taken or out of range).
  [[nodiscard]] auto TakeSocketFd(uint32_t index) noexcept -> int;

private:
  std::vector<int> _Fds;
  boost::asio::ip::udp::endpoint _LocalEndpoint;
  bool _CbpfAttached = false;
};

} // namespace gh
