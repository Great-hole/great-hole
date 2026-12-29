#include "UdpMultiQueue.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <system_error>
#include <utility>

#ifndef _WIN32
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifdef __linux__
#include <linux/filter.h>
#endif

namespace gh {

namespace {

void CloseFdSafe(int fd) noexcept {
#ifndef _WIN32
  if (fd >= 0) {
    ::close(fd);
  }
#else
  (void)fd;
#endif
}

#if defined(__linux__) && defined(SO_ATTACH_REUSEPORT_CBPF)
auto AttachReusePortCbpf(int fd, uint32_t queueCount, UdpReusePortSteering steering) -> ErrorCode {
  if (queueCount <= 1U || steering == UdpReusePortSteering::kKernelDefault) {
    return ErrorCode{};
  }

  std::array<struct sock_filter, 6> insns{};
  std::size_t insnCount = 0;

  switch (steering) {
  case UdpReusePortSteering::kUdpDynMuxChannelIdMod:
    // Linux reuseport_select_sock pulls sizeof(struct udphdr) before running the filter,
    // so offset 0 is UDP payload byte 0 and BPF_LEN is the UDP payload length.
    // Control/short packets (len < 2 or channelId == 0) route to socket 0; data packets route to channelId % N.
    insns[0] = BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0);
    insns[1] = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 2, 0, 3); // if len < 2 -> jump to ret 0 (insn 5)
    insns[2] = BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0);        // A = be16(udp_payload[0..1])
    insns[3] = BPF_STMT(BPF_ALU | BPF_MOD | BPF_K, queueCount);
    insns[4] = BPF_STMT(BPF_RET | BPF_A, 0);
    insns[5] = BPF_STMT(BPF_RET | BPF_K, 0);
    insnCount = 6;
    break;

  case UdpReusePortSteering::kUdpMuxIdMod:
    // Linux reuseport_select_sock pulls sizeof(struct udphdr) before running the filter,
    // so offset 0 is UDP payload byte 0 and BPF_LEN is the UDP payload length.
    // Short packets (len < 1) route to socket 0; others to id % N.
    insns[0] = BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0);
    insns[1] = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 1, 0, 3); // if len < 1 -> insn 5 (ret 0)
    insns[2] = BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0);        // A = udp_payload[0]
    insns[3] = BPF_STMT(BPF_ALU | BPF_MOD | BPF_K, queueCount);
    insns[4] = BPF_STMT(BPF_RET | BPF_A, 0);
    insns[5] = BPF_STMT(BPF_RET | BPF_K, 0);
    insnCount = 6;
    break;

  case UdpReusePortSteering::kOuterFlowHash:
    // If skb->hash (RXHASH) is 0 (e.g., loopback or NIC without RSS), fall back to SKF_AD_CPU.
    insns[0] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(SKF_AD_OFF + SKF_AD_RXHASH));
    insns[1] = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1); // if rxhash == 0 -> insn 2 (CPU), else insn 3 (MOD)
    insns[2] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(SKF_AD_OFF + SKF_AD_CPU));
    insns[3] = BPF_STMT(BPF_ALU | BPF_MOD | BPF_K, queueCount);
    insns[4] = BPF_STMT(BPF_RET | BPF_A, 0);
    insnCount = 5;
    break;

  case UdpReusePortSteering::kKernelDefault:
    return ErrorCode{};
  }

  struct sock_fprog prog{};
  prog.len = static_cast<unsigned short>(insnCount);
  prog.filter = insns.data();
  if (::setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &prog, sizeof(prog)) < 0) {
    return ErrorCode(errno, std::system_category());
  }
  return ErrorCode{};
}
#endif

} // namespace

UdpMultiQueueGroup::~UdpMultiQueueGroup() {
  for (int fd : _Fds) {
    CloseFdSafe(fd);
  }
}

UdpMultiQueueGroup::UdpMultiQueueGroup(UdpMultiQueueGroup&& other) noexcept
    : _Fds(std::move(other._Fds)), _LocalEndpoint(other._LocalEndpoint), _CbpfAttached(other._CbpfAttached) {
  other._CbpfAttached = false;
}

auto UdpMultiQueueGroup::operator=(UdpMultiQueueGroup&& other) noexcept -> UdpMultiQueueGroup& {
  if (this != &other) {
    for (int fd : _Fds) {
      CloseFdSafe(fd);
    }
    _Fds = std::move(other._Fds);
    _LocalEndpoint = other._LocalEndpoint;
    _CbpfAttached = other._CbpfAttached;
    other._CbpfAttached = false;
  }
  return *this;
}

auto UdpMultiQueueGroup::TakeSocketFd(uint32_t index) noexcept -> int {
  if (index >= _Fds.size()) {
    return -1;
  }
  return std::exchange(_Fds[index], -1);
}

auto UdpMultiQueueGroup::Create(const boost::asio::ip::udp::endpoint& bindEndpoint, uint32_t queueCount,
                                UdpReusePortSteering steering) -> std::expected<UdpMultiQueueGroup, ErrorCode> {
  if (queueCount == 0U || queueCount > 64U) {
    return std::unexpected(std::make_error_code(std::errc::invalid_argument));
  }
#if defined(_WIN32) || !defined(SO_REUSEPORT)
  (void)bindEndpoint;
  (void)steering;
  return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#else
  UdpMultiQueueGroup group;
  group._Fds.reserve(queueCount);
  boost::asio::ip::udp::endpoint resolvedBind = bindEndpoint;

  // Normalize IPv4 bind endpoint to IPv4-mapped IPv6 so dual-stack sockets work uniformly.
  if (resolvedBind.address().is_v4()) {
    resolvedBind = boost::asio::ip::udp::endpoint(
        boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped_t(), resolvedBind.address().to_v4()),
        resolvedBind.port());
  }

  for (uint32_t i = 0; i < queueCount; ++i) {
    const int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) {
      return std::unexpected(ErrorCode(errno, std::system_category()));
    }
    group._Fds.push_back(fd);

    int v6Only = 0;
    if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only, sizeof(v6Only)) < 0) {
      return std::unexpected(ErrorCode(errno, std::system_category()));
    }
    int reuseAddr = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuseAddr, sizeof(reuseAddr)) < 0) {
      return std::unexpected(ErrorCode(errno, std::system_category()));
    }
    int reusePort = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reusePort, sizeof(reusePort)) < 0) {
      return std::unexpected(ErrorCode(errno, std::system_category()));
    }
    if (::bind(fd, resolvedBind.data(), static_cast<socklen_t>(resolvedBind.size())) < 0) {
      return std::unexpected(ErrorCode(errno, std::system_category()));
    }
    if (i == 0U) {
      struct sockaddr_storage actual{};
      socklen_t actualLen = sizeof(actual);
      if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&actual), &actualLen) < 0) {
        return std::unexpected(ErrorCode(errno, std::system_category()));
      }
      if (actualLen < sizeof(struct sockaddr_in6) || actualLen > resolvedBind.capacity()) {
        return std::unexpected(std::make_error_code(std::errc::message_size));
      }
      std::memcpy(resolvedBind.data(), &actual, actualLen);
      resolvedBind.resize(actualLen);
      group._LocalEndpoint = resolvedBind;
    }
  }

#if defined(__linux__) && defined(SO_ATTACH_REUSEPORT_CBPF)
  if (queueCount > 1U && steering != UdpReusePortSteering::kKernelDefault) {
    if (auto err = AttachReusePortCbpf(group._Fds[0], queueCount, steering); err) {
      return std::unexpected(err);
    }
    group._CbpfAttached = true;
  }
#else
  if (queueCount > 1U && steering != UdpReusePortSteering::kKernelDefault) {
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
  }
#endif

  return group;
#endif
}

} // namespace gh
