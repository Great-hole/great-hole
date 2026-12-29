#pragma once

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <span>
#include <system_error>

#include <boost/asio/ip/udp.hpp>
#include <boost/log/trivial.hpp>

#ifdef __linux__
#include <sys/socket.h>
#endif

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Packet.hpp"

namespace gh {

inline constexpr std::size_t kUdpRecvBatchSize = 32;

namespace detail {

inline void ResetRecvPacket(Packet& pkt, std::size_t headroom) {
  const std::size_t safeHeadroom = std::min(headroom, Packet::kCapacity);
  if (pkt._Data.size() < Packet::kCapacity + safeHeadroom || pkt._Offset != safeHeadroom) {
    pkt = Packet(Packet::kCapacity, safeHeadroom);
  } else {
    pkt._Offset = safeHeadroom;
    pkt._Length = Packet::kCapacity;
    pkt.SetMark(nullptr);
  }
}

} // namespace detail

// Receives up to packets.size() UDP datagrams using recvmmsg(MSG_DONTWAIT) on Linux,
// with a portable async_receive_from fallback on other platforms.
inline auto UdpRecvBatch(boost::asio::ip::udp::socket& socket, std::span<Packet> packets,
                         std::span<boost::asio::ip::udp::endpoint> peers, std::size_t headroom,
                         std::size_t& packetsRead, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  packetsRead = 0;
  const std::size_t count = std::min({packets.size(), peers.size(), kUdpRecvBatchSize});
  if (count == 0) {
    co_return ErrorCode{};
  }

#ifdef __linux__
  std::array<struct mmsghdr, kUdpRecvBatchSize> msgs{};
  std::array<struct iovec, kUdpRecvBatchSize> iovecs{};
  std::array<struct sockaddr_storage, kUdpRecvBatchSize> addrs{};

  while (true) {
    auto [waitErr] = co_await socket.async_wait(boost::asio::ip::udp::socket::wait_read, cancel.AsioSlot()());
    if (waitErr) {
      co_return waitErr;
    }

    for (std::size_t i = 0; i < count; ++i) {
      detail::ResetRecvPacket(packets[i], headroom);
      auto buf = packets[i].Data();
      addrs[i] = {};
      iovecs[i].iov_base = buf.data();
      iovecs[i].iov_len = buf.size();
      msgs[i] = {};
      msgs[i].msg_hdr.msg_name = &addrs[i];
      msgs[i].msg_hdr.msg_namelen = sizeof(addrs[i]);
      msgs[i].msg_hdr.msg_iov = &iovecs[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
    }

    const int recvCount =
        ::recvmmsg(socket.native_handle(), msgs.data(), static_cast<unsigned int>(count), MSG_DONTWAIT, nullptr);
    if (recvCount > 0) {
      const auto n = static_cast<std::size_t>(recvCount);
      std::size_t kept = 0;
      for (std::size_t i = 0; i < n; ++i) {
        if ((msgs[i].msg_hdr.msg_flags & MSG_TRUNC) != 0) {
          BOOST_LOG_TRIVIAL(warning) << "UdpRecvBatch: dropping truncated datagram (msg_flags=MSG_TRUNC)";
          continue;
        }
        packets[i]._Length = msgs[i].msg_len;
        if (kept != i) {
          packets[kept] = std::move(packets[i]);
        }
        const auto addrLen = static_cast<std::size_t>(msgs[i].msg_hdr.msg_namelen);
        if (addrLen <= peers[kept].capacity()) {
          std::memcpy(peers[kept].data(), &addrs[i], addrLen);
          peers[kept].resize(addrLen);
        } else {
          peers[kept] = {};
        }
        ++kept;
      }
      if (kept == 0) {
        continue;
      }
      packetsRead = kept;
      co_return ErrorCode{};
    }
    if (recvCount < 0 && errno == EINTR) {
      continue;
    }
    if (recvCount < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      continue;
    }
    if (recvCount == 0) {
      continue;
    }
    co_return ErrorCode(errno, std::system_category());
  }
#else
  detail::ResetRecvPacket(packets[0], headroom);
  auto [err, bytesTransferred] =
      co_await socket.async_receive_from(boost::asio::mutable_buffer(packets[0]), peers[0], cancel.AsioSlot()());
  if (err) {
    co_return err;
  }
  packets[0]._Length = bytesTransferred;
  packetsRead = 1;
  co_return ErrorCode{};
#endif
}

} // namespace gh
