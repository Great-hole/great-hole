#pragma once

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <span>
#include <system_error>

#ifdef __linux__
#include <sys/socket.h>
#include <sys/uio.h>
#endif

#include <boost/asio/ip/udp.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Packet.hpp"

namespace gh {

template <typename WriteSingleFn>
auto UdpSendBatch(boost::asio::ip::udp::socket& socket, boost::asio::ip::udp::endpoint const& peer,
                  std::span<Packet> packets, std::size_t& packetsWritten, Cancel& cancel, WriteSingleFn&& writeSingle)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  packetsWritten = 0;
  if (packets.empty()) {
    co_return ErrorCode{};
  }
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
#ifdef __linux__
  static constexpr std::size_t kMaxBatch = 64;
  auto* const peerAddr = const_cast<struct sockaddr*>(peer.data());
  const auto peerLen = static_cast<socklen_t>(peer.size());

  std::array<struct iovec, kMaxBatch> iovecs{};
  std::array<struct mmsghdr, kMaxBatch> msgs{};

  while (packetsWritten < packets.size()) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    const std::size_t chunk = std::min(kMaxBatch, packets.size() - packetsWritten);
    for (std::size_t i = 0; i < chunk; ++i) {
      auto data = packets[packetsWritten + i].Data();
      iovecs[i].iov_base = data.data();
      iovecs[i].iov_len = data.size();
      msgs[i] = {};
      msgs[i].msg_hdr.msg_name = peerAddr;
      msgs[i].msg_hdr.msg_namelen = peerLen;
      msgs[i].msg_hdr.msg_iov = &iovecs[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
    }

    const int sentCount =
        ::sendmmsg(socket.native_handle(), msgs.data(), static_cast<unsigned int>(chunk), MSG_DONTWAIT);
    if (sentCount > 0) {
      packetsWritten += static_cast<std::size_t>(sentCount);
      continue;
    }
    if (sentCount < 0 && errno == EINTR) {
      continue;
    }
    if (sentCount < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
      co_return ErrorCode(errno, std::system_category());
    }
    // EAGAIN/EWOULDBLOCK or 0 sent: suspend via single async send to apply backpressure cleanly.
    auto err = co_await writeSingle(packets[packetsWritten], cancel);
    if (err) {
      co_return err;
    }
    ++packetsWritten;
  }
  co_return ErrorCode{};
#else
  (void)socket;
  (void)peer;
  for (auto& packet : packets) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto err = co_await writeSingle(packet, cancel);
    if (err) {
      co_return err;
    }
    ++packetsWritten;
  }
  co_return ErrorCode{};
#endif
}

} // namespace gh
