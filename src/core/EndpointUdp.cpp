#include "EndpointUdp.hpp"

#include <array>
#include <cassert>
#include <cerrno>
#include <expected>
#include <format>
#include <map>
#include <memory>
#include <span>
#include <tuple>
#include <utility>

#ifdef __linux__
#include <sys/socket.h>
#endif

#include <boost/asio/buffer.hpp>
#include <boost/lexical_cast.hpp>
#include <boost/log/trivial.hpp>
#include <boost/system/system_error.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "RemoteCall.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "ServiceBase.hpp"

namespace gh {

// ==================== Udp ====================
Udp::Udp(boost::asio::any_io_executor executor) : _Socket(executor), _Local(boost::asio::ip::udp::v6(), 0) {}
Udp::Udp(boost::asio::any_io_executor executor, boost::asio::ip::udp::endpoint bind)
    : _Socket(executor), _Local(bind) {}
Udp::~Udp() { assert(_Channels.empty()); }

auto Udp::GetName() const -> std::string { return "Udp:" + boost::lexical_cast<std::string>(_Local); }

auto Udp::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  ErrorCode err;
  try {
    _Socket.open(boost::asio::ip::udp::v6());
    _Socket.set_option(boost::asio::ip::v6_only(false));
    if (_ReusePort) {
#ifdef SO_REUSEPORT
      int reuseVal = 1;
      if (::setsockopt(_Socket.native_handle(), SOL_SOCKET, SO_REUSEPORT, &reuseVal, sizeof(reuseVal)) < 0) {
        throw std::system_error(errno, std::system_category(), "setsockopt(SO_REUSEPORT)");
      }
#else
      throw std::system_error(std::make_error_code(std::errc::operation_not_supported), "SO_REUSEPORT unsupported");
#endif
    }
    _Socket.bind(_Local);
    BOOST_LOG_TRIVIAL(info) << "udp(" << this << ") bound at " << _Socket.local_endpoint();
  } catch (const boost::system::system_error& e) {
    BOOST_LOG_TRIVIAL(info) << "udp(" << this << ") start failed: " << e.what();
    err = e.code();
  } catch (const std::system_error& e) {
    BOOST_LOG_TRIVIAL(info) << "udp(" << this << ") start failed: " << e.what();
    err = e.code();
  } catch (const std::exception& e) {
    BOOST_LOG_TRIVIAL(info) << "udp(" << this << ") start failed: " << e.what();
    err = std::make_error_code(std::errc::io_error);
  }

  if (err) {
    if (_Socket.is_open()) {
      boost::system::error_code ignoreEc;
      _Socket.close(ignoreEc);
    }
    co_return err;
  }
  co_return ErrorCode{};
}

auto Udp::DoWork() -> Omni::Fiber::Coroutine<void> {
  _ReadLoopFiber = (co_await Omni::Fiber::GetCurrentOmniFiber())
                       .Spawn("Udp ReadLoop:" + boost::lexical_cast<std::string>(LocalEndpoint()) + "@" +
                                  std::to_string(reinterpret_cast<uintptr_t>(this)),
                              [this]() -> Omni::Fiber::Coroutine<void> {
                                co_await ReadLoop();
                                co_return;
                              });

  co_await RpcServiceBase::DoWork();
}

auto Udp::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  for (auto& [peer, channel] : std::exchange(_Channels, {})) {
    co_await channel->Stop();
  }
  if (_ReadLoopFiber) {
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(_ReadLoopFiber);
    _ReadLoopFiber.reset();
  }
  _Socket.close();
  co_return ErrorCode{};
}

auto Udp::CreateChannel(std::shared_ptr<ResolverEndpoint> resolver)
    -> Omni::Fiber::Coroutine<std::shared_ptr<Udp::UdpChannel>> {
  auto result = co_await RunInService(
      [&udp = *this, resolver](this auto self) -> Omni::Fiber::Coroutine<std::shared_ptr<Udp::UdpChannel>> {
        auto peer = co_await resolver->Resolve(udp._Service.value()._Stop);
        if (!peer.has_value()) {
          co_return nullptr;
        }

        auto ep = peer.value();
        auto channel = std::make_shared<UdpChannel>(udp, ep);
        auto [it, inserted] = udp._Channels.try_emplace(ep, channel);
        assert(inserted);
        auto err = co_await channel->Start();
        if (err) {
          co_return nullptr;
        }
        co_return channel;
      });
  co_return result.value();
}

auto Udp::CreateChannel(boost::asio::ip::udp::endpoint const& peer)
    -> Omni::Fiber::Coroutine<std::shared_ptr<Udp::UdpChannel>> {
  co_return co_await CreateChannel(std::make_shared<ResolverStaticEndpoint>(peer));
}

auto Udp::RemoveChannel(const boost::asio::ip::udp::endpoint& peer) -> Omni::Fiber::Coroutine<void> {
  auto result = co_await RunInService([this, peer]() -> Omni::Fiber::Coroutine<void> {
    auto it = _Channels.find(peer);
    assert(it != _Channels.end());

    auto channel = std::move(it->second);
    _Channels.erase(it);
    co_await channel->Stop();
  });
  if (!result.has_value()) {
    BOOST_LOG_TRIVIAL(error) << GetName() << " remove channel failed";
  }
}

auto Udp::ReadLoop() -> Omni::Fiber::Coroutine<void> {
  while (!_Service.value()._Stop.IsTriggered()) {
    Packet p;
    boost::asio::ip::udp::endpoint peer;

    auto [err, bytes_transferred] =
        co_await _Socket.async_receive_from(boost::asio::mutable_buffer(p), peer, _Service.value()._Stop.AsioSlot()());
    if (err) {
      if (err == boost::asio::error::operation_aborted) {
        BOOST_LOG_TRIVIAL(info) << "udp(" << this << ") read loop cancelled";
      } else {
        BOOST_LOG_TRIVIAL(error) << "udp(" << this << ") read error: " << err.message();
        for (auto& [endpoint, channel] : _Channels) {
          if (channel->GetState() == ServiceBase::State::kRunning) {
            auto result = co_await channel->Send(std::unexpected(err));
            if (!result.has_value()) {
              BOOST_LOG_TRIVIAL(error) << channel->GetName() << " send failed.";
            }
          }
        }
      }
      break;
    }

    p._Length = bytes_transferred;
    auto it = _Channels.find(peer);
    if (it != _Channels.end()) {
      auto result = co_await it->second->Send(std::move(p));
      if (!result.has_value()) {
        BOOST_LOG_TRIVIAL(error) << it->second->GetName() << " send failed.";
      }
    } else {
      BOOST_LOG_TRIVIAL(info) << "udp(" << this << ") packet from unknown peer: " << peer;
    }
  }
}

auto Udp::WriteTo(boost::asio::ip::udp::endpoint const& peer, Packet& p, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto [err, bytes_transferred] =
      co_await _Socket.async_send_to(boost::asio::const_buffer(p), peer, cancel.AsioSlot()());
  assert(err || bytes_transferred == p._Length);
  co_return err;
}

auto Udp::WriteBatchTo(boost::asio::ip::udp::endpoint const& peer, std::span<Packet> packets, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  if (packets.empty()) {
    co_return ErrorCode{};
  }
#ifdef __linux__
  constexpr std::size_t kMaxMmsgBatch = 64;
  boost::asio::ip::udp::endpoint wirePeer =
      peer.address().is_v4()
          ? boost::asio::ip::udp::endpoint(
                boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped, peer.address().to_v4()), peer.port())
          : peer;
  std::array<struct iovec, kMaxMmsgBatch> iovs{};
  std::array<struct mmsghdr, kMaxMmsgBatch> msgs{};

  std::size_t sent = 0;
  while (sent < packets.size()) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    const std::size_t chunk = std::min(kMaxMmsgBatch, packets.size() - sent);
    for (std::size_t idx = 0; idx < chunk; ++idx) {
      auto span = packets[sent + idx].Data();
      iovs.at(idx).iov_base = span.data();
      iovs.at(idx).iov_len = span.size();
      msgs.at(idx) = {};
      msgs.at(idx).msg_hdr.msg_name = wirePeer.data();
      msgs.at(idx).msg_hdr.msg_namelen = static_cast<socklen_t>(wirePeer.size());
      msgs.at(idx).msg_hdr.msg_iov = &iovs.at(idx);
      msgs.at(idx).msg_hdr.msg_iovlen = 1;
    }

    const int sentCount =
        ::sendmmsg(_Socket.native_handle(), msgs.data(), static_cast<unsigned int>(chunk), MSG_DONTWAIT);
    if (sentCount > 0) {
      sent += static_cast<std::size_t>(sentCount);
      continue;
    }
    if (sentCount < 0 && errno == EINTR) {
      continue;
    }
    if (sentCount < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      auto err = co_await WriteTo(peer, packets[sent], cancel);
      if (err) {
        co_return err;
      }
      ++sent;
      continue;
    }
    if (sentCount < 0) {
      co_return ErrorCode(errno, std::system_category());
    }
    auto err = co_await WriteTo(peer, packets[sent], cancel);
    if (err) {
      co_return err;
    }
    ++sent;
  }
  co_return ErrorCode{};
#else
  for (auto& packet : packets) {
    auto err = co_await WriteTo(peer, packet, cancel);
    if (err) {
      co_return err;
    }
  }
  co_return ErrorCode{};
#endif
}

// ==================== UdpChannel ====================
Udp::UdpChannel::UdpChannel(Udp& parent, boost::asio::ip::udp::endpoint peer) : _Parent(parent), _Peer(peer) {}
Udp::UdpChannel::~UdpChannel() {}

auto Udp::UdpChannel::GetName() const -> std::string {
  return std::format("UdpChannel({:p})@({}):{}", static_cast<const void*>(this),
                     boost::lexical_cast<std::string>(_Parent.LocalEndpoint()),
                     boost::lexical_cast<std::string>(_Peer));
}

auto Udp::UdpChannel::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }

auto Udp::UdpChannel::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  co_await _PipelineUsageCounter.WaitPipeline();
  _Pipe.GetConsumer().DiscardAndClose();
  co_return ErrorCode{};
}

auto Udp::UdpChannel::Read(Packet& p, Cancel& c) -> Omni::Fiber::Coroutine<ErrorCode> {
  auto [stopResult, pipeResult] =
      co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(c.GetFiberCancelEvent(), [] -> void {}),
                                   Omni::Fiber::SelectPair(_Pipe.GetConsumer(), [&](auto data) -> auto {
                                     if (data.has_value()) {
                                       auto& inner = data.value();
                                       if (inner.has_value()) {
                                         p = std::move(inner.value());
                                         return ErrorCode{};
                                       } else {
                                         return inner.error();
                                       }
                                     } else {
                                       p._Length = 0;
                                       return Error(AppErrorCategory::kEndOfStream);
                                     }
                                   }));
  if (pipeResult.has_value()) {
    co_return pipeResult.value();
  }
  if (stopResult) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  assert(false && "should not reach here");
  co_return ErrorCode{};
}

auto Udp::UdpChannel::Write(Packet& p, Cancel& c) -> Omni::Fiber::Coroutine<ErrorCode> {
  co_return co_await _Parent.WriteTo(_Peer, p, c);
}

auto Udp::UdpChannel::WriteBatch(std::span<Packet> packets, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  co_return co_await _Parent.WriteBatchTo(_Peer, packets, cancel);
}

} // namespace gh
