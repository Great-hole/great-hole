#include "EndpointUdp.hpp"
#include <algorithm>
#ifndef _WIN32
#include <unistd.h>
#endif

#include <cassert>
#include <expected>
#include <format>
#include <map>
#include <memory>
#include <tuple>
#include <utility>

#include <boost/asio/buffer.hpp>
#include <boost/lexical_cast.hpp>
#include <boost/log/trivial.hpp>
#include <boost/system/system_error.hpp>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "RemoteCall.hpp"
#include "UdpBatchRecv.hpp"
#include "UdpBatchSend.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "ServiceBase.hpp"

namespace gh {

// ==================== Udp ====================
Udp::Udp(boost::asio::any_io_executor executor) : _Socket(executor), _Local(boost::asio::ip::udp::v6(), 0) {}
Udp::Udp(boost::asio::any_io_executor executor, boost::asio::ip::udp::endpoint bind)
    : _Socket(executor), _Local(bind) {}
void Udp::AdoptSocketFd(int fd) noexcept {
#ifndef _WIN32
  if (_AdoptedFd >= 0 && _AdoptedFd != fd) {
    ::close(_AdoptedFd);
  }
#endif
  _AdoptedFd = fd;
}

Udp::~Udp() { assert(_Channels.empty());
#ifndef _WIN32
  if (_AdoptedFd >= 0) { ::close(_AdoptedFd); }
#endif
}

auto Udp::GetName() const -> std::string { return "Udp:" + boost::lexical_cast<std::string>(_Local); }

auto Udp::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  ErrorCode err;
  try {
    if (_AdoptedFd >= 0) {
      const int fd = std::exchange(_AdoptedFd, -1);
      boost::system::error_code assignEc;
      _Socket.assign(boost::asio::ip::udp::v6(), fd, assignEc);
      if (assignEc) {
#ifndef _WIN32
        ::close(fd);
#endif
        throw boost::system::system_error(assignEc, "socket assign");
      }
      _Local = _Socket.local_endpoint();
    } else {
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
    }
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
  constexpr std::size_t kRecvBatchSize = 32;
  std::vector<Packet> packets(kRecvBatchSize);
  std::vector<boost::asio::ip::udp::endpoint> peers(kRecvBatchSize);

  while (!_Service.value()._Stop.IsTriggered()) {
    std::size_t packetsRead = 0;
    const auto headroom = _ReadHeadroom.load(std::memory_order_relaxed);
    auto err = co_await UdpRecvBatch(_Socket, packets, peers, headroom, packetsRead, _Service.value()._Stop);
    if (err) {
      if (err == std::errc::operation_canceled || _Service.value()._Stop.IsTriggered()) {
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

    for (std::size_t i = 0; i < packetsRead; ++i) {
      auto it = _Channels.find(peers[i]);
      if (it != _Channels.end()) {
        auto result = co_await it->second->Send(std::move(packets[i]));
        if (!result.has_value()) {
          BOOST_LOG_TRIVIAL(error) << it->second->GetName() << " send failed.";
        }
      } else {
        BOOST_LOG_TRIVIAL(info) << "udp(" << this << ") packet from unknown peer: " << peers[i];
      }
    }
  }
}

auto Udp::WriteTo(boost::asio::ip::udp::endpoint const& peer, Packet& p, Cancel& c)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (c.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto [err, bytes_transferred] = co_await _Socket.async_send_to(boost::asio::const_buffer(p), peer, c.AsioSlot()());
  assert(err || bytes_transferred == p._Length);
  co_return err;
}

auto Udp::WriteBatchTo(boost::asio::ip::udp::endpoint const& peer, std::span<Packet> packets,
                       std::size_t& packetsWritten, Cancel& c) -> Omni::Fiber::Coroutine<ErrorCode> {
  co_return co_await UdpSendBatch(_Socket, peer, packets, packetsWritten, c,
                                  [this, &peer](Packet& pkt, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
                                    co_return co_await WriteTo(peer, pkt, cancel);
                                  });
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

void Udp::UdpChannel::SetReadHeadroom(std::size_t headroom) {
  auto current = _ReadHeadroom.load(std::memory_order_relaxed);
  while (headroom > current && !_ReadHeadroom.compare_exchange_weak(current, headroom, std::memory_order_relaxed)) {
  }
  _Parent.BumpReadHeadroom(_ReadHeadroom.load(std::memory_order_relaxed));
}

auto Udp::UdpChannel::Read(Packet& p, Cancel& c) -> Omni::Fiber::Coroutine<ErrorCode> {
  auto [stopResult, pipeResult] =
      co_await Omni::Fiber::Select(Omni::Fiber::SelectPair(c.GetFiberCancelEvent(), [] -> void {}),
                                   Omni::Fiber::SelectPair(_Pipe.GetConsumer(), [&](auto data) -> auto {
                                     if (data.has_value()) {
                                       auto& inner = data.value();
                                       if (inner.has_value()) {
                                         auto& src = inner.value();
                                         const std::size_t need =
                                             std::max(p._Offset, _ReadHeadroom.load(std::memory_order_relaxed));
                                         if (src._Offset < need) {
                                           Packet padded(src._Length, need);
                                           std::ranges::copy(src.Data(), padded.Data().begin());
                                           if (src.HasMark()) {
                                             padded.SetMark(src._Mark);
                                           }
                                           p = std::move(padded);
                                         } else {
                                           p = std::move(src);
                                         }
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

auto Udp::UdpChannel::WriteBatch(std::span<Packet> packets, std::size_t& packetsWritten, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  co_return co_await _Parent.WriteBatchTo(_Peer, packets, packetsWritten, cancel);
}

} // namespace gh
