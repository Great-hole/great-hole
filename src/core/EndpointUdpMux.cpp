#include "EndpointUdpMux.hpp"
#ifndef _WIN32
#include <unistd.h>
#endif

#include "UdpBatchRecv.hpp"
#include <algorithm>

#include <cassert>
#include <cstdint>
#include <expected>
#include <format>
#include <map>
#include <memory>
#include <optional>
#include <utility>

#ifndef _WIN32
#include <cerrno>
#include <sys/socket.h>
#endif

#include <boost/asio/buffer.hpp>
#include <boost/lexical_cast.hpp>
#include <boost/log/trivial.hpp>
#include <boost/system/system_error.hpp>

#include "Cancel.hpp"
#include "ErrorCode.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "ServiceBase.hpp"

namespace gh {

// ==================== UdpMux ====================
UdpMux::UdpMux(boost::asio::any_io_executor executor) : _Socket(executor), _Local(boost::asio::ip::udp::v6(), 0) {}

UdpMux::UdpMux(boost::asio::any_io_executor executor, boost::asio::ip::udp::endpoint bind)
    : _Socket(executor), _Local(bind) {}

void UdpMux::AdoptSocketFd(int fd) noexcept {
#ifndef _WIN32
  if (_AdoptedFd >= 0 && _AdoptedFd != fd) {
    ::close(_AdoptedFd);
  }
#endif
  _AdoptedFd = fd;
}

UdpMux::~UdpMux() { assert(_Channels.empty());
#ifndef _WIN32
  if (_AdoptedFd >= 0) { ::close(_AdoptedFd); }
#endif
}

auto UdpMux::GetName() const -> std::string { return "UdpMux:" + boost::lexical_cast<std::string>(_Local); }

auto UdpMux::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  ErrorCode ec;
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
    BOOST_LOG_TRIVIAL(info) << "UdpMux(" << this << ") bound at " << _Socket.local_endpoint();
  } catch (const boost::system::system_error& e) {
    BOOST_LOG_TRIVIAL(info) << "UdpMux(" << this << ") start failed: " << e.what();
    ec = e.code();
  } catch (const std::system_error& e) {
    BOOST_LOG_TRIVIAL(info) << "UdpMux(" << this << ") start failed: " << e.what();
    ec = e.code();
  } catch (const std::exception& e) {
    BOOST_LOG_TRIVIAL(info) << "UdpMux(" << this << ") start failed: " << e.what();
    ec = std::make_error_code(std::errc::io_error);
  }

  if (ec) {
    if (_Socket.is_open()) {
      boost::system::error_code ignoreEc;
      _Socket.close(ignoreEc);
    }
    co_return ec;
  }
  co_return ErrorCode{};
}

auto UdpMux::DoWork() -> Omni::Fiber::Coroutine<void> {
  _ReadLoopFiber = (co_await Omni::Fiber::GetCurrentOmniFiber())
                       .Spawn("UdpMux ReadLoop:" + boost::lexical_cast<std::string>(LocalEndpoint()) + "@" +
                                  std::to_string(reinterpret_cast<uintptr_t>(this)),
                              [this]() -> Omni::Fiber::Coroutine<void> {
                                co_await ReadLoop();
                                co_return;
                              });

  co_await RpcServiceBase::DoWork();
}

auto UdpMux::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  for (auto& [id, channel] : std::exchange(_Channels, {})) {
    co_await channel->Stop();
  }
  if (_ReadLoopFiber) {
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(_ReadLoopFiber);
    _ReadLoopFiber.reset();
  }
  _Socket.close();
  co_return ErrorCode{};
}

auto UdpMux::CreateChannel(uint8_t id) -> Omni::Fiber::Coroutine<std::shared_ptr<UdpMux::Channel>> {
  co_return co_await CreateChannel(id, nullptr);
}

auto UdpMux::CreateChannel(uint8_t id, std::shared_ptr<ResolverEndpoint> resolver)
    -> Omni::Fiber::Coroutine<std::shared_ptr<UdpMux::Channel>> {
  auto reply = co_await RunInService(
      [&udp = *this, id, resolver](this auto self) -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>> {
        std::shared_ptr<Channel> channel;
        if (resolver) {
          auto peer = co_await resolver->Resolve(udp._Service.value()._Stop);
          if (!peer.has_value()) {
            co_return nullptr;
          }

          channel = std::make_shared<Channel>(udp, id, peer.value());
        } else {
          channel = std::make_shared<Channel>(udp, id);
        }

        auto [it, inserted] = udp._Channels.try_emplace(id, channel);
        assert(inserted);
        auto err = co_await channel->Start();
        if (err) {
          co_return nullptr;
        }
        co_return channel;
      });
  assert(reply.has_value());
  co_return reply.value();
}

auto UdpMux::RemoveChannel(uint8_t id) -> Omni::Fiber::Coroutine<void> {
  auto result = co_await RunInService([this, id]() -> Omni::Fiber::Coroutine<void> {
    auto it = _Channels.find(id);
    assert(it != _Channels.end());

    auto channel = std::move(it->second);
    _Channels.erase(it);
    co_await channel->Stop();
  });
  if (!result.has_value()) {
    BOOST_LOG_TRIVIAL(error) << GetName() << " remove channel failed";
  }
}

auto UdpMux::ReadLoop() -> Omni::Fiber::Coroutine<void> {
  constexpr std::size_t kRecvBatchSize = 32;
  std::vector<Packet> packets(kRecvBatchSize);
  std::vector<boost::asio::ip::udp::endpoint> peers(kRecvBatchSize);

  while (!_Service.value()._Stop.IsTriggered()) {
    std::size_t packetsRead = 0;
    const auto headroom = _ReadHeadroom.load(std::memory_order_relaxed);
    auto err = co_await UdpRecvBatch(_Socket, packets, peers, headroom, packetsRead, _Service.value()._Stop);
    if (err) {
      if (err == std::errc::operation_canceled || _Service.value()._Stop.IsTriggered()) {
        BOOST_LOG_TRIVIAL(info) << "UdpMux(" << this << ") read loop cancelled";
      } else {
        BOOST_LOG_TRIVIAL(error) << "UdpMux(" << this << ") read error: " << err.message();
        for (auto& [id, channel] : _Channels) {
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
      auto& p = packets[i];
      auto& peer = peers[i];
      if (p.DataSize() < 1) {
        BOOST_LOG_TRIVIAL(info) << "UdpMux(" << this << ") ignored empty packet from " << peer;
        continue;
      }

      uint8_t id = p.PopFront<uint8_t>();
      auto it = _Channels.find(id);
      if (it != _Channels.end()) {
        if (it->second->GetPeer().has_value()) {
          if (it->second->GetPeer().value() != peer) {
            BOOST_LOG_TRIVIAL(info) << GetName() << " remaps peer " << it->second->GetPeer().value() << " to " << peer
                                    << " for channel " << (int)id;
            it->second->GetPeer() = peer;
          }
        } else {
          BOOST_LOG_TRIVIAL(info) << GetName() << " learns peer " << peer << " for channel " << (int)id;
          it->second->GetPeer() = peer;
        }

        auto result = co_await it->second->Send(std::move(p));
        if (!result.has_value()) {
          BOOST_LOG_TRIVIAL(error) << it->second->GetName() << " send failed.";
        }
      } else {
        BOOST_LOG_TRIVIAL(info) << "UdpMux(" << this << ") packet from unknown channel ID: " << (int)id;
      }
    }
  }
}

auto UdpMux::WriteTo(uint8_t id, Packet& p, Cancel& c) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (c.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  auto it = _Channels.find(id);
  if (it == _Channels.end() || !it->second->GetPeer().has_value()) {
    co_return Error(AppMinorErrorCategory::kInvalidPacketSession);
  }

  if (p.FrontSpace() < 1) {
    co_return Error(AppErrorCategory::kInvalidPacketReserved);
  }

  p.PushFront(id);

  auto [err, bytes_transferred] =
      co_await _Socket.async_send_to(boost::asio::const_buffer(p), it->second->GetPeer().value(), c.AsioSlot()());
  assert(err || bytes_transferred == p._Length);
  co_return err;
}

// ==================== UdpMux::Channel ====================
UdpMux::Channel::Channel(UdpMux& parent, uint8_t id) : _Parent(parent), _Id(id), _Peer(std::nullopt) {}
UdpMux::Channel::Channel(UdpMux& parent, uint8_t id, boost::asio::ip::udp::endpoint peer)
    : _Parent(parent), _Id(id), _Peer(peer) {}

UdpMux::Channel::~Channel() {}

auto UdpMux::Channel::GetName() const -> std::string { return std::format("UdpMuxChannel:[{}]", _Id); }

auto UdpMux::Channel::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }

auto UdpMux::Channel::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  co_await _PipelineUsageCounter.WaitPipeline();
  _Pipe.GetConsumer().DiscardAndClose();
  co_return ErrorCode{};
}

void UdpMux::Channel::SetReadHeadroom(std::size_t headroom) {
  auto current = _ReadHeadroom.load(std::memory_order_relaxed);
  while (headroom > current && !_ReadHeadroom.compare_exchange_weak(current, headroom, std::memory_order_relaxed)) {
  }
  _Parent.BumpReadHeadroom(_ReadHeadroom.load(std::memory_order_relaxed));
}

auto UdpMux::Channel::Read(Packet& p, Cancel& c) -> Omni::Fiber::Coroutine<ErrorCode> {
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

auto UdpMux::Channel::Write(Packet& p, Cancel& c) -> Omni::Fiber::Coroutine<ErrorCode> {
  co_return co_await _Parent.WriteTo(_Id, p, c);
}

} // namespace gh
