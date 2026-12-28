#pragma once

#include <cstddef>
#include <span>
#include <string>

#include <boost/asio.hpp>
#include <boost/asio/posix/basic_descriptor.hpp>

#include "Endpoint.hpp"

namespace gh {

class Tun : public Endpoint {
public:
  static constexpr int kDefaultSendBufferBytes = 8 * 1024 * 1024;

  struct Options {
    int SendBufferBytes = kDefaultSendBufferBytes;
    bool MultiQueue = false;
  };

  Tun(boost::asio::any_io_executor executor, std::string const& name);
  Tun(boost::asio::any_io_executor executor, std::string const& name, Options options);
  Tun(boost::asio::any_io_executor executor, std::string const& name, int tunFd);

  void SetSendBufferBytes(int bytes) noexcept { _SendBufferBytes = bytes; }
  [[nodiscard]] auto GetSendBufferBytes() const noexcept -> int { return _SendBufferBytes; }
  void SetMultiQueue(bool enable) noexcept { _MultiQueue = enable; }
  [[nodiscard]] auto IsMultiQueue() const noexcept -> bool { return _MultiQueue; }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto ReadBatch(std::span<Packet> packets, std::size_t& packetsRead, Cancel& cancel)
      -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

protected:
  [[nodiscard]] auto GetName() const -> std::string override;
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  boost::asio::posix::stream_descriptor _TunFileDescriptor;
  const std::string _Name;
  int _SendBufferBytes = kDefaultSendBufferBytes;
  bool _MultiQueue = false;
};

} // namespace gh
