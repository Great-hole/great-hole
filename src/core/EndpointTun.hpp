#pragma once

#include <cstddef>
#include <optional>
#include <span>
#include <string>

#include <boost/asio.hpp>
#include <boost/asio/posix/basic_descriptor.hpp>

#include "Endpoint.hpp"

namespace gh {

class Tun : public Endpoint {
public:
  struct Options {
    // std::nullopt keeps the system default TUN send buffer (no TUNSETSNDBUF ioctl).
    std::optional<int> SendBufferBytes;
    bool MultiQueue = false;
  };

  Tun(boost::asio::any_io_executor executor, std::string const& name);
  Tun(boost::asio::any_io_executor executor, std::string const& name, Options options);
  Tun(boost::asio::any_io_executor executor, std::string const& name, int tunFd);
  Tun(boost::asio::any_io_executor executor, std::string const& name, int tunFd, Options options);

  void SetSendBufferBytes(std::optional<int> bytes) noexcept { _SendBufferBytes = bytes; }
  [[nodiscard]] auto GetSendBufferBytes() const noexcept -> std::optional<int> { return _SendBufferBytes; }
  void SetMultiQueue(bool enable) noexcept { _MultiQueue = enable; }
  [[nodiscard]] auto IsMultiQueue() const noexcept -> bool { return _MultiQueue; }
  [[nodiscard]] auto AttachSteeringBpfFd(int bpfProgFd) -> ErrorCode;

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
  std::optional<int> _SendBufferBytes;
  bool _MultiQueue = false;
};

} // namespace gh
