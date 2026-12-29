#include "EndpointTun.hpp"

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/log/trivial.hpp>

#include "ErrorCode.hpp"

namespace gh {

Tun::Tun(boost::asio::any_io_executor executor, std::string const& name) : Tun(executor, name, Options{}) {}

Tun::Tun(boost::asio::any_io_executor executor, std::string const& name, Options options)
    : _TunFileDescriptor(executor), _Name(name), _SendBufferBytes(options.SendBufferBytes),
      _MultiQueue(options.MultiQueue) {}

Tun::Tun(boost::asio::any_io_executor executor, std::string const& name, int tunFd)
    : Tun(executor, name, tunFd, Options{}) {}

Tun::Tun(boost::asio::any_io_executor executor, std::string const& name, int tunFd, Options options)
    : _TunFileDescriptor(executor), _Name(name), _SendBufferBytes(options.SendBufferBytes),
      _MultiQueue(options.MultiQueue) {
  if (_SendBufferBytes.has_value() && *_SendBufferBytes > 0) {
    int sndBuf = *_SendBufferBytes;
    // Best-effort tuning; do not fail if restricted by container/platform capabilities.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
    (void)::ioctl(tunFd, TUNSETSNDBUF, &sndBuf);
  }
  _TunFileDescriptor.assign(tunFd);
  _TunFileDescriptor.non_blocking(true);
}

auto Tun::GetName() const -> std::string {
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
  return std::format("Tun:{}[{}]", _Name,
                     const_cast<boost::asio::posix::stream_descriptor&>(_TunFileDescriptor).native_handle());
}

auto Tun::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_TunFileDescriptor.is_open()) {
    co_return ErrorCode{};
  }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
  const int tunFd = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC);
  if (tunFd < 0) {
    co_return ErrorCode(errno, std::system_category());
  }

  struct ifreq ifr{};
  // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-array-to-pointer-decay)
  std::strncpy(ifr.ifr_name, _Name.c_str(), IFNAMSIZ - 1);
  ifr.ifr_flags = static_cast<int16_t>(IFF_TUN | IFF_NO_PI | (_MultiQueue ? IFF_MULTI_QUEUE : 0));
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
  if (::ioctl(tunFd, TUNSETIFF, static_cast<void*>(&ifr)) < 0) {
    const int savedErrno = errno;
    ::close(tunFd);
    co_return ErrorCode(savedErrno, std::system_category());
  }

  if (_SendBufferBytes.has_value() && *_SendBufferBytes > 0) {
    int sndBuf = *_SendBufferBytes;
    // Best-effort tuning; do not fail startup if restricted by container/platform capabilities.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
    (void)::ioctl(tunFd, TUNSETSNDBUF, &sndBuf);
  }

  _TunFileDescriptor.assign(tunFd);
  _TunFileDescriptor.non_blocking(true);
  co_return ErrorCode{};
}

auto Tun::AttachSteeringBpfFd(int bpfProgFd) -> ErrorCode {
  if (!_TunFileDescriptor.is_open()) {
    return std::make_error_code(std::errc::bad_file_descriptor);
  }
#ifdef TUNSETSTEERINGEBPF
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
  if (::ioctl(_TunFileDescriptor.native_handle(), TUNSETSTEERINGEBPF, &bpfProgFd) < 0) {
    return ErrorCode(errno, std::system_category());
  }
  return ErrorCode{};
#else
  (void)bpfProgFd;
  return std::make_error_code(std::errc::operation_not_supported);
#endif
}

auto Tun::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  co_await _PipelineUsageCounter.WaitPipeline();
  _TunFileDescriptor.close();
  co_return ErrorCode{};
}

auto Tun::Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto [err, bytesTransferred] =
      co_await _TunFileDescriptor.async_read_some(boost::asio::mutable_buffer(packet), cancel.AsioSlot()());
  if (err == boost::asio::error::eof) {
    packet._Length = 0;
    co_return Error(AppErrorCategory::kEndOfStream);
  }
  packet._Length = bytesTransferred;
  co_return err;
}

auto Tun::ReadBatch(std::span<Packet> packets, std::size_t& packetsRead, Cancel& cancel)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  packetsRead = 0;
  if (packets.empty()) {
    co_return ErrorCode{};
  }
  auto err = co_await Read(packets[0], cancel);
  if (err) {
    co_return err;
  }
  packetsRead = 1;

  while (packetsRead < packets.size() && !cancel.IsTriggered()) {
    boost::system::error_code rawEc;
    const std::size_t bytes = _TunFileDescriptor.read_some(boost::asio::mutable_buffer(packets[packetsRead]), rawEc);
    if (rawEc) {
      if (rawEc == boost::asio::error::would_block || rawEc == boost::asio::error::try_again) {
        break;
      }
      if (rawEc == boost::asio::error::eof) {
        co_return Error(AppErrorCategory::kEndOfStream);
      }
      co_return ErrorCode(rawEc.value(), std::system_category());
    }
    packets[packetsRead]._Length = bytes;
    ++packetsRead;
  }
  co_return ErrorCode{};
}

auto Tun::Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  // Non-blocking TUN/stream descriptors can perform partial writes or transiently
  // report would_block under queue pressure; loop until all bytes are written to
  // prevent silent tail truncation in release builds.
  std::size_t done = 0;
  const auto dataSpan = packet.Data();
  while (done < dataSpan.size()) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    auto remaining = dataSpan.subspan(done);
    boost::system::error_code rawEc;
    const std::size_t syncBytes =
        _TunFileDescriptor.write_some(boost::asio::buffer(remaining.data(), remaining.size()), rawEc);
    if (!rawEc) {
      if (syncBytes == 0) {
        co_return Error(AppErrorCategory::kEndOfStream);
      }
      done += syncBytes;
      continue;
    }
    if (rawEc != boost::asio::error::would_block && rawEc != boost::asio::error::try_again) {
      co_return ErrorCode(rawEc.value(), std::system_category());
    }
    auto [err, bytesTransferred] = co_await _TunFileDescriptor.async_write_some(
        boost::asio::buffer(remaining.data(), remaining.size()), cancel.AsioSlot()());
    if (err) {
      if (err == boost::asio::error::would_block || err == boost::asio::error::try_again) {
        continue;
      }
      co_return err;
    }
    if (bytesTransferred == 0) {
      co_return Error(AppErrorCategory::kEndOfStream);
    }
    done += bytesTransferred;
  }
  co_return ErrorCode{};
}

} // namespace gh
