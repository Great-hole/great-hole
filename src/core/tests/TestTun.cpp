#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include <boost/asio.hpp>
#include <boost/asio/posix/stream_descriptor.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointTun.hpp"
#include "ErrorCode.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "Packet.hpp"

using namespace gh;

namespace {

constexpr std::size_t kLargePayloadBytes = 65536;
constexpr std::size_t kDrainChunkBytes = 1024;
constexpr int kSmallSocketBufBytes = 4096;
constexpr int kCustomSendBufBytes = 4 * 1024 * 1024;

void RunEventLoop(boost::asio::io_context& ioContext) {
  ioContext.restart();
  ioContext.run();
}

} // namespace

TEST(TunTest, PartialWriteLoopsUntilCompleteUnderBackpressure) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  std::array<int, 2> fds{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds.data()), 0);

  const int smallBuf = kSmallSocketBufBytes;
  (void)::setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &smallBuf, sizeof(smallBuf));
  (void)::setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &smallBuf, sizeof(smallBuf));

  auto tun = std::make_shared<Tun>(ioContext.get_executor(), "tun_partial", fds[0]);
  boost::asio::posix::stream_descriptor peerStream(ioContext.get_executor(), fds[1]);
  peerStream.non_blocking(true);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await tun->Start());

    Packet largePacket(kLargePayloadBytes);
    auto outSpan = largePacket.Data();
    for (std::size_t idx = 0; idx < outSpan.size(); ++idx) {
      outSpan[idx] = static_cast<uint8_t>((idx * 131U + 17U) & 0xFFU);
    }

    Cancel cancel;
    std::vector<uint8_t> received;
    received.reserve(kLargePayloadBytes);

    auto readerFiber = current.Spawn("peer_reader", [&]() -> Omni::Fiber::Coroutine<void> {
      std::array<uint8_t, kDrainChunkBytes> chunk{};
      while (received.size() < kLargePayloadBytes) {
        auto [readErr, bytes] = co_await peerStream.async_read_some(boost::asio::buffer(chunk), cancel.AsioSlot()());
        EXPECT_FALSE(readErr);
        if (readErr || bytes == 0) {
          break;
        }
        received.insert(received.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(bytes));
      }
      co_return;
    });

    auto writerFiber = current.Spawn("tun_writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await tun->Write(largePacket, cancel);
      EXPECT_FALSE(writeErr);
      co_return;
    });

    co_await current.Join(writerFiber);
    co_await current.Join(readerFiber);

    EXPECT_EQ(received.size(), kLargePayloadBytes);
    if (received.size() == kLargePayloadBytes) {
      EXPECT_TRUE(std::ranges::equal(received, outSpan));
    }

    peerStream.close();
    EXPECT_FALSE(co_await tun->Stop());
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(ioContext);
  EXPECT_TRUE(testPassed);
}

TEST(TunTest, OptionsConfigurationAndTriggeredCancel) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  Tun defaultTun(ioContext.get_executor(), "tun_default");
  EXPECT_FALSE(defaultTun.GetSendBufferBytes().has_value());

  Tun configuredTun(ioContext.get_executor(), "tun_opt", Tun::Options{.SendBufferBytes = kCustomSendBufBytes});
  EXPECT_EQ(configuredTun.GetSendBufferBytes(), kCustomSendBufBytes);
  configuredTun.SetSendBufferBytes(std::nullopt);
  EXPECT_FALSE(configuredTun.GetSendBufferBytes().has_value());

  std::array<int, 2> fds{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds.data()), 0);
  auto tun = std::make_shared<Tun>(ioContext.get_executor(), "tun_cancel", fds[0],
                                   Tun::Options{.SendBufferBytes = kCustomSendBufBytes});
  EXPECT_EQ(tun->GetSendBufferBytes(), kCustomSendBufBytes);
  const int peerFd = fds[1];
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    EXPECT_FALSE(co_await tun->Start());

    Cancel triggeredCancel;
    triggeredCancel.Trigger();

    Packet pkt(32);
    EXPECT_EQ(co_await tun->Read(pkt, triggeredCancel), Error(AppErrorCategory::kOperationAborted));
    EXPECT_EQ(co_await tun->Write(pkt, triggeredCancel), Error(AppErrorCategory::kOperationAborted));

    ::close(peerFd);
    EXPECT_FALSE(co_await tun->Stop());
    testPassed = true;
    co_return;
  });

  RunEventLoop(ioContext);
  EXPECT_TRUE(testPassed);
}

TEST(TunTest, ReadBatchDrainsQueuedPacketsAndPreservesHeadroom) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  std::array<int, 2> fds{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds.data()), 0);
  auto tun = std::make_shared<Tun>(ioContext.get_executor(), "tun_batch", fds[0]);
  const int peerFd = fds[1];
  bool passed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    EXPECT_FALSE(co_await tun->Start());
    const std::string p1 = "alpha";
    const std::string p2 = "bravo";
    const std::string p3 = "charlie";
    EXPECT_EQ(::send(peerFd, p1.data(), p1.size(), 0), static_cast<ssize_t>(p1.size()));
    EXPECT_EQ(::send(peerFd, p2.data(), p2.size(), 0), static_cast<ssize_t>(p2.size()));
    EXPECT_EQ(::send(peerFd, p3.data(), p3.size(), 0), static_cast<ssize_t>(p3.size()));

    std::vector<Packet> batch;
    for (int i = 0; i < 4; ++i) {
      batch.emplace_back(64, 8);
    }
    std::size_t count = 0;
    Cancel cancel;
    EXPECT_FALSE(co_await tun->ReadBatch(batch, count, cancel));
    EXPECT_EQ(count, 3U);
    EXPECT_EQ(batch[0].FrontSpace(), 8U);
    EXPECT_EQ(batch[1].FrontSpace(), 8U);
    EXPECT_EQ(batch[2].FrontSpace(), 8U);
    EXPECT_EQ(std::string(batch[0].Data().begin(), batch[0].Data().end()), p1);
    EXPECT_EQ(std::string(batch[1].Data().begin(), batch[1].Data().end()), p2);
    EXPECT_EQ(std::string(batch[2].Data().begin(), batch[2].Data().end()), p3);

    ::close(peerFd);
    EXPECT_FALSE(co_await tun->Stop());
    passed = true;
    co_return;
  });

  RunEventLoop(ioContext);
  EXPECT_TRUE(passed);
}

TEST(TunTest, ReadAndReadBatchTranslateEofOnFirstPacketToEndOfStream) {
  boost::asio::io_context ioContext;
  Omni::Fiber::AsioExecutor executor(ioContext.get_executor());
  Omni::Fiber::Manager manager(executor);

  std::array<int, 2> fds{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds.data()), 0);
  auto tun = std::make_shared<Tun>(ioContext.get_executor(), "tun_eof", fds[0]);
  ::close(fds[1]);
  bool passed = false;

  manager.SpawnRoot("tun_eof_root", [&]() -> Omni::Fiber::Coroutine<void> {
    EXPECT_FALSE(co_await tun->Start());
    Cancel cancel;
    Packet p(64);
    EXPECT_EQ(co_await tun->Read(p, cancel), Error(AppErrorCategory::kEndOfStream));
    std::vector<Packet> batch(4);
    std::size_t n = 0;
    EXPECT_EQ(co_await tun->ReadBatch(batch, n, cancel), Error(AppErrorCategory::kEndOfStream));
    EXPECT_EQ(n, 0U);
    EXPECT_FALSE(co_await tun->Stop());
    passed = true;
    co_return;
  });

  RunEventLoop(ioContext);
  EXPECT_TRUE(passed);
}
