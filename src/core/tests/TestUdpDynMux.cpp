#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointUdpDynMux.hpp"
#include "EndpointUdpDynMuxProtocol.hpp"
#include "ErrorCode.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "OmniYield.hpp"
#include "Packet.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "TimeTravel.hpp"
#include "Utils/Overload.hpp"
#include "Utils/PacketBuilder.hpp"
#include "Utils/ToC.hpp"

using boost::asio::ip::udp;
using namespace gh;

namespace {

struct TestTarget : public UdpDynMux::ChannelNotificationTarget {};

class CountingNotification : public UdpDynMux::ChannelNotification {
public:
  auto OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
    ++EstablishedCount;
    co_return;
  }

  auto OnChannelClosed(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
    ++ClosedCount;
    co_return;
  }

  int EstablishedCount = 0;
  int ClosedCount = 0;
};

class AsioWarpListener : public Omni::TimeTravel::IWarpListener {
public:
  explicit AsioWarpListener(boost::asio::io_context& io) : _Io(io) {}

  void OnPreWarp() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_prepare);
#endif
  }

  void OnPostWarpParent() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_parent);
#endif
  }

  void OnPostWarpChild() override {
#ifndef _WIN32
    _Io.notify_fork(boost::asio::io_context::fork_child);
#endif
    boost::asio::post(_Io, [] {});
    auto dummyTimer = std::make_shared<boost::asio::steady_timer>(_Io);
    dummyTimer->expires_at(std::chrono::steady_clock::time_point::min());
    dummyTimer->async_wait([dummyTimer](const std::error_code&) {});
  }

private:
  boost::asio::io_context& _Io;
};

struct ParsedInitiate {
  UdpDynMux::PskType Psk{};
  uint16_t RxId = 0;
  uint16_t PeerRxId = 0;
};

struct InitiateWireParams {
  UdpDynMux::PskType Psk{};
  uint16_t SenderRxId = 0;
  uint16_t TargetRxId = 0;
};

constexpr size_t kInitiateWireSize = 27;
constexpr size_t kRxBufSize = 256;
constexpr int kMaxYieldSpins = 16;

auto BuildInitiateWire(const InitiateWireParams& params) -> std::array<uint8_t, kInitiateWireSize> {
  std::array<uint8_t, 27> buf{};
  PacketBuilder<UdpDynMuxProto::PacketUdpDynMux, 0> builder(buf);
  builder(ToC<UdpDynMuxProto::EnumChannel::kControlChannel>())(ToC<UdpDynMuxProto::MsgType::kInitiate>())(
      std::span<const uint8_t, UdpDynMux::kPskSize>(params.Psk), params.SenderRxId, params.TargetRxId,
      UdpDynMuxProto::kMajorVersion, UdpDynMuxProto::kMinorVersion, UdpDynMuxProto::kPatchVersion);
  return buf;
}

auto ParseInitiateWire(std::span<const uint8_t> data) -> std::optional<ParsedInitiate> {
  if (!UdpDynMuxProto::PacketUdpDynMux::Validate(data)) {
    return std::nullopt;
  }
  return PacketParser<std::optional<ParsedInitiate>, UdpDynMuxProto::PacketUdpDynMux, 0>{data}(
             Overload{
                 [](C<UdpDynMuxProto::EnumChannel::kControlChannel>) -> auto {
                   return Overload{
                       [](C<UdpDynMuxProto::MsgType::kInitiate>) -> auto {
                         return [](auto pskSpan, auto rxId, auto peerRxId, auto /*major*/, auto /*minor*/,
                                   auto /*patch*/) -> std::optional<ParsedInitiate> {
                           ParsedInitiate out;
                           std::ranges::copy(pskSpan, out.Psk.begin());
                           out.RxId = rxId;
                           out.PeerRxId = peerRxId;
                           return out;
                         };
                       },
                       [](C<UdpDynMuxProto::MsgType::kInitiateFail>) -> auto {
                         return [](auto&&...) -> std::optional<ParsedInitiate> { return std::nullopt; };
                       },
                       [](C<UdpDynMuxProto::MsgType::kKeepalive>) -> auto {
                         return [](auto&&...) -> std::optional<ParsedInitiate> { return std::nullopt; };
                       },
                       [](C<UdpDynMuxProto::MsgType::kInvalidPsk>) -> auto {
                         return [](auto&&...) -> std::optional<ParsedInitiate> { return std::nullopt; };
                       },
                       [](C<UdpDynMuxProto::MsgType::kInvalidAddress>) -> auto {
                         return [](auto&&...) -> std::optional<ParsedInitiate> { return std::nullopt; };
                       },
                       [](C<UdpDynMuxProto::MsgType::kInvalidChannel>) -> auto {
                         return [](auto&&...) -> std::optional<ParsedInitiate> { return std::nullopt; };
                       },
                       [](UdpDynMuxProto::MsgType) -> std::optional<ParsedInitiate> { return std::nullopt; },
                   };
                 },
                 [](UdpDynMuxProto::EnumChannel) -> std::optional<ParsedInitiate> { return std::nullopt; },
             })
      .Value();
}

void RunEventLoop(boost::asio::io_context& io) {
  io.restart();
  io.run();
}

} // namespace

TEST(UdpDynMuxTest, SuccessfulChannelCreationAndDataTransfer) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev1 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto dev2 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err1 = co_await dev1->Start();
    EXPECT_FALSE(err1);
    auto err2 = co_await dev2->Start();
    EXPECT_FALSE(err2);

    UdpDynMux::PskType psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

    TestTarget target1;
    TestTarget target2;

    auto ch1 = co_await dev1->CreateChannel(psk, target1);
    EXPECT_NE(ch1, nullptr);

    auto resolver = std::make_shared<ResolverStaticEndpoint>(dev1->LocalEndpoint());
    auto ch2 = co_await dev2->CreateChannel(psk, target2, resolver);
    EXPECT_NE(ch2, nullptr);

    Cancel cancelObj;
    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer waitTimer(io.get_executor());
    waitTimer.expires_after(std::chrono::milliseconds(20));
    co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    co_await Omni::Fiber::OmniYield();

    Packet p1;
    std::string msg1 = "Hello Symmetric Mux!";
    p1._Offset = 2;
    std::copy(msg1.begin(), msg1.end(), p1._Data.begin() + p1._Offset);
    p1._Length = msg1.size();

    bool writeCompleted = false;
    bool readCompleted = false;

    auto writeFiber = current.Spawn("writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await ch2->Write(p1, cancelObj);
      EXPECT_FALSE(writeErr);
      writeCompleted = true;
      co_return;
    });

    auto readFiber = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet rxP;
      auto readErr = co_await ch1->Read(rxP, cancelObj);
      EXPECT_FALSE(readErr);
      std::string rxMsg(rxP._Data.begin() + rxP._Offset, rxP._Data.begin() + rxP._Offset + rxP._Length);
      EXPECT_EQ(rxMsg, msg1);
      readCompleted = true;
      co_return;
    });

    co_await current.Join(writeFiber);
    co_await current.Join(readFiber);

    EXPECT_TRUE(writeCompleted);
    EXPECT_TRUE(readCompleted);

    Packet p2;
    std::string msg2 = "Reply Symmetric!";
    p2._Offset = 2;
    std::copy(msg2.begin(), msg2.end(), p2._Data.begin() + p2._Offset);
    p2._Length = msg2.size();

    bool replyWriteCompleted = false;
    bool replyReadCompleted = false;

    auto replyWriteFiber = current.Spawn("reply_writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await ch1->Write(p2, cancelObj);
      EXPECT_FALSE(writeErr);
      replyWriteCompleted = true;
      co_return;
    });

    auto replyReadFiber = current.Spawn("reply_reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet rxP;
      auto readErr = co_await ch2->Read(rxP, cancelObj);
      EXPECT_FALSE(readErr);
      std::string rxMsg(rxP._Data.begin() + rxP._Offset, rxP._Data.begin() + rxP._Offset + rxP._Length);
      EXPECT_EQ(rxMsg, msg2);
      replyReadCompleted = true;
      co_return;
    });

    co_await current.Join(replyWriteFiber);
    co_await current.Join(replyReadFiber);

    EXPECT_TRUE(replyWriteCompleted);
    EXPECT_TRUE(replyReadCompleted);

    co_await dev1->Stop();
    co_await dev2->Stop();

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, SimultaneousConnectionStart) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev1 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto dev2 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err1 = co_await dev1->Start();
    EXPECT_FALSE(err1);
    auto err2 = co_await dev2->Start();
    EXPECT_FALSE(err2);

    UdpDynMux::PskType psk = {9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9};

    auto res1 = std::make_shared<ResolverStaticEndpoint>(dev2->LocalEndpoint());
    auto res2 = std::make_shared<ResolverStaticEndpoint>(dev1->LocalEndpoint());

    TestTarget target1;
    TestTarget target2;

    auto ch1 = co_await dev1->CreateChannel(psk, target1, res1);
    auto ch2 = co_await dev2->CreateChannel(psk, target2, res2);

    EXPECT_NE(ch1, nullptr);
    EXPECT_NE(ch2, nullptr);

    Cancel cancelObj;
    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer timer(io.get_executor());
    timer.expires_after(std::chrono::milliseconds(20));
    co_await timer.async_wait(Omni::Fiber::AsioUseFiber);
    co_await Omni::Fiber::OmniYield();

    Packet p1;
    std::string msg1 = "Simultaneous!";
    p1._Offset = 2;
    std::copy(msg1.begin(), msg1.end(), p1._Data.begin() + p1._Offset);
    p1._Length = msg1.size();

    bool writeCompleted = false;
    bool readCompleted = false;

    auto writeFiber = current.Spawn("writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await ch1->Write(p1, cancelObj);
      EXPECT_FALSE(writeErr);
      writeCompleted = true;
      co_return;
    });

    auto readFiber = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet rxP;
      auto readErr = co_await ch2->Read(rxP, cancelObj);
      EXPECT_FALSE(readErr);
      std::string rxMsg(rxP._Data.begin() + rxP._Offset, rxP._Data.begin() + rxP._Offset + rxP._Length);
      EXPECT_EQ(rxMsg, msg1);
      readCompleted = true;
      co_return;
    });

    co_await current.Join(writeFiber);
    co_await current.Join(readFiber);

    EXPECT_TRUE(writeCompleted);
    EXPECT_TRUE(readCompleted);

    co_await dev1->Stop();
    co_await dev2->Stop();

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, AddressMigration) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev1 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto dev2 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err1 = co_await dev1->Start();
    EXPECT_FALSE(err1);
    auto err2 = co_await dev2->Start();
    EXPECT_FALSE(err2);

    UdpDynMux::PskType psk = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};

    TestTarget target1;
    TestTarget target2;
    auto ch1 = co_await dev1->CreateChannel(psk, target1);
    auto res2 = std::make_shared<ResolverStaticEndpoint>(dev1->LocalEndpoint());
    auto ch2 = co_await dev2->CreateChannel(psk, target2, res2);

    Cancel cancelObj;
    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer waitTimer(io.get_executor());
    waitTimer.expires_after(std::chrono::milliseconds(20));
    co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    co_await Omni::Fiber::OmniYield();

    Packet p1;
    std::string msg1 = "Init Migration!";
    p1._Offset = 2;
    std::copy(msg1.begin(), msg1.end(), p1._Data.begin() + p1._Offset);
    p1._Length = msg1.size();

    auto initialWriter = current.Spawn("writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await ch2->Write(p1, cancelObj);
      EXPECT_FALSE(writeErr);
      co_return;
    });

    Packet rxP;
    auto readErr = co_await ch1->Read(rxP, cancelObj);
    EXPECT_FALSE(readErr);
    co_await current.Join(initialWriter);

    auto dev2New =
        std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto err3 = co_await dev2New->Start();
    EXPECT_FALSE(err3);

    TestTarget target2New;
    auto ch2New = co_await dev2New->CreateChannel(psk, target2New, res2);

    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer waitTimer2(io.get_executor());
    waitTimer2.expires_after(std::chrono::milliseconds(20));
    co_await waitTimer2.async_wait(Omni::Fiber::AsioUseFiber);
    co_await Omni::Fiber::OmniYield();

    Packet p2;
    std::string msg2 = "Migrated Packet!";
    p2._Offset = 2;
    std::copy(msg2.begin(), msg2.end(), p2._Data.begin() + p2._Offset);
    p2._Length = msg2.size();

    bool migrateReadPassed = false;
    auto readFiber = current.Spawn("mig_reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet rxP2;
      auto readErr2 = co_await ch1->Read(rxP2, cancelObj);
      EXPECT_FALSE(readErr2);
      std::string rxMsg2(rxP2._Data.begin() + rxP2._Offset, rxP2._Data.begin() + rxP2._Offset + rxP2._Length);
      EXPECT_EQ(rxMsg2, msg2);
      migrateReadPassed = true;
      co_return;
    });

    auto migrateWriter = current.Spawn("mig_writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await ch2New->Write(p2, cancelObj);
      EXPECT_FALSE(writeErr);
      co_return;
    });

    co_await current.Join(readFiber);
    co_await current.Join(migrateWriter);
    EXPECT_TRUE(migrateReadPassed);

    co_await dev1->Stop();
    co_await dev2->Stop();
    co_await dev2New->Stop();

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, ReadCancellation) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto server =
      std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err = co_await server->Start();
    EXPECT_FALSE(err);

    UdpDynMux::PskType psk = {5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5};
    TestTarget target;
    auto channel = co_await server->CreateChannel(psk, target);
    EXPECT_NE(channel, nullptr);

    Cancel cancelObj;
    bool readCompleted = false;
    ErrorCode readErrResult;

    auto readFiber = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet receivePacket;
      readErrResult = co_await channel->Read(receivePacket, cancelObj);
      readCompleted = true;
      co_return;
    });

    auto interrupterFiber = current.Spawn("interrupter", [&]() -> Omni::Fiber::Coroutine<void> {
      cancelObj.Trigger();
      co_return;
    });

    co_await current.Join(readFiber);
    co_await current.Join(interrupterFiber);

    EXPECT_TRUE(readCompleted);
    EXPECT_EQ(readErrResult, Error(AppErrorCategory::kOperationAborted));

    co_await server->Stop();

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, WriteCancellation) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto server =
      std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err = co_await server->Start();
    EXPECT_FALSE(err);

    UdpDynMux::PskType psk = {6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6};
    TestTarget target;
    auto channel = co_await server->CreateChannel(psk, target);
    EXPECT_NE(channel, nullptr);

    Cancel cancelObj;
    cancelObj.Trigger();

    Packet sendPacket;
    std::string testMsg = "Cancel dynamic write";
    sendPacket._Offset = 2;
    std::copy(testMsg.begin(), testMsg.end(), sendPacket._Data.begin() + sendPacket._Offset);
    sendPacket._Length = testMsg.size();

    auto writeErr = co_await channel->Write(sendPacket, cancelObj);
    EXPECT_EQ(writeErr, Error(AppErrorCategory::kOperationAborted));

    co_await server->Stop();

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, InvalidChannelAndRenegotiation) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev1 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto dev2 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err1 = co_await dev1->Start();
    EXPECT_FALSE(err1);
    auto err2 = co_await dev2->Start();
    EXPECT_FALSE(err2);

    UdpDynMux::PskType psk = {8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8};

    TestTarget target1;
    TestTarget target2;

    auto ch1 = co_await dev1->CreateChannel(psk, target1);
    EXPECT_NE(ch1, nullptr);

    auto resolver = std::make_shared<ResolverStaticEndpoint>(dev1->LocalEndpoint());
    auto ch2 = co_await dev2->CreateChannel(psk, target2, resolver);
    EXPECT_NE(ch2, nullptr);

    Cancel cancelObj;
    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer waitTimer(io.get_executor());
    waitTimer.expires_after(std::chrono::milliseconds(20));
    co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    co_await Omni::Fiber::OmniYield();

    Packet p1;
    std::string msg1 = "Hello Symmetric Mux!";
    p1._Offset = 2;
    std::copy(msg1.begin(), msg1.end(), p1._Data.begin() + p1._Offset);
    p1._Length = msg1.size();
    auto writeFiber = current.Spawn("writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await ch2->Write(p1, cancelObj);
      EXPECT_FALSE(writeErr);
      co_return;
    });

    Packet rxP;
    auto readErr = co_await ch1->Read(rxP, cancelObj);
    EXPECT_FALSE(readErr);
    co_await current.Join(writeFiber);

    auto dev1Port = dev1->LocalEndpoint().port();
    co_await dev1->Stop();

    auto dev1New = std::make_shared<UdpDynMux>(io.get_executor(),
                                               udp::endpoint(boost::asio::ip::address_v6::loopback(), dev1Port));
    auto err3 = co_await dev1New->Start();
    EXPECT_FALSE(err3);

    TestTarget target1New;
    auto ch1New = co_await dev1New->CreateChannel(psk, target1New);
    EXPECT_NE(ch1New, nullptr);

    Packet p_dummy;
    p_dummy._Offset = 2;
    p_dummy._Length = 0;
    co_await ch2->Write(p_dummy, cancelObj);

    co_await Omni::Fiber::OmniYield();
    for (int i = 0; i < 200; ++i) {
      if (ch2->GetChannelState() == UdpDynMux::Channel::State::kRunning &&
          ch1New->GetChannelState() == UdpDynMux::Channel::State::kRunning) {
        break;
      }
      boost::asio::steady_timer waitTimer2(io.get_executor());
      waitTimer2.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer2.async_wait(Omni::Fiber::AsioUseFiber);
    }
    co_await Omni::Fiber::OmniYield();

    Packet p2;
    std::string msg2 = "Renegotiated Data!";
    p2._Offset = 2;
    std::copy(msg2.begin(), msg2.end(), p2._Data.begin() + p2._Offset);
    p2._Length = msg2.size();
    Cancel cancelObj2;

    auto renegWriter = current.Spawn("reneg_writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr2 = co_await ch2->Write(p2, cancelObj2);
      EXPECT_FALSE(writeErr2) << "writeErr2: " << writeErr2.message();
      co_return;
    });

    auto renegReader = current.Spawn("reneg_reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet rxP2;
      auto readErr2 = co_await ch1New->Read(rxP2, cancelObj2);
      EXPECT_FALSE(readErr2) << "readErr2: " << readErr2.message();
      std::string rxMsg(rxP2._Data.begin() + rxP2._Offset, rxP2._Data.begin() + rxP2._Offset + rxP2._Length);
      EXPECT_EQ(rxMsg, msg2);
    });

    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer waitTimer3(io.get_executor());
    waitTimer3.expires_after(std::chrono::milliseconds(200));
    co_await waitTimer3.async_wait(Omni::Fiber::AsioUseFiber);
    cancelObj2.Trigger();
    co_await Omni::Fiber::OmniYield();

    co_await current.Join(renegReader);
    co_await current.Join(renegWriter);

    co_await dev1New->Stop();
    co_await dev2->Stop();

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, IncompatibleVersionNegotiation) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err = co_await dev->Start();
    EXPECT_FALSE(err);

    UdpDynMux::PskType psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    TestTarget target;
    auto ch = co_await dev->CreateChannel(psk, target);
    EXPECT_NE(ch, nullptr);

    // Create a raw UDP socket to act as the incompatible client
    udp::socket rawSocket(io);
    rawSocket.open(udp::v6());
    rawSocket.bind(udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

    // Prepare incompatible INITIATE packet (Major = 99, Minor = 0)
    std::array<uint8_t, 27> badInit{};
    badInit[0] = 0;
    badInit[1] = 0;
    badInit[2] = 0x01; // MsgType::kInitiate
    std::copy(psk.begin(), psk.end(), badInit.begin() + 3);
    // My Rx Channel ID = 1234
    badInit[19] = 0x04;
    badInit[20] = 0xD2;
    // Peer Rx Channel ID = server's localRxId
    uint16_t localRxId = ch->GetLocalRxId();
    badInit[21] = (localRxId >> 8) & 0xff;
    badInit[22] = localRxId & 0xff;
    // Version: Major 99, Minor 0, Patch 0
    badInit[23] = 99;
    badInit[24] = 0;
    badInit[25] = 0;
    badInit[26] = 0;

    // Send it to the server
    co_await rawSocket.async_send_to(boost::asio::buffer(badInit), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // Receive the expected response
    std::array<uint8_t, 100> rxBuf{};
    udp::endpoint sender;
    auto [recvErr, bytes] =
        co_await rawSocket.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(recvErr);
    EXPECT_EQ(bytes, 23); // INITIATE_FAIL size is 23 bytes
    EXPECT_EQ(rxBuf[0], 0);
    EXPECT_EQ(rxBuf[1], 0);
    EXPECT_EQ(rxBuf[2], 0x02); // MsgType::kInitiateFail
    EXPECT_EQ(rxBuf[19], 1);   // Major Version
    EXPECT_EQ(rxBuf[20], 0);   // Minor Version
    EXPECT_EQ(rxBuf[21], 0);   // Patch Version MSB
    EXPECT_EQ(rxBuf[22], 0);   // Patch Version LSB

    // The channel should stop because of incompatible version.
    // Wait for the channel to transition to kFinished.
    boost::asio::steady_timer waitTimer2(io.get_executor());
    for (int i = 0; i < 50; ++i) {
      if (ch->GetState() == ServiceBase::State::kFinished || ch->GetState() == ServiceBase::State::kError) {
        break;
      }
      waitTimer2.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer2.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(ch->GetState(), ServiceBase::State::kFinished);

    co_await dev->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, KeepaliveRttHandshake) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err = co_await dev->Start();
    EXPECT_FALSE(err);

    UdpDynMux::PskType psk = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    TestTarget target;
    auto ch = co_await dev->CreateChannel(psk, target);
    EXPECT_NE(ch, nullptr);

    udp::socket rawSocket(io);
    rawSocket.open(udp::v6());
    rawSocket.bind(udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

    uint16_t clientRxId = 5555;
    uint16_t serverRxId = ch->GetLocalRxId();

    // Phase 1: Establish the channel (Negotiation)
    std::array<uint8_t, 27> initMsg{};
    initMsg[0] = 0;
    initMsg[1] = 0;
    initMsg[2] = 0x01; // MsgType::kInitiate
    std::copy(psk.begin(), psk.end(), initMsg.begin() + 3);
    initMsg[19] = (clientRxId >> 8) & 0xff;
    initMsg[20] = clientRxId & 0xff;
    initMsg[21] = 0;
    initMsg[22] = 0;
    initMsg[23] = UdpDynMuxProto::kMajorVersion;
    initMsg[24] = UdpDynMuxProto::kMinorVersion;
    initMsg[25] = (UdpDynMuxProto::kPatchVersion >> 8) & 0xff;
    initMsg[26] = UdpDynMuxProto::kPatchVersion & 0xff;

    co_await rawSocket.async_send_to(boost::asio::buffer(initMsg), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // Receive server's initiate
    std::array<uint8_t, 100> rxBuf{};
    udp::endpoint sender;
    auto [recvErr, bytes] =
        co_await rawSocket.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(recvErr);
    EXPECT_EQ(bytes, 27);
    EXPECT_EQ(rxBuf[2], 0x01);

    // Send final initiate with serverRxId populated
    initMsg[21] = (serverRxId >> 8) & 0xff;
    initMsg[22] = serverRxId & 0xff;
    co_await rawSocket.async_send_to(boost::asio::buffer(initMsg), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // OmniYield to let the server transition to kRunning
    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer waitTimer(io.get_executor());
    waitTimer.expires_after(std::chrono::milliseconds(20));
    co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);

    // Phase 2: Send Keepalive Ping (Packet 1)
    std::array<uint8_t, 20> pingMsg{};
    pingMsg[0] = 0;
    pingMsg[1] = 0;
    pingMsg[2] = 0x03; // MsgType::kKeepalive
    std::copy(psk.begin(), psk.end(), pingMsg.begin() + 3);
    pingMsg[19] = 0x01; // Ping=1, Pong=0

    co_await rawSocket.async_send_to(boost::asio::buffer(pingMsg), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // Receive Packet 2 from server (should be Ping=1, Pong=1)
    auto [recvErr2, bytes2] =
        co_await rawSocket.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(recvErr2);
    EXPECT_EQ(bytes2, 20);
    EXPECT_EQ(rxBuf[2], 0x03);
    EXPECT_EQ(rxBuf[19], 0x03); // Ping=1, Pong=1

    // Send Packet 3 to server (Ping=0, Pong=1)
    std::array<uint8_t, 20> pongMsg{};
    pongMsg[0] = 0;
    pongMsg[1] = 0;
    pongMsg[2] = 0x03;
    std::copy(psk.begin(), psk.end(), pongMsg.begin() + 3);
    pongMsg[19] = 0x02; // Ping=0, Pong=1

    co_await rawSocket.async_send_to(boost::asio::buffer(pongMsg), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // OmniYield to let the server process Packet 3 and measure RTT
    co_await Omni::Fiber::OmniYield();

    // Verify server does not send any further keepalive packets
    boost::asio::steady_timer checkTimer(io.get_executor());
    checkTimer.expires_after(std::chrono::milliseconds(20));
    co_await checkTimer.async_wait(Omni::Fiber::AsioUseFiber);
    EXPECT_EQ(rawSocket.available(), 0);

    co_await dev->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, InvalidAddressAndRenegotiation) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev1 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto dev2 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err1 = co_await dev1->Start();
    EXPECT_FALSE(err1);
    auto err2 = co_await dev2->Start();
    EXPECT_FALSE(err2);

    UdpDynMux::PskType psk = {8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8};

    TestTarget target1;
    TestTarget target2;

    auto ch1 = co_await dev1->CreateChannel(psk, target1);
    EXPECT_NE(ch1, nullptr);

    auto resolver = std::make_shared<ResolverStaticEndpoint>(dev1->LocalEndpoint());
    auto ch2 = co_await dev2->CreateChannel(psk, target2, resolver);
    EXPECT_NE(ch2, nullptr);

    Cancel cancelObj;
    // Wait for negotiation to complete
    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer waitTimer(io.get_executor());
    waitTimer.expires_after(std::chrono::milliseconds(20));
    co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    co_await Omni::Fiber::OmniYield();

    // Verify bidirectional communication works first
    Packet p1;
    std::string msg1 = "Hello Mux!";
    p1._Offset = 2;
    std::copy(msg1.begin(), msg1.end(), p1._Data.begin() + p1._Offset);
    p1._Length = msg1.size();
    auto writeFiber = current.Spawn("writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await ch2->Write(p1, cancelObj);
      EXPECT_FALSE(writeErr);
      co_return;
    });

    Packet rxP;
    auto readErr = co_await ch1->Read(rxP, cancelObj);
    EXPECT_FALSE(readErr);
    co_await current.Join(writeFiber);

    // --- Part 1: Verify Dev 1 sends INVALID_ADDRESS when receiving data from unrecognized address ---
    udp::socket rawSocket(io);
    rawSocket.open(udp::v6());
    rawSocket.bind(udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

    // Send a data packet to Dev 1 with channel ID ch1->GetLocalRxId() from rawSocket
    std::array<uint8_t, 10> dataPkt{};
    dataPkt[0] = (ch1->GetLocalRxId() >> 8) & 0xff;
    dataPkt[1] = ch1->GetLocalRxId() & 0xff;
    dataPkt[2] = 'A';
    dataPkt[3] = 'B';

    co_await rawSocket.async_send_to(boost::asio::buffer(dataPkt), dev1->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // Expect INVALID_ADDRESS back on rawSocket
    std::array<uint8_t, 100> rxBuf{};
    udp::endpoint sender;
    auto [recvErr, bytes] =
        co_await rawSocket.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(recvErr);
    EXPECT_EQ(bytes, 5); // INVALID_ADDRESS is 5 bytes
    EXPECT_EQ(rxBuf[0], 0);
    EXPECT_EQ(rxBuf[1], 0);
    EXPECT_EQ(rxBuf[2], 0x0B); // MsgType::kInvalidAddress
    uint16_t reportedChannelId = (rxBuf[3] << 8) | rxBuf[4];
    EXPECT_EQ(reportedChannelId, ch1->GetLocalRxId());

    // --- Part 2: Verify Dev 2 transitions to kNegotiating without clearing _Peer when receiving INVALID_ADDRESS ---
    std::array<uint8_t, 5> invalidAddrPkt{};
    invalidAddrPkt[0] = 0;
    invalidAddrPkt[1] = 0;
    invalidAddrPkt[2] = 0x0B; // MsgType::kInvalidAddress
    // Channel ID matches ch2->GetRemoteRxId() (which is ch1->GetLocalRxId())
    invalidAddrPkt[3] = (ch2->GetRemoteRxId() >> 8) & 0xff;
    invalidAddrPkt[4] = ch2->GetRemoteRxId() & 0xff;

    // Send INVALID_ADDRESS to Dev 2 pretending to be Dev 1
    Packet dev1ErrPkt;
    dev1ErrPkt._Offset = 0;
    std::copy(invalidAddrPkt.begin(), invalidAddrPkt.end(), dev1ErrPkt._Data.begin());
    dev1ErrPkt._Length = invalidAddrPkt.size();

    Cancel c;
    auto writeErr = co_await dev1->WriteTo(dev2->LocalEndpoint(), dev1ErrPkt, c);
    EXPECT_FALSE(writeErr);

    // Wait for Dev 2 to receive the packet and transition
    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer waitTimer2(io.get_executor());
    waitTimer2.expires_after(std::chrono::milliseconds(20));
    co_await waitTimer2.async_wait(Omni::Fiber::AsioUseFiber);

    // Verify Dev 2 is in negotiating state and sends INITIATE to Dev 1
    Packet p2;
    std::string msg2 = "Renegotiated Mux!";
    p2._Offset = 2;
    std::copy(msg2.begin(), msg2.end(), p2._Data.begin() + p2._Offset);
    p2._Length = msg2.size();

    auto writeFiber2 = current.Spawn("writer2", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr2 = co_await ch2->Write(p2, cancelObj);
      EXPECT_FALSE(writeErr2);
      co_return;
    });

    Packet rxP2;
    auto readErr2 = co_await ch1->Read(rxP2, cancelObj);
    EXPECT_FALSE(readErr2);
    co_await current.Join(writeFiber2);

    co_await dev1->Stop();
    co_await dev2->Stop();

    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, RemoveChannel) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err = co_await dev->Start();
    EXPECT_FALSE(err);

    UdpDynMux::PskType psk = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    TestTarget target;
    auto ch = co_await dev->CreateChannel(psk, target);
    EXPECT_NE(ch, nullptr);

    co_await dev->RemoveChannel(ch);

    co_await dev->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, NegotiatingDoesNotPrematurelyRunOnRepeatedZeroInitiate) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  Omni::TimeTravel::Client timeClient;
  AsioWarpListener listener(io);
  timeClient.RegisterListener(listener);

  CountingNotification notifications;
  auto dev1 = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0),
                                          notifications);
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await dev1->Start());

    UdpDynMux::PskType psk = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6};
    TestTarget target1;
    auto ch1 = co_await dev1->CreateChannel(psk, target1);
    EXPECT_NE(ch1, nullptr);

    udp::socket peerSock(io, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    constexpr uint16_t kPeerRx = 12345;
    auto initZero = BuildInitiateWire({.Psk = psk, .SenderRxId = kPeerRx, .TargetRxId = 0});

    // 1st zero-PeerRxId initiate: responder learns peer RxId and replies, but stays kNegotiating.
    co_await peerSock.async_send_to(boost::asio::buffer(initZero), dev1->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    std::array<uint8_t, kRxBufSize> rxBuf{};
    udp::endpoint sender;
    auto [rxErr1, n1] =
        co_await peerSock.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(rxErr1);
    auto reply1 = ParseInitiateWire(std::span<const uint8_t>(rxBuf.data(), n1));
    EXPECT_TRUE(reply1.has_value());
    if (!reply1.has_value()) {
      co_return;
    }
    EXPECT_EQ(reply1->PeerRxId, kPeerRx);
    uint16_t dev1Rx = reply1->RxId;
    EXPECT_NE(dev1Rx, 0);
    EXPECT_EQ(ch1->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);
    EXPECT_EQ(notifications.EstablishedCount, 0);

    // Verify _SkipNextNegotiateSend suppressed any immediate duplicate probe prior to backoff expiry.
    co_await Omni::Fiber::OmniYield();
    timeClient.FastForward(std::chrono::milliseconds(100));
    co_await Omni::Fiber::OmniYield();
    EXPECT_EQ(peerSock.available(), 0U);

    // 2nd zero-PeerRxId initiate (simulating lost reply1 + client retransmit): must still NOT enter kRunning.
    co_await peerSock.async_send_to(boost::asio::buffer(initZero), dev1->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    auto [rxErr2, n2] =
        co_await peerSock.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(rxErr2);
    auto reply2 = ParseInitiateWire(std::span<const uint8_t>(rxBuf.data(), n2));
    EXPECT_TRUE(reply2.has_value());
    if (!reply2.has_value()) {
      co_return;
    }
    EXPECT_EQ(reply2->PeerRxId, kPeerRx);
    EXPECT_EQ(ch1->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);
    EXPECT_EQ(notifications.EstablishedCount, 0);

    Cancel cancelObj;
    std::string msg = "Hello!";
    Packet blockedPkt(msg.size());
    std::ranges::copy(msg, reinterpret_cast<char*>(blockedPkt.Data().data()));
    auto preWriteErr = co_await ch1->Write(blockedPkt, cancelObj);
    EXPECT_EQ(preWriteErr, Error(AppMinorErrorCategory::kInvalidPacketSession));

    // 3rd packet echoes dev1Rx -> completes 3-way handshake with zero further initiate ping-pong.
    auto initDone = BuildInitiateWire({.Psk = psk, .SenderRxId = kPeerRx, .TargetRxId = dev1Rx});
    co_await peerSock.async_send_to(boost::asio::buffer(initDone), dev1->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    for (int spin = 0; spin < kMaxYieldSpins && ch1->GetChannelState() != UdpDynMux::Channel::State::kRunning; ++spin) {
      co_await Omni::Fiber::OmniYield();
    }
    EXPECT_EQ(ch1->GetChannelState(), UdpDynMux::Channel::State::kRunning);
    EXPECT_EQ(notifications.EstablishedCount, 1);
    EXPECT_EQ(notifications.ClosedCount, 0);
    EXPECT_EQ(peerSock.available(), 0U);

    Packet okPkt(msg.size());
    std::ranges::copy(msg, reinterpret_cast<char*>(okPkt.Data().data()));
    auto okWriteErr = co_await ch1->Write(okPkt, cancelObj);
    EXPECT_FALSE(okWriteErr);

    auto [rxErrData, dataBytes] =
        co_await peerSock.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(rxErrData);
    EXPECT_EQ(dataBytes, 2 + msg.size());
    uint16_t wireChannel = static_cast<uint16_t>((static_cast<uint16_t>(rxBuf[0]) << 8) | rxBuf[1]);
    EXPECT_EQ(wireChannel, kPeerRx);

    peerSock.close();
    co_await dev1->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, LateZeroPeerRxInitiateDoesNotDeadlock) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  CountingNotification notifications;
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    udp::socket rawPeer(io, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto resolver = std::make_shared<ResolverStaticEndpoint>(rawPeer.local_endpoint());

    auto dev2 = std::make_shared<UdpDynMux>(io.get_executor(),
                                            udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), notifications);
    EXPECT_FALSE(co_await dev2->Start());

    UdpDynMux::PskType psk = {7, 7, 7, 7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    TestTarget target2;
    auto ch2 = co_await dev2->CreateChannel(psk, target2, resolver);
    EXPECT_NE(ch2, nullptr);

    std::array<uint8_t, kRxBufSize> rxBuf{};
    udp::endpoint sender;
    auto [rawErr1, n1] =
        co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(rawErr1);
    auto init1 = ParseInitiateWire(std::span<const uint8_t>(rxBuf.data(), n1));
    EXPECT_TRUE(init1.has_value());
    if (!init1.has_value()) {
      co_return;
    }
    EXPECT_EQ(init1->PeerRxId, 0);
    uint16_t dev2Rx = init1->RxId;

    // Peer replies with matched dev2Rx -> ch2 enters kRunning and replies INITIATE(dev2Rx, kRawPeerRx).
    constexpr uint16_t kRawPeerRx = 0x4321;
    auto peerReply = BuildInitiateWire({.Psk = psk, .SenderRxId = kRawPeerRx, .TargetRxId = dev2Rx});
    co_await rawPeer.async_send_to(boost::asio::buffer(peerReply), dev2->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    auto [ackErr, nAck] =
        co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(ackErr);
    auto ack = ParseInitiateWire(std::span<const uint8_t>(rxBuf.data(), nAck));
    EXPECT_TRUE(ack.has_value());
    if (!ack.has_value()) {
      co_return;
    }
    EXPECT_EQ(ack->RxId, dev2Rx);
    EXPECT_EQ(ack->PeerRxId, kRawPeerRx);

    for (int spin = 0; spin < kMaxYieldSpins && ch2->GetChannelState() != UdpDynMux::Channel::State::kRunning; ++spin) {
      co_await Omni::Fiber::OmniYield();
    }
    EXPECT_EQ(ch2->GetChannelState(), UdpDynMux::Channel::State::kRunning);
    EXPECT_EQ(notifications.EstablishedCount, 1);

    // Delayed stale PeerRxId=0 INITIATE arrives from the same peer while ch2 is kRunning.
    auto staleZero = BuildInitiateWire({.Psk = psk, .SenderRxId = kRawPeerRx, .TargetRxId = 0});
    co_await rawPeer.async_send_to(boost::asio::buffer(staleZero), dev2->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // ch2 MUST reply to unblock the peer AND remain in kRunning without firing OnChannelClosed.
    auto [rawErr2, n2] =
        co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(rawErr2);
    auto reply = ParseInitiateWire(std::span<const uint8_t>(rxBuf.data(), n2));
    EXPECT_TRUE(reply.has_value());
    if (!reply.has_value()) {
      co_return;
    }
    EXPECT_EQ(reply->RxId, dev2Rx);
    EXPECT_EQ(reply->PeerRxId, kRawPeerRx);
    EXPECT_EQ(ch2->GetChannelState(), UdpDynMux::Channel::State::kRunning);
    EXPECT_EQ(notifications.ClosedCount, 0);

    Cancel cancelObj;
    std::string payload = "StillRunning!";
    Packet p(payload.size());
    std::ranges::copy(payload, reinterpret_cast<char*>(p.Data().data()));
    EXPECT_FALSE(co_await ch2->Write(p, cancelObj));

    auto [rawErrData, dataBytes] =
        co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(rawErrData);
    EXPECT_EQ(dataBytes, 2 + payload.size());
    uint16_t wireChannel = static_cast<uint16_t>((static_cast<uint16_t>(rxBuf[0]) << 8) | rxBuf[1]);
    EXPECT_EQ(wireChannel, kRawPeerRx);

    rawPeer.close();
    co_await dev2->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, NegotiatingBackoffRetransmitsZeroPeerRxIdViaTimeTravel) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  Omni::TimeTravel::Client timeClient;
  AsioWarpListener listener(io);
  timeClient.RegisterListener(listener);

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    udp::socket rawPeer(io, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto resolver = std::make_shared<ResolverStaticEndpoint>(rawPeer.local_endpoint());

    auto dev =
        std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    EXPECT_FALSE(co_await dev->Start());

    UdpDynMux::PskType psk = {4, 3, 2, 1, 4, 3, 2, 1, 4, 3, 2, 1, 4, 3, 2, 1};
    TestTarget target;
    auto ch = co_await dev->CreateChannel(psk, target, resolver);
    EXPECT_NE(ch, nullptr);

    std::array<uint8_t, kRxBufSize> rxBuf{};
    udp::endpoint sender;
    // Initial probe from kNegotiating carries PeerRxId = 0.
    auto [err1, n1] =
        co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(err1);
    auto init1 = ParseInitiateWire(std::span<const uint8_t>(rxBuf.data(), n1));
    EXPECT_TRUE(init1.has_value());
    if (!init1.has_value()) {
      co_return;
    }
    EXPECT_EQ(init1->PeerRxId, 0);
    uint16_t devRx = init1->RxId;

    // Peer responds with PeerRxId = 0 (simultaneous start where peer hasn't seen devRx yet).
    // ch learns kPeerRx into _RemoteRxId, sends reply INITIATE(devRx, kPeerRx), and stays kNegotiating.
    constexpr uint16_t kPeerRx = 0x2222;
    auto simInit = BuildInitiateWire({.Psk = psk, .SenderRxId = kPeerRx, .TargetRxId = 0});
    co_await rawPeer.async_send_to(boost::asio::buffer(simInit), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    auto [err2, n2] =
        co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(err2);
    auto reply = ParseInitiateWire(std::span<const uint8_t>(rxBuf.data(), n2));
    EXPECT_TRUE(reply.has_value());
    if (!reply.has_value()) {
      co_return;
    }
    EXPECT_EQ(reply->PeerRxId, kPeerRx);
    EXPECT_EQ(ch->GetRemoteRxId(), kPeerRx);
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);

    // Simulate that reply was lost on the wire: fast-forward virtual clock past backoff (max initial = 1.5s)
    // and verify DoWorkNegotiating() announces PeerRxId = 0 EVEN THOUGH _RemoteRxId == kPeerRx is cached!
    co_await Omni::Fiber::OmniYield();
    timeClient.FastForward(std::chrono::seconds(2));

    auto [err3, n3] =
        co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(err3);
    auto retransmit = ParseInitiateWire(std::span<const uint8_t>(rxBuf.data(), n3));
    EXPECT_TRUE(retransmit.has_value());
    if (!retransmit.has_value()) {
      co_return;
    }
    EXPECT_EQ(retransmit->RxId, devRx);
    EXPECT_EQ(retransmit->PeerRxId, 0);

    // Peer now echoes devRx and handshake converges to kRunning.
    auto finalAck = BuildInitiateWire({.Psk = psk, .SenderRxId = kPeerRx, .TargetRxId = devRx});
    co_await rawPeer.async_send_to(boost::asio::buffer(finalAck), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    for (int spin = 0; spin < kMaxYieldSpins && ch->GetChannelState() != UdpDynMux::Channel::State::kRunning; ++spin) {
      co_await Omni::Fiber::OmniYield();
    }
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kRunning);

    rawPeer.close();
    co_await dev->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

auto main(int argc, char* argv[]) -> int {
  if (std::getenv("OMNI_TIMETRAVEL_IS_CHILD") != nullptr) {
    std::cout << "[Child] Running Google Test suite..." << std::endl;
    testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
  }

  std::cout << "[Parent] Starting orchestrator..." << std::endl;
  Omni::TimeTravel::Orchestrator orchestrator;
  const int status = orchestrator.Run(argv);
  std::cout << "[Parent] Orchestrator completed. Child status: " << status << std::endl;
  return status;
}
