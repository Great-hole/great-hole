#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointUdpDynMux.hpp"
#include "EndpointUdpDynMuxProtocol.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "OmniYield.hpp"
#include "Packet.hpp"
#include "ResolverStaticEndpoint.hpp"
#include "TimeTravel.hpp"

using boost::asio::ip::udp;
using namespace gh;

namespace {

struct TestTarget : public UdpDynMux::ChannelNotificationTarget {};

class AsioWarpListener final : public Omni::TimeTravel::IWarpListener {
public:
  explicit AsioWarpListener(boost::asio::io_context& ioCtx) : _Io(ioCtx) {}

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

void RunEventLoop(boost::asio::io_context& io) {
  io.restart();
  io.run();
}

auto YieldToAsio(boost::asio::io_context& ioCtx) -> Omni::Fiber::Coroutine<void> {
  boost::asio::steady_timer yieldTimer(ioCtx);
  yieldTimer.expires_at(std::chrono::steady_clock::time_point::min());
  (void)co_await yieldTimer.async_wait(Omni::Fiber::AsioUseFiber);
}

auto BuildInitiateReq(const UdpDynMux::PskType& psk, uint16_t rxId, uint8_t major = UdpDynMuxProto::kMajorVersion,
                      uint8_t minor = UdpDynMuxProto::kMinorVersion, uint16_t patch = UdpDynMuxProto::kPatchVersion)
    -> std::array<uint8_t, 25> {
  std::array<uint8_t, 25> pkt{};
  pkt[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq);
  std::ranges::copy(psk, pkt.begin() + 3);
  pkt[19] = static_cast<uint8_t>((rxId >> 8) & 0xff);
  pkt[20] = static_cast<uint8_t>(rxId & 0xff);
  pkt[21] = major;
  pkt[22] = minor;
  pkt[23] = static_cast<uint8_t>((patch >> 8) & 0xff);
  pkt[24] = static_cast<uint8_t>(patch & 0xff);
  return pkt;
}

auto BuildInitiateAck(const UdpDynMux::PskType& psk, uint16_t rxId, uint16_t peerRxId,
                      uint8_t major = UdpDynMuxProto::kMajorVersion, uint8_t minor = UdpDynMuxProto::kMinorVersion,
                      uint16_t patch = UdpDynMuxProto::kPatchVersion) -> std::array<uint8_t, 27> {
  std::array<uint8_t, 27> pkt{};
  pkt[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck);
  std::ranges::copy(psk, pkt.begin() + 3);
  pkt[19] = static_cast<uint8_t>((rxId >> 8) & 0xff);
  pkt[20] = static_cast<uint8_t>(rxId & 0xff);
  pkt[21] = static_cast<uint8_t>((peerRxId >> 8) & 0xff);
  pkt[22] = static_cast<uint8_t>(peerRxId & 0xff);
  pkt[23] = major;
  pkt[24] = minor;
  pkt[25] = static_cast<uint8_t>((patch >> 8) & 0xff);
  pkt[26] = static_cast<uint8_t>(patch & 0xff);
  return pkt;
}

auto BuildInitiateFail(const UdpDynMux::PskType& psk, uint8_t major = UdpDynMuxProto::kMajorVersion,
                       uint8_t minor = UdpDynMuxProto::kMinorVersion, uint16_t patch = UdpDynMuxProto::kPatchVersion)
    -> std::array<uint8_t, 23> {
  std::array<uint8_t, 23> pkt{};
  pkt[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateFail);
  std::ranges::copy(psk, pkt.begin() + 3);
  pkt[19] = major;
  pkt[20] = minor;
  pkt[21] = static_cast<uint8_t>((patch >> 8) & 0xff);
  pkt[22] = static_cast<uint8_t>(patch & 0xff);
  return pkt;
}

auto BuildKeepalive(const UdpDynMux::PskType& psk, uint8_t flags) -> std::array<uint8_t, 20> {
  std::array<uint8_t, 20> pkt{};
  pkt[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kKeepalive);
  std::ranges::copy(psk, pkt.begin() + 3);
  pkt[19] = flags;
  return pkt;
}

auto BuildInvalidAddress(uint16_t channelId) -> std::array<uint8_t, 5> {
  std::array<uint8_t, 5> pkt{};
  pkt[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInvalidAddress);
  pkt[3] = static_cast<uint8_t>((channelId >> 8) & 0xff);
  pkt[4] = static_cast<uint8_t>(channelId & 0xff);
  return pkt;
}

auto ReadBe16(const std::array<uint8_t, 100>& buf, std::size_t offset) -> uint16_t {
  return static_cast<uint16_t>((static_cast<uint16_t>(buf[offset]) << 8) | buf[offset + 1]);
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

    Packet p1(Packet::kCapacity, sizeof(uint16_t));
    std::string msg1 = "Hello Symmetric Mux!";
    p1._Offset = 2;
    std::ranges::copy(msg1, p1._Data.begin() + p1._Offset);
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

    Packet p2(Packet::kCapacity, sizeof(uint16_t));
    std::string msg2 = "Reply Symmetric!";
    p2._Offset = 2;
    std::ranges::copy(msg2, p2._Data.begin() + p2._Offset);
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

    Packet p1(Packet::kCapacity, sizeof(uint16_t));
    std::string msg1 = "Simultaneous!";
    p1._Offset = 2;
    std::ranges::copy(msg1, p1._Data.begin() + p1._Offset);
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

    Packet p1(Packet::kCapacity, sizeof(uint16_t));
    std::string msg1 = "Init Migration!";
    p1._Offset = 2;
    std::ranges::copy(msg1, p1._Data.begin() + p1._Offset);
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

    Packet p2(Packet::kCapacity, sizeof(uint16_t));
    std::string msg2 = "Migrated Packet!";
    p2._Offset = 2;
    std::ranges::copy(msg2, p2._Data.begin() + p2._Offset);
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

    Packet sendPacket(Packet::kCapacity, sizeof(uint16_t));
    std::string testMsg = "Cancel dynamic write";
    sendPacket._Offset = 2;
    std::ranges::copy(testMsg, sendPacket._Data.begin() + sendPacket._Offset);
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

    Packet p1(Packet::kCapacity, sizeof(uint16_t));
    std::string msg1 = "Hello Symmetric Mux!";
    p1._Offset = 2;
    std::ranges::copy(msg1, p1._Data.begin() + p1._Offset);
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

    Packet p_dummy(Packet::kCapacity, sizeof(uint16_t));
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

    Packet p2(Packet::kCapacity, sizeof(uint16_t));
    std::string msg2 = "Renegotiated Data!";
    p2._Offset = 2;
    std::ranges::copy(msg2, p2._Data.begin() + p2._Offset);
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

    // Prepare incompatible INITIATE_REQ packet (Major = 99, Minor = 0)
    auto badInit = BuildInitiateReq(psk, 1234, 99, 0, 0);

    // Send incompatible INITIATE_REQ twice to verify the channel stays alive and its control pipe remains open.
    for (int attempt = 0; attempt < 2; ++attempt) {
      co_await rawSocket.async_send_to(boost::asio::buffer(badInit), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

      std::array<uint8_t, 100> rxBuf{};
      udp::endpoint sender;
      auto [recvErr, bytes] =
          co_await rawSocket.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(recvErr);
      EXPECT_EQ(bytes, 23); // INITIATE_FAIL size is 23 bytes
      EXPECT_EQ(rxBuf[0], 0);
      EXPECT_EQ(rxBuf[1], 0);
      EXPECT_EQ(rxBuf[2], static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateFail));
      EXPECT_EQ(rxBuf[19], UdpDynMuxProto::kMajorVersion);
      EXPECT_EQ(rxBuf[20], UdpDynMuxProto::kMinorVersion);
      EXPECT_EQ(ReadBe16(rxBuf, 21), UdpDynMuxProto::kPatchVersion);

      EXPECT_EQ(ch->GetState(), ServiceBase::State::kRunning);
      EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);
    }

    // Sending INITIATE_FAIL to the channel must also keep it alive in kNegotiating.
    auto initFail = BuildInitiateFail(psk, 99, 0, 0);
    co_await rawSocket.async_send_to(boost::asio::buffer(initFail), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // A compatible client with the same PSK should subsequently be able to establish the channel.
    uint16_t clientRxId = 4321;
    auto goodInit = BuildInitiateReq(psk, clientRxId);
    co_await rawSocket.async_send_to(boost::asio::buffer(goodInit), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // Expect server's INITIATE_ACK and INITIATE_REQ (in either order)
    bool gotAck = false;
    bool gotReq = false;
    for (int i = 0; i < 2; ++i) {
      std::array<uint8_t, 100> rxBuf{};
      udp::endpoint sender;
      auto [recvErr, bytes] =
          co_await rawSocket.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(recvErr);
      if (rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck)) {
        EXPECT_EQ(bytes, 27);
        gotAck = true;
      } else if (rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq)) {
        EXPECT_EQ(bytes, 25);
        gotReq = true;
      }
    }
    EXPECT_TRUE(gotAck);
    EXPECT_TRUE(gotReq);

    // Send INITIATE_ACK to bring the server channel to kRunning.
    uint16_t serverRxId = ch->GetLocalRxId();
    auto goodAck = BuildInitiateAck(psk, clientRxId, serverRxId);
    co_await rawSocket.async_send_to(boost::asio::buffer(goodAck), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    boost::asio::steady_timer waitTimer(io.get_executor());
    for (int i = 0; i < 50; ++i) {
      if (ch->GetChannelState() == UdpDynMux::Channel::State::kRunning) {
        break;
      }
      waitTimer.expires_after(std::chrono::milliseconds(10));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_EQ(ch->GetState(), ServiceBase::State::kRunning);
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kRunning);

    // An incompatible INITIATE_REQ while running must reply INITIATE_FAIL without disrupting the running channel.
    co_await rawSocket.async_send_to(boost::asio::buffer(badInit), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    {
      std::array<uint8_t, 100> rxBuf{};
      udp::endpoint sender;
      auto [recvErr, bytes] =
          co_await rawSocket.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(recvErr);
      EXPECT_EQ(bytes, 23);
      EXPECT_EQ(rxBuf[2], static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateFail));
    }
    EXPECT_EQ(ch->GetState(), ServiceBase::State::kRunning);
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kRunning);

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

    // Phase 1: Establish the channel (INITIATE_REQ / INITIATE_ACK)
    auto initReq = BuildInitiateReq(psk, clientRxId);
    co_await rawSocket.async_send_to(boost::asio::buffer(initReq), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // Receive server's INITIATE_ACK (and its INITIATE_REQ in either order)
    std::array<uint8_t, 100> rxBuf{};
    udp::endpoint sender;
    bool gotAck = false;
    bool gotReq = false;
    for (int i = 0; i < 2; ++i) {
      auto [recvErr, bytes] =
          co_await rawSocket.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(recvErr);
      if (rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck)) {
        EXPECT_EQ(bytes, 27);
        gotAck = true;
      } else if (rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq)) {
        EXPECT_EQ(bytes, 25);
        gotReq = true;
      }
    }
    EXPECT_TRUE(gotAck);
    EXPECT_TRUE(gotReq);

    // Send INITIATE_ACK with serverRxId populated
    auto initAck = BuildInitiateAck(psk, clientRxId, serverRxId);
    co_await rawSocket.async_send_to(boost::asio::buffer(initAck), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // OmniYield to let the server transition to kRunning
    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer waitTimer(io.get_executor());
    waitTimer.expires_after(std::chrono::milliseconds(20));
    co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);

    // Sending an unsolicited Pong before server sends a Ping must NOT corrupt RTT.
    auto unsolicitedPong = BuildKeepalive(psk, UdpDynMuxProto::KeepaliveFlags::kPong);
    co_await rawSocket.async_send_to(boost::asio::buffer(unsolicitedPong), dev->LocalEndpoint(),
                                     Omni::Fiber::AsioUseFiber);
    co_await Omni::Fiber::OmniYield();
    EXPECT_EQ(ch->GetRoundTripTime(), std::chrono::milliseconds(0));

    // Phase 2: Send Keepalive Ping (Packet 1)
    auto pingMsg = BuildKeepalive(psk, UdpDynMuxProto::KeepaliveFlags::kPing);
    co_await rawSocket.async_send_to(boost::asio::buffer(pingMsg), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // Receive Packet 2 from server (should be Ping=1, Pong=1)
    auto [recvErr2, bytes2] =
        co_await rawSocket.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(recvErr2);
    EXPECT_EQ(bytes2, 20);
    EXPECT_EQ(rxBuf[2], static_cast<uint8_t>(UdpDynMuxProto::MsgType::kKeepalive));
    EXPECT_EQ(rxBuf[19], UdpDynMuxProto::KeepaliveFlags::kPing | UdpDynMuxProto::KeepaliveFlags::kPong);

    // Wait 15ms so measured RTT is observable (> 0) and send Packet 3 (Ping=0, Pong=1)
    waitTimer.expires_after(std::chrono::milliseconds(15));
    co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    auto pongMsg = BuildKeepalive(psk, UdpDynMuxProto::KeepaliveFlags::kPong);
    co_await rawSocket.async_send_to(boost::asio::buffer(pongMsg), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // OmniYield to let the server process Packet 3 and measure RTT
    co_await Omni::Fiber::OmniYield();
    boost::asio::steady_timer checkTimer(io.get_executor());
    checkTimer.expires_after(std::chrono::milliseconds(20));
    co_await checkTimer.async_wait(Omni::Fiber::AsioUseFiber);
    EXPECT_GE(ch->GetRoundTripTime().count(), 10);
    EXPECT_LT(ch->GetRoundTripTime().count(), 1000);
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
    Packet p1(Packet::kCapacity, sizeof(uint16_t));
    std::string msg1 = "Hello Mux!";
    p1._Offset = 2;
    std::ranges::copy(msg1, p1._Data.begin() + p1._Offset);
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
    EXPECT_EQ(bytes, 5);
    EXPECT_EQ(rxBuf[0], 0);
    EXPECT_EQ(rxBuf[1], 0);
    EXPECT_EQ(rxBuf[2], static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInvalidAddress));
    uint16_t reportedChannelId = ReadBe16(rxBuf, 3);
    EXPECT_EQ(reportedChannelId, ch1->GetLocalRxId());

    // --- Part 2: Verify Dev 2 transitions to kNegotiating without clearing _Peer when receiving INVALID_ADDRESS ---
    auto invalidAddrPkt = BuildInvalidAddress(ch2->GetRemoteRxId());

    // Send INVALID_ADDRESS to Dev 2 pretending to be Dev 1
    Packet dev1ErrPkt(Packet::kCapacity, sizeof(uint16_t));
    dev1ErrPkt._Offset = 0;
    std::ranges::copy(invalidAddrPkt, dev1ErrPkt._Data.begin());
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
    Packet p2(Packet::kCapacity, sizeof(uint16_t));
    std::string msg2 = "Renegotiated Mux!";
    p2._Offset = 2;
    std::ranges::copy(msg2, p2._Data.begin() + p2._Offset);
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

TEST(UdpDynMuxTest, RepeatedInitiateReqDoesNotPrematurelyRun) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await dev->Start());

    UdpDynMux::PskType psk = {9, 8, 7, 6, 5, 4, 3, 2, 1, 2, 3, 4, 5, 6, 7, 8};
    TestTarget target;
    auto ch = co_await dev->CreateChannel(psk, target);
    EXPECT_NE(ch, nullptr);

    udp::socket rawPeer(io, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    constexpr uint16_t kPeerRx = 0x1234;
    auto req = BuildInitiateReq(psk, kPeerRx);

    std::array<uint8_t, 100> rxBuf{};
    udp::endpoint sender;

    // First REQ triggers ACK (+ server's own REQ), but channel stays kNegotiating until ACK returns.
    co_await rawPeer.async_send_to(boost::asio::buffer(req), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    bool gotAck1 = false;
    bool gotReq1 = false;
    for (int i = 0; i < 2; ++i) {
      auto [err, n] =
          co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(err);
      if (rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck)) {
        EXPECT_EQ(n, 27);
        EXPECT_EQ(ReadBe16(rxBuf, 21), kPeerRx);
        gotAck1 = true;
      } else if (rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq)) {
        EXPECT_EQ(n, 25);
        gotReq1 = true;
      }
    }
    EXPECT_TRUE(gotAck1);
    EXPECT_TRUE(gotReq1);
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);

    // Second REQ receives another stateless ACK, does NOT trigger an immediate extra REQ, and stays kNegotiating.
    co_await rawPeer.async_send_to(boost::asio::buffer(req), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    auto [err2, n2] =
        co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(err2);
    EXPECT_EQ(n2, 27);
    EXPECT_EQ(rxBuf[2], static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck));
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);

    boost::asio::steady_timer quietTimer(io.get_executor());
    quietTimer.expires_after(std::chrono::milliseconds(50));
    co_await quietTimer.async_wait(Omni::Fiber::AsioUseFiber);
    EXPECT_EQ(rawPeer.available(), 0);

    // Matching ACK transitions channel to kRunning and emits no reply.
    auto ack = BuildInitiateAck(psk, kPeerRx, ch->GetLocalRxId());
    co_await rawPeer.async_send_to(boost::asio::buffer(ack), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    for (int i = 0; i < 20 && ch->GetChannelState() != UdpDynMux::Channel::State::kRunning; ++i) {
      co_await Omni::Fiber::OmniYield();
    }
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kRunning);

    quietTimer.expires_after(std::chrono::milliseconds(20));
    co_await quietTimer.async_wait(Omni::Fiber::AsioUseFiber);
    EXPECT_EQ(rawPeer.available(), 0);

    rawPeer.close();
    co_await dev->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, LateInitiateReqWhileRunningDoesNotDeadlockOrOscillate) {
  struct CountingNotification : public UdpDynMux::ChannelNotification {
    int established = 0;
    int closed = 0;
    auto OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& /*target*/)
        -> Omni::Fiber::Coroutine<void> override {
      ++established;
      co_return;
    }
    auto OnChannelClosed(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
      ++closed;
      co_return;
    }
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  CountingNotification notify;
  auto dev =
      std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0), notify);
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await dev->Start());

    UdpDynMux::PskType psk = {2, 4, 6, 8, 10, 12, 14, 16, 1, 3, 5, 7, 9, 11, 13, 15};
    TestTarget target;
    auto ch = co_await dev->CreateChannel(psk, target);
    EXPECT_NE(ch, nullptr);

    udp::socket rawPeer(io, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    constexpr uint16_t kPeerRx = 0x5678;

    // Establish channel with dev.
    uint16_t localRx = ch->GetLocalRxId();
    auto ack = BuildInitiateAck(psk, kPeerRx, localRx);
    co_await rawPeer.async_send_to(boost::asio::buffer(ack), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    for (int i = 0; i < 20 && ch->GetChannelState() != UdpDynMux::Channel::State::kRunning; ++i) {
      co_await Omni::Fiber::OmniYield();
    }
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kRunning);
    EXPECT_EQ(notify.established, 1);
    EXPECT_EQ(notify.closed, 0);

    // Send a delayed INITIATE_REQ from the same peer with the same rxId.
    auto req = BuildInitiateReq(psk, kPeerRx);
    co_await rawPeer.async_send_to(boost::asio::buffer(req), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    std::array<uint8_t, 100> rxBuf{};
    udp::endpoint sender;
    auto [err, n] = co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(err);
    EXPECT_EQ(n, 27);
    EXPECT_EQ(rxBuf[2], static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck));
    EXPECT_EQ(ReadBe16(rxBuf, 19), localRx);
    EXPECT_EQ(ReadBe16(rxBuf, 21), kPeerRx);

    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kRunning);
    EXPECT_EQ(notify.closed, 0);

    // Pure address migration: same rxId from a new socket keeps channel kRunning (no close, no extra REQ).
    udp::socket migratedPeer(io, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    co_await migratedPeer.async_send_to(boost::asio::buffer(req), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    auto [migErr, migN] =
        co_await migratedPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(migErr);
    EXPECT_EQ(migN, 27);
    EXPECT_EQ(rxBuf[2], static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck));
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kRunning);
    EXPECT_EQ(notify.closed, 0);

    boost::asio::steady_timer quietTimer(io.get_executor());
    quietTimer.expires_after(std::chrono::milliseconds(30));
    co_await quietTimer.async_wait(Omni::Fiber::AsioUseFiber);
    EXPECT_EQ(migratedPeer.available(), 0);

    // Changed rxId (peer restart): replies ACK and transitions back to kNegotiating with OnChannelClosed.
    constexpr uint16_t kNewPeerRx = 0x5679;
    auto restartReq = BuildInitiateReq(psk, kNewPeerRx);
    co_await migratedPeer.async_send_to(boost::asio::buffer(restartReq), dev->LocalEndpoint(),
                                        Omni::Fiber::AsioUseFiber);

    bool gotRestartAck = false;
    bool gotRestartReq = false;
    for (int i = 0; i < 2; ++i) {
      auto [rErr, rN] =
          co_await migratedPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(rErr);
      if (rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck)) {
        EXPECT_EQ(rN, 27);
        EXPECT_EQ(ReadBe16(rxBuf, 21), kNewPeerRx);
        gotRestartAck = true;
      } else if (rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq)) {
        EXPECT_EQ(rN, 25);
        gotRestartReq = true;
      }
    }
    EXPECT_TRUE(gotRestartAck);
    EXPECT_TRUE(gotRestartReq);
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);
    EXPECT_EQ(ch->GetRemoteRxId(), kNewPeerRx);
    EXPECT_EQ(notify.closed, 1);

    migratedPeer.close();
    rawPeer.close();
    co_await dev->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, MalformedZeroIdsAndMismatchedAckIgnored) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await dev->Start());

    UdpDynMux::PskType psk = {3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3};
    TestTarget target;
    auto ch = co_await dev->CreateChannel(psk, target);
    EXPECT_NE(ch, nullptr);

    udp::socket rawPeer(io, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

    // 1. INITIATE_REQ with rxId = 0 is ignored.
    auto badReq = BuildInitiateReq(psk, 0);
    co_await rawPeer.async_send_to(boost::asio::buffer(badReq), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // 2. INITIATE_ACK with peerRxId = 0 is ignored.
    auto badAckZero = BuildInitiateAck(psk, 0x1111, 0);
    co_await rawPeer.async_send_to(boost::asio::buffer(badAckZero), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // 3. INITIATE_ACK with mismatched peerRxId is ignored.
    uint16_t wrongRx = static_cast<uint16_t>(ch->GetLocalRxId() == 0xFFFF ? 0x0001 : ch->GetLocalRxId() + 1);
    auto badAckMismatch = BuildInitiateAck(psk, 0x1111, wrongRx);
    co_await rawPeer.async_send_to(boost::asio::buffer(badAckMismatch), dev->LocalEndpoint(),
                                   Omni::Fiber::AsioUseFiber);

    boost::asio::steady_timer waitTimer(io.get_executor());
    waitTimer.expires_after(std::chrono::milliseconds(30));
    co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);

    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);
    EXPECT_EQ(ch->GetRemoteRxId(), 0);
    EXPECT_EQ(rawPeer.available(), 0);

    rawPeer.close();
    co_await dev->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, ReadHeadroomAccountsForStrippedHeader) {
  struct Notify final : public UdpDynMux::ChannelNotification {
    auto OnChannelEstablished(UdpDynMux::ChannelNotificationTarget& /*target*/)
        -> Omni::Fiber::Coroutine<void> override {
      if (!Ready.IsFired()) {
        Ready.Fire();
      }
      co_return;
    }
    auto OnChannelClosed(UdpDynMux::ChannelNotificationTarget& /*target*/) -> Omni::Fiber::Coroutine<void> override {
      co_return;
    }
    Omni::Fiber::Event<void> Ready;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  Notify notifyA;
  Notify notifyB;
  auto devA = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0),
                                          notifyA);
  auto devB = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0),
                                          notifyB);
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await devA->Start());
    EXPECT_FALSE(co_await devB->Start());

    UdpDynMux::PskType psk = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6};
    TestTarget targetA;
    TestTarget targetB;
    auto chA =
        co_await devA->CreateChannel(psk, targetA, std::make_shared<ResolverStaticEndpoint>(devB->LocalEndpoint()));
    auto chB = co_await devB->CreateChannel(psk, targetB);
    EXPECT_NE(chA, nullptr);
    EXPECT_NE(chB, nullptr);
    if (!chA || !chB) {
      co_return;
    }

    EXPECT_EQ(chB->GetProvidedHeadroom(), UdpDynMux::kHeaderSize);
    chB->SetReadHeadroom(2); // Satisfied by stripped 2-byte channel ID -> 0 extra reservation.
    EXPECT_EQ(devB->GetReadHeadroom(), 0U);
    chB->SetReadHeadroom(6); // Needs 6 - 2 = 4 extra bytes.
    EXPECT_EQ(devB->GetReadHeadroom(), 4U);

    co_await notifyA.Ready;
    co_await notifyB.Ready;

    Cancel cancel;
    for (int i = 0; i < 2; ++i) {
      Packet sendPkt(4, UdpDynMux::kHeaderSize);
      std::ranges::fill(sendPkt.Data(), static_cast<uint8_t>(0x50 + i));
      EXPECT_FALSE(co_await chA->Write(sendPkt, cancel));

      Packet recvPkt(Packet::kCapacity, 6);
      EXPECT_FALSE(co_await chB->Read(recvPkt, cancel));
      EXPECT_EQ(recvPkt.FrontSpace(), 6U);
      EXPECT_EQ(recvPkt.DataSize(), 4U);
      EXPECT_EQ(recvPkt.Data()[0], static_cast<uint8_t>(0x50 + i));
    }

    co_await devA->Stop();
    co_await devB->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, ShortAndMalformedDatagramsIgnored) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto dev = std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await dev->Start());

    UdpDynMux::PskType psk = {0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    TestTarget target;
    auto ch = co_await dev->CreateChannel(psk, target);
    EXPECT_NE(ch, nullptr);

    udp::socket rawPeer(io, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

    // Send 0-byte, 1-byte, and truncated 3-byte control datagrams: must not crash.
    std::array<uint8_t, 1> oneByte = {0x00};
    std::array<uint8_t, 3> threeBytes = {0x00, 0x00, 0x01};
    co_await rawPeer.async_send_to(boost::asio::buffer(oneByte.data(), 0), dev->LocalEndpoint(),
                                   Omni::Fiber::AsioUseFiber);
    co_await rawPeer.async_send_to(boost::asio::buffer(oneByte), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);
    co_await rawPeer.async_send_to(boost::asio::buffer(threeBytes), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // Server must still be alive and respond to a valid INITIATE_REQ.
    auto validReq = BuildInitiateReq(psk, 0x2222);
    co_await rawPeer.async_send_to(boost::asio::buffer(validReq), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    std::array<uint8_t, 100> rxBuf{};
    udp::endpoint sender;
    auto [err, bytes] =
        co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(err);
    EXPECT_TRUE(rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck) ||
                rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq));

    rawPeer.close();
    co_await dev->Stop();
    co_await current.WaitAll();
    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpDynMuxTest, NegotiationTimeoutClearsPeerAndReResolves) {
  struct SwitchingResolver final : public ResolverEndpoint {
    explicit SwitchingResolver(udp::endpoint first, udp::endpoint second)
        : _First(std::move(first)), _Second(std::move(second)) {}

    auto GetName() const -> std::string override { return "SwitchingResolver"; }
    auto GetResolverResult() const -> udp::endpoint override { return ResolveCount <= 1 ? _First : _Second; }

  protected:
    auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override {
      ++ResolveCount;
      co_return ErrorCode{};
    }
    auto DoWork() -> Omni::Fiber::Coroutine<void> override { co_return; }
    auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override { co_return ErrorCode{}; }

  public:
    udp::endpoint _First;
    udp::endpoint _Second;
    int ResolveCount = 0;
  };

  boost::asio::io_context io;
  AsioWarpListener warpListener(io);
  Omni::TimeTravel::Client timeClient;
  timeClient.RegisterListener(warpListener);

  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto server =
      std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto client =
      std::make_shared<UdpDynMux>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();
    EXPECT_FALSE(co_await server->Start());
    EXPECT_FALSE(co_await client->Start());

    // Bind a dead socket that never responds, to act as the initial stale resolved IP:port.
    udp::socket deadSocket(io, udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    const auto deadEndpoint = deadSocket.local_endpoint();

    UdpDynMux::PskType psk = {0x42, 0x42, 0x42, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    TestTarget serverTarget;
    TestTarget clientTarget;

    auto serverCh = co_await server->CreateChannel(psk, serverTarget);
    auto resolver = std::make_shared<SwitchingResolver>(deadEndpoint, server->LocalEndpoint());
    auto clientCh = co_await client->CreateChannel(psk, clientTarget, resolver);

    // Fast-forward through all 6 default negotiation backoff attempts against deadEndpoint until client re-resolves
    // to server->LocalEndpoint() and both sides reach kRunning.
    co_await YieldToAsio(io);
    for (int step = 0; step < 12; ++step) {
      if (clientCh->GetChannelState() == UdpDynMux::Channel::State::kRunning &&
          serverCh->GetChannelState() == UdpDynMux::Channel::State::kRunning) {
        break;
      }
      timeClient.FastForward(std::chrono::seconds(35));
      co_await YieldToAsio(io);
      for (int y = 0; y < 8; ++y) {
        co_await Omni::Fiber::OmniYield();
      }
      co_await YieldToAsio(io);
    }
    EXPECT_GE(resolver->ResolveCount, 2);
    EXPECT_EQ(clientCh->GetChannelState(), UdpDynMux::Channel::State::kRunning);
    EXPECT_EQ(serverCh->GetChannelState(), UdpDynMux::Channel::State::kRunning);

    // Also verify passive server clears _Peer if a peer sends INITIATE_REQ and then vanishes.
    UdpDynMux::PskType psk2 = {0x99, 0x99, 0x99, 0x99, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    TestTarget serverTarget2;
    auto passiveCh = co_await server->CreateChannel(psk2, serverTarget2);

    auto reqFromDead = BuildInitiateReq(psk2, 0x7777);
    co_await deadSocket.async_send_to(boost::asio::buffer(reqFromDead), server->LocalEndpoint(),
                                      Omni::Fiber::AsioUseFiber);

    boost::asio::steady_timer waitTimer(io.get_executor());
    for (int i = 0; i < 50 && !passiveCh->GetPeer().has_value(); ++i) {
      waitTimer.expires_after(std::chrono::milliseconds(5));
      co_await waitTimer.async_wait(Omni::Fiber::AsioUseFiber);
    }
    EXPECT_TRUE(passiveCh->GetPeer().has_value());

    co_await YieldToAsio(io);
    for (int step = 0; step < 12 && passiveCh->GetPeer().has_value(); ++step) {
      timeClient.FastForward(std::chrono::seconds(35));
      co_await YieldToAsio(io);
      for (int y = 0; y < 8; ++y) {
        co_await Omni::Fiber::OmniYield();
      }
    }
    EXPECT_FALSE(passiveCh->GetPeer().has_value());
    EXPECT_EQ(passiveCh->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);

    deadSocket.close();
    co_await client->Stop();
    co_await server->Stop();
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
