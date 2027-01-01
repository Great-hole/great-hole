#include <algorithm>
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

using boost::asio::ip::udp;
using namespace gh;

namespace {

struct TestTarget : public UdpDynMux::ChannelNotificationTarget {};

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

    Packet p1(Packet::kCapacity, sizeof(uint16_t));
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

    Packet p2(Packet::kCapacity, sizeof(uint16_t));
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

    Packet p1(Packet::kCapacity, sizeof(uint16_t));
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

    Packet p1(Packet::kCapacity, sizeof(uint16_t));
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

    Packet p2(Packet::kCapacity, sizeof(uint16_t));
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

    Packet sendPacket(Packet::kCapacity, sizeof(uint16_t));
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

    Packet p1(Packet::kCapacity, sizeof(uint16_t));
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

    // Prepare incompatible INITIATE_REQ packet (Major = 99, Minor = 0)
    std::array<uint8_t, 25> badInit{};
    badInit[0] = 0;
    badInit[1] = 0;
    badInit[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq);
    std::copy(psk.begin(), psk.end(), badInit.begin() + 3);
    // My Rx Channel ID = 1234
    badInit[19] = 0x04;
    badInit[20] = 0xD2;
    // Version: Major 99, Minor 0, Patch 0
    badInit[21] = 99;
    badInit[22] = 0;
    badInit[23] = 0;
    badInit[24] = 0;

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
      EXPECT_EQ(rxBuf[19], UdpDynMuxProto::kMajorVersion);               // Major Version
      EXPECT_EQ(rxBuf[20], UdpDynMuxProto::kMinorVersion);               // Minor Version
      EXPECT_EQ(rxBuf[21], (UdpDynMuxProto::kPatchVersion >> 8) & 0xff); // Patch Version MSB
      EXPECT_EQ(rxBuf[22], UdpDynMuxProto::kPatchVersion & 0xff);        // Patch Version LSB

      EXPECT_EQ(ch->GetState(), ServiceBase::State::kRunning);
      EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kNegotiating);
    }

    // Sending INITIATE_FAIL to the channel must also keep it alive in kNegotiating.
    std::array<uint8_t, 23> initFail{};
    initFail[0] = 0;
    initFail[1] = 0;
    initFail[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateFail);
    std::copy(psk.begin(), psk.end(), initFail.begin() + 3);
    initFail[19] = 99;
    initFail[20] = 0;
    initFail[21] = 0;
    initFail[22] = 0;
    co_await rawSocket.async_send_to(boost::asio::buffer(initFail), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // A compatible client with the same PSK should subsequently be able to establish the channel.
    uint16_t clientRxId = 4321;
    std::array<uint8_t, 25> goodInit{};
    goodInit[0] = 0;
    goodInit[1] = 0;
    goodInit[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq);
    std::copy(psk.begin(), psk.end(), goodInit.begin() + 3);
    goodInit[19] = (clientRxId >> 8) & 0xff;
    goodInit[20] = clientRxId & 0xff;
    goodInit[21] = UdpDynMuxProto::kMajorVersion;
    goodInit[22] = UdpDynMuxProto::kMinorVersion;
    goodInit[23] = (UdpDynMuxProto::kPatchVersion >> 8) & 0xff;
    goodInit[24] = UdpDynMuxProto::kPatchVersion & 0xff;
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
    std::array<uint8_t, 27> goodAck{};
    goodAck[0] = 0;
    goodAck[1] = 0;
    goodAck[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck);
    std::copy(psk.begin(), psk.end(), goodAck.begin() + 3);
    goodAck[19] = (clientRxId >> 8) & 0xff;
    goodAck[20] = clientRxId & 0xff;
    goodAck[21] = (serverRxId >> 8) & 0xff;
    goodAck[22] = serverRxId & 0xff;
    goodAck[23] = UdpDynMuxProto::kMajorVersion;
    goodAck[24] = UdpDynMuxProto::kMinorVersion;
    goodAck[25] = (UdpDynMuxProto::kPatchVersion >> 8) & 0xff;
    goodAck[26] = UdpDynMuxProto::kPatchVersion & 0xff;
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
    std::array<uint8_t, 25> initReq{};
    initReq[0] = 0;
    initReq[1] = 0;
    initReq[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq);
    std::copy(psk.begin(), psk.end(), initReq.begin() + 3);
    initReq[19] = (clientRxId >> 8) & 0xff;
    initReq[20] = clientRxId & 0xff;
    initReq[21] = UdpDynMuxProto::kMajorVersion;
    initReq[22] = UdpDynMuxProto::kMinorVersion;
    initReq[23] = (UdpDynMuxProto::kPatchVersion >> 8) & 0xff;
    initReq[24] = UdpDynMuxProto::kPatchVersion & 0xff;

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
    std::array<uint8_t, 27> initAck{};
    initAck[0] = 0;
    initAck[1] = 0;
    initAck[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck);
    std::copy(psk.begin(), psk.end(), initAck.begin() + 3);
    initAck[19] = (clientRxId >> 8) & 0xff;
    initAck[20] = clientRxId & 0xff;
    initAck[21] = (serverRxId >> 8) & 0xff;
    initAck[22] = serverRxId & 0xff;
    initAck[23] = UdpDynMuxProto::kMajorVersion;
    initAck[24] = UdpDynMuxProto::kMinorVersion;
    initAck[25] = (UdpDynMuxProto::kPatchVersion >> 8) & 0xff;
    initAck[26] = UdpDynMuxProto::kPatchVersion & 0xff;
    co_await rawSocket.async_send_to(boost::asio::buffer(initAck), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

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
    Packet p1(Packet::kCapacity, sizeof(uint16_t));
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
    Packet dev1ErrPkt(Packet::kCapacity, sizeof(uint16_t));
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
    Packet p2(Packet::kCapacity, sizeof(uint16_t));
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
    std::array<uint8_t, 25> req{};
    req[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq);
    std::copy(psk.begin(), psk.end(), req.begin() + 3);
    req[19] = (kPeerRx >> 8) & 0xff;
    req[20] = kPeerRx & 0xff;
    req[21] = UdpDynMuxProto::kMajorVersion;
    req[22] = UdpDynMuxProto::kMinorVersion;
    req[23] = (UdpDynMuxProto::kPatchVersion >> 8) & 0xff;
    req[24] = UdpDynMuxProto::kPatchVersion & 0xff;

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
        uint16_t echoed = static_cast<uint16_t>((rxBuf[21] << 8) | rxBuf[22]);
        EXPECT_EQ(echoed, kPeerRx);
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
    std::array<uint8_t, 27> ack{};
    ack[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck);
    std::copy(psk.begin(), psk.end(), ack.begin() + 3);
    ack[19] = (kPeerRx >> 8) & 0xff;
    ack[20] = kPeerRx & 0xff;
    uint16_t localRx = ch->GetLocalRxId();
    ack[21] = (localRx >> 8) & 0xff;
    ack[22] = localRx & 0xff;
    ack[23] = UdpDynMuxProto::kMajorVersion;
    ack[24] = UdpDynMuxProto::kMinorVersion;
    ack[25] = (UdpDynMuxProto::kPatchVersion >> 8) & 0xff;
    ack[26] = UdpDynMuxProto::kPatchVersion & 0xff;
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
    std::array<uint8_t, 27> ack{};
    ack[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck);
    std::copy(psk.begin(), psk.end(), ack.begin() + 3);
    ack[19] = (kPeerRx >> 8) & 0xff;
    ack[20] = kPeerRx & 0xff;
    uint16_t localRx = ch->GetLocalRxId();
    ack[21] = (localRx >> 8) & 0xff;
    ack[22] = localRx & 0xff;
    ack[23] = UdpDynMuxProto::kMajorVersion;
    ack[24] = UdpDynMuxProto::kMinorVersion;
    ack[25] = (UdpDynMuxProto::kPatchVersion >> 8) & 0xff;
    ack[26] = UdpDynMuxProto::kPatchVersion & 0xff;
    co_await rawPeer.async_send_to(boost::asio::buffer(ack), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    for (int i = 0; i < 20 && ch->GetChannelState() != UdpDynMux::Channel::State::kRunning; ++i) {
      co_await Omni::Fiber::OmniYield();
    }
    EXPECT_EQ(ch->GetChannelState(), UdpDynMux::Channel::State::kRunning);
    EXPECT_EQ(notify.established, 1);
    EXPECT_EQ(notify.closed, 0);

    // Send a delayed INITIATE_REQ from the same peer with the same rxId.
    std::array<uint8_t, 25> req{};
    req[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq);
    std::copy(psk.begin(), psk.end(), req.begin() + 3);
    req[19] = (kPeerRx >> 8) & 0xff;
    req[20] = kPeerRx & 0xff;
    req[21] = UdpDynMuxProto::kMajorVersion;
    req[22] = UdpDynMuxProto::kMinorVersion;
    req[23] = (UdpDynMuxProto::kPatchVersion >> 8) & 0xff;
    req[24] = UdpDynMuxProto::kPatchVersion & 0xff;
    co_await rawPeer.async_send_to(boost::asio::buffer(req), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    std::array<uint8_t, 100> rxBuf{};
    udp::endpoint sender;
    auto [err, n] = co_await rawPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
    EXPECT_FALSE(err);
    EXPECT_EQ(n, 27);
    EXPECT_EQ(rxBuf[2], static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck));
    EXPECT_EQ(static_cast<uint16_t>((rxBuf[19] << 8) | rxBuf[20]), localRx);
    EXPECT_EQ(static_cast<uint16_t>((rxBuf[21] << 8) | rxBuf[22]), kPeerRx);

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
    req[19] = (kNewPeerRx >> 8) & 0xff;
    req[20] = kNewPeerRx & 0xff;
    co_await migratedPeer.async_send_to(boost::asio::buffer(req), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    bool gotRestartAck = false;
    bool gotRestartReq = false;
    for (int i = 0; i < 2; ++i) {
      auto [rErr, rN] =
          co_await migratedPeer.async_receive_from(boost::asio::buffer(rxBuf), sender, Omni::Fiber::AsioUseFiber);
      EXPECT_FALSE(rErr);
      if (rxBuf[2] == static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck)) {
        EXPECT_EQ(rN, 27);
        EXPECT_EQ(static_cast<uint16_t>((rxBuf[21] << 8) | rxBuf[22]), kNewPeerRx);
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
    std::array<uint8_t, 25> badReq{};
    badReq[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateReq);
    std::copy(psk.begin(), psk.end(), badReq.begin() + 3);
    badReq[21] = UdpDynMuxProto::kMajorVersion;
    badReq[22] = UdpDynMuxProto::kMinorVersion;
    co_await rawPeer.async_send_to(boost::asio::buffer(badReq), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // 2. INITIATE_ACK with peerRxId = 0 is ignored.
    std::array<uint8_t, 27> badAckZero{};
    badAckZero[2] = static_cast<uint8_t>(UdpDynMuxProto::MsgType::kInitiateAck);
    std::copy(psk.begin(), psk.end(), badAckZero.begin() + 3);
    badAckZero[19] = 0x11;
    badAckZero[20] = 0x11;
    badAckZero[23] = UdpDynMuxProto::kMajorVersion;
    badAckZero[24] = UdpDynMuxProto::kMinorVersion;
    co_await rawPeer.async_send_to(boost::asio::buffer(badAckZero), dev->LocalEndpoint(), Omni::Fiber::AsioUseFiber);

    // 3. INITIATE_ACK with mismatched peerRxId is ignored.
    uint16_t wrongRx = static_cast<uint16_t>(ch->GetLocalRxId() == 0xFFFF ? 0x0001 : ch->GetLocalRxId() + 1);
    std::array<uint8_t, 27> badAckMismatch = badAckZero;
    badAckMismatch[21] = (wrongRx >> 8) & 0xff;
    badAckMismatch[22] = wrongRx & 0xff;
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
    auto chA = co_await devA->CreateChannel(psk, targetA, std::make_shared<ResolverStaticEndpoint>(devB->LocalEndpoint()));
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
