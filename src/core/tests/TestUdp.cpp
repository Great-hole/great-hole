#include <memory>
#include <string>
#include <vector>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointUdp.hpp"
#include "UdpBatchRecv.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "Manager.hpp"
#include "Packet.hpp"
#include "ResolverHelper.hpp"

using boost::asio::ip::udp;
using namespace gh;

namespace {

void RunEventLoop(boost::asio::io_context& io) {
  io.restart();
  io.run();
}

} // namespace

TEST(UdpFiberTest, SuccessfulChannelCreationAndDataTransfer) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udp1 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udp2 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    // Start both endpoints
    auto err1 = co_await udp1->Start();
    EXPECT_FALSE(err1);
    if (err1) {
      co_return;
    }
    auto err2 = co_await udp2->Start();
    EXPECT_FALSE(err2);
    if (err2) {
      co_return;
    }

    // Get bound local endpoints
    auto ep1 = udp1->LocalEndpoint();
    auto ep2 = udp2->LocalEndpoint();

    // Create channels asynchronously within the fiber context
    auto channel1 = co_await udp1->CreateChannel(ep2);
    EXPECT_NE(channel1, nullptr);
    if (channel1 == nullptr) {
      co_return;
    }

    auto channel2 = co_await udp2->CreateChannel(ep1);
    EXPECT_NE(channel2, nullptr);
    if (channel2 == nullptr) {
      co_return;
    }

    // Prepare packet to send from channel1 to channel2
    Packet sendPacket;
    std::string testMsg = "Hello, UDP Fiber Channel!";
    std::copy(testMsg.begin(), testMsg.end(), sendPacket._Data.begin() + sendPacket._Offset);
    sendPacket._Length = testMsg.size();

    Cancel cancelObj;

    // Run write and read concurrently by spawning child fibers
    bool readCompleted = false;
    bool writeCompleted = false;

    auto writeFiber = current.Spawn("writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await channel1->Write(sendPacket, cancelObj);
      EXPECT_FALSE(writeErr);
      writeCompleted = true;
      co_return;
    });

    auto readFiber = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet receivePacket;
      auto readErr = co_await channel2->Read(receivePacket, cancelObj);
      EXPECT_FALSE(readErr);

      std::string receivedMsg(receivePacket._Data.begin() + receivePacket._Offset,
                              receivePacket._Data.begin() + receivePacket._Offset + receivePacket._Length);
      EXPECT_EQ(receivedMsg, testMsg);
      readCompleted = true;
      co_return;
    });

    // Join read/write fibers
    co_await current.Join(writeFiber);
    co_await current.Join(readFiber);

    EXPECT_TRUE(readCompleted);
    EXPECT_TRUE(writeCompleted);

    // Stop endpoints gracefully
    co_await udp1->Stop();
    co_await udp2->Stop();

    // Reap all child fibers spawned on the root fiber (i.e. start fibers)
    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpFiberTest, StartFailureOnDuplicateBind) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udp1 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err1 = co_await udp1->Start();
    EXPECT_FALSE(err1);
    if (err1) {
      co_return;
    }

    auto ep1 = udp1->LocalEndpoint();
    auto udp2 = std::make_shared<Udp>(io.get_executor(), ep1);

    auto err2 = co_await udp2->Start();
    EXPECT_TRUE(err2); // Duplicate bind should return error

    co_await udp1->Stop();

    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpFiberTest, ReadCancellation) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udp1 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udp2 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err1 = co_await udp1->Start();
    EXPECT_FALSE(err1);
    auto err2 = co_await udp2->Start();
    EXPECT_FALSE(err2);

    auto ep1 = udp1->LocalEndpoint();
    auto ep2 = udp2->LocalEndpoint();

    auto channel1 = co_await udp1->CreateChannel(ep2);
    EXPECT_NE(channel1, nullptr);
    if (channel1 == nullptr) {
      co_return;
    }

    auto channel2 = co_await udp2->CreateChannel(ep1);
    EXPECT_NE(channel2, nullptr);
    if (channel2 == nullptr) {
      co_return;
    }

    Cancel cancelObj;
    bool readCompleted = false;
    ErrorCode readErrResult;

    auto readFiber = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet receivePacket;
      readErrResult = co_await channel2->Read(receivePacket, cancelObj);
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

    co_await udp1->Stop();
    co_await udp2->Stop();

    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpFiberTest, WriteCancellation) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udp1 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udp2 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err1 = co_await udp1->Start();
    EXPECT_FALSE(err1);
    auto err2 = co_await udp2->Start();
    EXPECT_FALSE(err2);

    auto ep1 = udp1->LocalEndpoint();
    auto ep2 = udp2->LocalEndpoint();

    auto channel1 = co_await udp1->CreateChannel(ep2);
    EXPECT_NE(channel1, nullptr);
    if (channel1 == nullptr) {
      co_return;
    }

    auto channel2 = co_await udp2->CreateChannel(ep1);
    EXPECT_NE(channel2, nullptr);
    if (channel2 == nullptr) {
      co_return;
    }

    Cancel cancelObj;
    cancelObj.Trigger(); // Cancel beforehand

    Packet sendPacket;
    std::string testMsg = "Cancel this write";
    std::copy(testMsg.begin(), testMsg.end(), sendPacket._Data.begin() + sendPacket._Offset);
    sendPacket._Length = testMsg.size();

    auto writeErr = co_await channel1->Write(sendPacket, cancelObj);
    EXPECT_EQ(writeErr, Error(AppErrorCategory::kOperationAborted));

    co_await udp1->Stop();
    co_await udp2->Stop();

    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpFiberTest, MultiplePacketsPingPong) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udp1 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udp2 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    auto err1 = co_await udp1->Start();
    EXPECT_FALSE(err1);
    auto err2 = co_await udp2->Start();
    EXPECT_FALSE(err2);

    auto ep1 = udp1->LocalEndpoint();
    auto ep2 = udp2->LocalEndpoint();

    auto channel1 = co_await udp1->CreateChannel(ep2);
    EXPECT_NE(channel1, nullptr);
    if (channel1 == nullptr) {
      co_return;
    }

    auto channel2 = co_await udp2->CreateChannel(ep1);
    EXPECT_NE(channel2, nullptr);
    if (channel2 == nullptr) {
      co_return;
    }

    Cancel cancelObj;
    constexpr int kRounds = 5;
    bool clientPassed = false;
    bool serverPassed = false;

    // Server Fiber: receives Ping, replies Pong
    auto serverFiber = current.Spawn("server", [&]() -> Omni::Fiber::Coroutine<void> {
      for (int round = 0; round < kRounds; ++round) {
        Packet receivePacket;
        auto readErr = co_await channel2->Read(receivePacket, cancelObj);
        EXPECT_FALSE(readErr);
        if (readErr) {
          co_return;
        }

        std::string receivedMsg(receivePacket._Data.begin() + receivePacket._Offset,
                                receivePacket._Data.begin() + receivePacket._Offset + receivePacket._Length);
        EXPECT_EQ(receivedMsg, "Ping " + std::to_string(round));

        Packet replyPacket;
        std::string replyMsg = "Pong " + std::to_string(round);
        std::copy(replyMsg.begin(), replyMsg.end(), replyPacket._Data.begin() + replyPacket._Offset);
        replyPacket._Length = replyMsg.size();

        auto writeErr = co_await channel2->Write(replyPacket, cancelObj);
        EXPECT_FALSE(writeErr);
      }
      serverPassed = true;
      co_return;
    });

    // Client Fiber: sends Ping, receives Pong
    auto clientFiber = current.Spawn("client", [&]() -> Omni::Fiber::Coroutine<void> {
      for (int round = 0; round < kRounds; ++round) {
        Packet sendPacket;
        std::string testMsg = "Ping " + std::to_string(round);
        std::copy(testMsg.begin(), testMsg.end(), sendPacket._Data.begin() + sendPacket._Offset);
        sendPacket._Length = testMsg.size();

        auto writeErr = co_await channel1->Write(sendPacket, cancelObj);
        EXPECT_FALSE(writeErr);
        if (writeErr) {
          co_return;
        }

        Packet receivePacket;
        auto readErr = co_await channel1->Read(receivePacket, cancelObj);
        EXPECT_FALSE(readErr);
        if (readErr) {
          co_return;
        }

        std::string receivedMsg(receivePacket._Data.begin() + receivePacket._Offset,
                                receivePacket._Data.begin() + receivePacket._Offset + receivePacket._Length);
        EXPECT_EQ(receivedMsg, "Pong " + std::to_string(round));
      }
      clientPassed = true;
      co_return;
    });

    co_await current.Join(serverFiber);
    co_await current.Join(clientFiber);

    EXPECT_TRUE(serverPassed);
    EXPECT_TRUE(clientPassed);

    co_await udp1->Stop();
    co_await udp2->Stop();

    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpFiberTest, CreateChannelFromResolverEndpoint) {
  class MockResolveFor : public ResolveFor {
  public:
    MockResolveFor(boost::asio::any_io_executor executor, std::string service, Protocol protocol)
        : _Executor(executor), _Service(service), _Protocol(protocol) {}
    ~MockResolveFor() override = default;

    auto GetExecutor() -> boost::asio::any_io_executor override { return _Executor; }
    auto GetService() -> std::string override { return _Service; }
    auto GetProtocol() -> Protocol override { return _Protocol; }

    boost::asio::any_io_executor _Executor;
    std::string _Service;
    Protocol _Protocol;
  };

  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  auto udp1 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
  auto udp2 = std::make_shared<Udp>(io.get_executor(), udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));

  bool testPassed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Omni::Fiber::Fiber& current = co_await Omni::Fiber::GetCurrentOmniFiber();

    // Start both endpoints
    auto err1 = co_await udp1->Start();
    EXPECT_FALSE(err1);
    if (err1) {
      co_return;
    }
    auto err2 = co_await udp2->Start();
    EXPECT_FALSE(err2);
    if (err2) {
      co_return;
    }

    // Get bound local endpoints
    auto ep1 = udp1->LocalEndpoint();
    auto ep2 = udp2->LocalEndpoint();

    auto mockedResolveFor = MockResolveFor(io.get_executor(), "", ResolveFor::Protocol::Udp);

    // Create a dynamic ResolverEndpoint for the peer
    std::string resolverInput = "[::1]:" + std::to_string(ep2.port());
    auto resolver = FindResolverEndpoint(resolverInput, mockedResolveFor);

    // Create a channel using the ResolverEndpoint
    auto channel1 = co_await udp1->CreateChannel(resolver);
    EXPECT_NE(channel1, nullptr);
    if (channel1 == nullptr) {
      co_return;
    }

    // Create channel2 normally
    auto channel2 = co_await udp2->CreateChannel(ep1);
    EXPECT_NE(channel2, nullptr);
    if (channel2 == nullptr) {
      co_return;
    }

    // Ping pong test
    Packet sendPacket;
    std::string testMsg = "Hello Dynamic Resolver!";
    std::copy(testMsg.begin(), testMsg.end(), sendPacket._Data.begin() + sendPacket._Offset);
    sendPacket._Length = testMsg.size();

    Cancel cancelObj;
    bool readCompleted = false;
    bool writeCompleted = false;

    auto writeFiber = current.Spawn("writer", [&]() -> Omni::Fiber::Coroutine<void> {
      auto writeErr = co_await channel1->Write(sendPacket, cancelObj);
      EXPECT_FALSE(writeErr);
      writeCompleted = true;
      co_return;
    });

    auto readFiber = current.Spawn("reader", [&]() -> Omni::Fiber::Coroutine<void> {
      Packet receivePacket;
      auto readErr = co_await channel2->Read(receivePacket, cancelObj);
      EXPECT_FALSE(readErr);

      std::string receivedMsg(receivePacket._Data.begin() + receivePacket._Offset,
                              receivePacket._Data.begin() + receivePacket._Offset + receivePacket._Length);
      EXPECT_EQ(receivedMsg, testMsg);
      readCompleted = true;
      co_return;
    });

    co_await current.Join(writeFiber);
    co_await current.Join(readFiber);

    EXPECT_TRUE(readCompleted);
    EXPECT_TRUE(writeCompleted);

    co_await udp1->Stop();
    co_await udp2->Stop();

    co_await current.WaitAll();

    testPassed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(testPassed);
}

TEST(UdpTest, WriteBatchSendsAllPackets) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sender = std::make_shared<Udp>(io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto receiver = std::make_shared<Udp>(io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    EXPECT_FALSE(co_await sender->Start());
    EXPECT_FALSE(co_await receiver->Start());

    auto tx = co_await sender->CreateChannel(receiver->LocalEndpoint());
    auto rx = co_await receiver->CreateChannel(sender->LocalEndpoint());

    std::vector<Packet> batch;
    for (uint8_t i = 0; i < 4; ++i) {
      Packet pkt(16, 0);
      std::fill(pkt.Data().begin(), pkt.Data().end(), static_cast<uint8_t>(0x30 + i));
      batch.push_back(std::move(pkt));
    }

    Cancel cancel;
    std::size_t written = 0;
    EXPECT_FALSE(co_await tx->WriteBatch(batch, written, cancel));
    EXPECT_EQ(written, 4U);

    for (uint8_t i = 0; i < 4; ++i) {
      Packet got;
      EXPECT_FALSE(co_await rx->Read(got, cancel));
      EXPECT_EQ(got.DataSize(), 16U);
      EXPECT_EQ(got.Data()[0], static_cast<uint8_t>(0x30 + i));
    }

    EXPECT_FALSE(co_await sender->Stop());
    EXPECT_FALSE(co_await receiver->Stop());
    passed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(passed);
}


TEST(UdpTest, UdpRecvBatchReceivesBurstViaRecvmmsg) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("udp_recvmmsg_test", [&]() -> Omni::Fiber::Coroutine<void> {
    auto sender = std::make_shared<Udp>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    auto receiver = std::make_shared<Udp>(
        io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    EXPECT_FALSE(co_await sender->Start());
    EXPECT_FALSE(co_await receiver->Start());

    auto tx = co_await sender->CreateChannel(receiver->LocalEndpoint());
    auto rx = co_await receiver->CreateChannel(sender->LocalEndpoint());
    rx->SetReadHeadroom(12U);

    constexpr std::size_t kBurst = 32;
    std::vector<Packet> txBatch;
    for (std::size_t i = 0; i < kBurst; ++i) {
      Packet pkt(24, 0);
      std::fill(pkt.Data().begin(), pkt.Data().end(), static_cast<uint8_t>(i));
      txBatch.push_back(std::move(pkt));
    }

    Cancel cancel;
    std::size_t written = 0;
    EXPECT_FALSE(co_await tx->WriteBatch(txBatch, written, cancel));
    EXPECT_EQ(written, kBurst);

    for (std::size_t i = 0; i < kBurst; ++i) {
      Packet got(Packet::kCapacity, 12U);
      EXPECT_FALSE(co_await rx->Read(got, cancel));
      EXPECT_EQ(got.DataSize(), 24U);
      EXPECT_GE(got.FrontSpace(), 12U);
      EXPECT_EQ(got.Data()[0], static_cast<uint8_t>(i));
    }

    EXPECT_FALSE(co_await sender->Stop());
    EXPECT_FALSE(co_await receiver->Stop());
    passed = true;
    co_return;
  });

  RunEventLoop(io);
  EXPECT_TRUE(passed);
}


TEST(UdpTest, UdpRecvBatchReusedSlotKeepsFullCapacityWithHeadroom) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);
  bool passed = false;

  manager.SpawnRoot("udp_batch_reuse_headroom", [&]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::ip::udp::socket rx(io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    boost::asio::ip::udp::socket tx(io.get_executor(), boost::asio::ip::udp::endpoint(boost::asio::ip::address_v6::loopback(), 0));
    const auto dst = rx.local_endpoint();
    constexpr std::size_t kHeadroom = 64;

    std::vector<Packet> packets(4);
    std::vector<boost::asio::ip::udp::endpoint> peers(4);
    Cancel cancel;

    std::array<uint8_t, 16> smallPayload{};
    smallPayload.fill(0x11U);
    tx.send_to(boost::asio::buffer(smallPayload), dst);
    std::size_t n1 = 0;
    EXPECT_FALSE(co_await gh::UdpRecvBatch(rx, packets, peers, kHeadroom, n1, cancel));
    EXPECT_EQ(n1, 1U);
    EXPECT_EQ(packets[0].DataSize(), 16U);

    std::vector<uint8_t> fullPayload(Packet::kCapacity, 0x22U);
    tx.send_to(boost::asio::buffer(fullPayload), dst);
    std::size_t n2 = 0;
    EXPECT_FALSE(co_await gh::UdpRecvBatch(rx, packets, peers, kHeadroom, n2, cancel));
    EXPECT_EQ(n2, 1U);
    EXPECT_EQ(packets[0].DataSize(), Packet::kCapacity);
    EXPECT_EQ(packets[0].FrontSpace(), kHeadroom);

    std::array<uint8_t, 8> tiny{};
    tiny.fill(0x33U);
    tx.send_to(boost::asio::buffer(tiny), dst);
    std::size_t n3 = 0;
    EXPECT_FALSE(co_await gh::UdpRecvBatch(rx, packets, peers, Packet::kCapacity + 128, n3, cancel));
    EXPECT_EQ(n3, 1U);
    EXPECT_EQ(packets[0].DataSize(), 8U);

    passed = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(passed);
}
