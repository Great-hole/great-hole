#include "EndpointTcpPool.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <format>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#ifdef __linux__
#include <cerrno>
#include <linux/sockios.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#ifndef SIOCOUTQNSD
#define SIOCOUTQNSD 0x894B
#endif
#endif

#include <boost/asio.hpp>
#include <boost/log/trivial.hpp>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "EndpointTcpPoolProtocol.hpp"
#include "ErrorCode.hpp"
#include "Event.hpp"
#include "Fiber.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "MultiConnScheduler.hpp"
#include "Packet.hpp"
#include "RpcServiceBase.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "ServiceBase.hpp"
#include "TransportAuth.hpp"
#include "Utils/PacketBuilder.hpp"

namespace gh {

namespace {

constexpr std::size_t kWireOutBufCap = 524288;
constexpr std::size_t kWireInBufCap = 262144;
constexpr std::size_t kMaxRxQueuePackets = 4096;
constexpr std::size_t kIoctlSampleBytes = 32768;

[[nodiscard]] auto UnwrapMappedTcpEndpoint(const boost::asio::ip::address& addr, uint16_t port)
    -> boost::asio::ip::tcp::endpoint {
  if (addr.is_v6() && addr.to_v6().is_v4_mapped()) {
    return {boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6()), port};
  }
  return {addr, port};
}

void ReapFinishedFibers(Omni::Fiber::Fiber& parent, std::vector<std::shared_ptr<Omni::Fiber::Fiber>>& list) {
  std::erase_if(list, [&parent](const std::shared_ptr<Omni::Fiber::Fiber>& fib) {
    if (fib && fib->IsFinished()) {
      try {
        parent.TryJoin(fib);
      } catch (const std::exception& ex) {
        BOOST_LOG_TRIVIAL(warning) << "TcpPool child fiber exception: " << ex.what();
      }
      return true;
    }
    return false;
  });
}

} // namespace

struct TcpPool::ConnSlot : public std::enable_shared_from_this<ConnSlot> {
  ConnSlot(const boost::asio::any_io_executor& executor, std::size_t idx)
      : Socket(executor), SlotIdx(idx), StageBuf(1U + TcpPoolProto::kMaxCoalescePayload), InBuf(kWireInBufCap) {
    StageBuf[0] = static_cast<uint8_t>(TcpPoolProto::FrameType::kDataBatch);
    TxInflight.reserve(kWireOutBufCap);
    TxPending.reserve(kWireOutBufCap);
  }

  boost::asio::ip::tcp::socket Socket;
  std::size_t SlotIdx = 0;
  Cancel SlotCancel;

  bool Ready = false;
  bool Draining = false;
  bool Stalled = false;
  bool Closed = false;
  bool FlushPosted = false;
  bool WriterActive = false;

  // Coalescing staging buffer: StageBuf[0] == FrameType::kDataBatch
  std::vector<uint8_t> StageBuf;
  std::size_t StageLen = 1;
  std::size_t StagePkts = 0;

  // Double-buffered wire buffers:
  // - TxInflight is owned exclusively by SlotDrainWriteLoop while WriterActive == true
  // - TxPending accumulates newly sealed records without invalidating TxInflight
  std::vector<uint8_t> TxInflight;
  std::size_t InflightOff = 0;
  std::vector<uint8_t> TxPending;

  std::vector<uint8_t> InBuf;
  std::size_t InOff = 0;
  std::size_t InLen = 0;

  int CachedUnsent = 0;
  std::size_t BytesSinceIoctl = 0;
  int LastMaintUnsent = 0;
  uint64_t UnsentStuckSinceMs = 0;

  TransportAeadSession TxAead;
  TransportAeadSession RxAead;
  uint64_t TxRecSeq = 0;
  uint64_t RxRecSeq = 0;

  uint64_t RttUs = 0;
  uint64_t CreatedMs = 0;
  uint64_t LastRxMs = 0;
  uint64_t LastTxMs = 0;

  [[nodiscard]] auto InflightAvail() const noexcept -> std::size_t { return TxInflight.size() - InflightOff; }
  [[nodiscard]] auto PendingUserBytes() const noexcept -> std::size_t {
    return TxPending.size() + (StagePkts > 0U ? (StageLen + TcpPoolProto::kRecordHeaderSize) : 0U);
  }
  [[nodiscard]] auto OutAvail() const noexcept -> std::size_t { return InflightAvail() + TxPending.size(); }
  [[nodiscard]] auto InAvail() const noexcept -> std::size_t { return InLen - InOff; }

  auto RefreshUnsent() noexcept -> int {
    if (Closed || !Socket.is_open()) {
      CachedUnsent = 0;
      return 0;
    }
#ifdef __linux__
    int unsent = 0;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg)
    if (::ioctl(Socket.native_handle(), SIOCOUTQNSD, &unsent) < 0) {
      unsent = 0;
    }
    CachedUnsent = unsent;
    BytesSinceIoctl = 0;
    return unsent;
#else
    CachedUnsent = static_cast<int>(OutAvail());
    BytesSinceIoctl = 0;
    return CachedUnsent;
#endif
  }

  auto EstimateUnsent() noexcept -> int {
#ifdef __linux__
    if (BytesSinceIoctl >= kIoctlSampleBytes) {
      return RefreshUnsent();
    }
    return CachedUnsent;
#else
    return static_cast<int>(OutAvail());
#endif
  }
};

// ==================== TcpPool ====================

TcpPool::TcpPool(boost::asio::any_io_executor executor, TcpPoolConfig cfg)
    : _Executor(std::move(executor)), _Cfg(cfg), _Acceptor(_Executor) {}

TcpPool::TcpPool(boost::asio::any_io_executor executor, boost::asio::ip::tcp::endpoint bindEp, TcpPoolConfig cfg)
    : _Executor(std::move(executor)), _Cfg(cfg), _HasListener(true), _BindEp(std::move(bindEp)), _Acceptor(_Executor) {}

TcpPool::~TcpPool() = default;

auto TcpPool::GetName() const -> std::string {
  if (_HasListener && _Acceptor.is_open()) {
    boost::system::error_code errCode;
    auto localEp = _Acceptor.local_endpoint(errCode);
    if (!errCode) {
      return std::format("TcpPool:[{}]:{}", localEp.address().to_string(), localEp.port());
    }
  }
  return "TcpPool:client";
}

namespace {

[[nodiscard]] auto NormalizeIpAddress(const boost::asio::ip::address& addr) noexcept -> boost::asio::ip::address {
  if (addr.is_v6() && addr.to_v6().is_v4_mapped()) {
    return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6());
  }
  return addr;
}

[[nodiscard]] auto SameIpAddress(const boost::asio::ip::address& lhs, const boost::asio::ip::address& rhs) noexcept
    -> bool {
  return NormalizeIpAddress(lhs) == NormalizeIpAddress(rhs);
}

} // namespace

auto TcpPool::LocalEndpoint() const -> boost::asio::ip::tcp::endpoint { return _Acceptor.local_endpoint(); }

auto TcpPool::LocalBoundPort() const noexcept -> std::optional<uint16_t> {
  if (!_HasListener || !_Acceptor.is_open()) {
    return std::nullopt;
  }
  boost::system::error_code errCode;
  const auto localEp = _Acceptor.local_endpoint(errCode);
  if (errCode || localEp.port() == 0U) {
    return std::nullopt;
  }
  return localEp.port();
}

auto TcpPool::MatchesOuterTcpFlow(const boost::asio::ip::address& remoteAddr, uint16_t localPort,
                                  uint16_t remotePort) const noexcept -> bool {
  if (const auto boundPort = LocalBoundPort(); boundPort.has_value() && *boundPort == localPort) {
    return true;
  }
  for (const auto& channel : _Channels) {
    if (!channel) {
      continue;
    }
    if (channel->_CachedPeerEp.has_value() && channel->_CachedPeerEp->port() == remotePort &&
        SameIpAddress(channel->_CachedPeerEp->address(), remoteAddr)) {
      return true;
    }
    for (const auto& slot : channel->_Slots) {
      if (!slot || slot->Closed || !slot->Socket.is_open()) {
        continue;
      }
      boost::system::error_code ecLocal;
      const auto sockLocal = slot->Socket.local_endpoint(ecLocal);
      if (!ecLocal && sockLocal.port() == localPort) {
        return true;
      }
      boost::system::error_code ecRemote;
      const auto sockRemote = slot->Socket.remote_endpoint(ecRemote);
      if (!ecRemote && sockRemote.port() == remotePort && SameIpAddress(sockRemote.address(), remoteAddr)) {
        return true;
      }
    }
  }
  return false;
}

void TcpPool::TuneTcpSocket(boost::asio::ip::tcp::socket& sock, bool enableBbr, int recvBuf, int sendBuf) {
  if (!sock.is_open()) {
    return;
  }
  boost::system::error_code optEc;
  sock.set_option(boost::asio::ip::tcp::no_delay(true), optEc);
  sock.set_option(boost::asio::socket_base::keep_alive(true), optEc);
  if (recvBuf > 0) {
    sock.set_option(boost::asio::socket_base::receive_buffer_size(recvBuf), optEc);
  }
  if (sendBuf > 0) {
    sock.set_option(boost::asio::socket_base::send_buffer_size(sendBuf), optEc);
  }

#ifdef __linux__
  const int rawFd = sock.native_handle();
  if (rawFd >= 0) {
    int one = 1;
    (void)::setsockopt(rawFd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
    int idle = 15;
    int intvl = 5;
    int cnt = 3;
    int uto = 12000;
    (void)::setsockopt(rawFd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    (void)::setsockopt(rawFd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    (void)::setsockopt(rawFd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
    (void)::setsockopt(rawFd, IPPROTO_TCP, TCP_USER_TIMEOUT, &uto, sizeof(uto));

    if (enableBbr) {
      constexpr const char* kBbrName = "bbr";
      (void)::setsockopt(rawFd, IPPROTO_TCP, TCP_CONGESTION, kBbrName, 3);
    }
  }
#else
  (void)enableBbr;
#endif
}

auto TcpPool::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!_HasListener) {
    co_return ErrorCode{};
  }
  ErrorCode err;
  try {
    _Acceptor.open(_BindEp.protocol());
    if (_BindEp.protocol() == boost::asio::ip::tcp::v6()) {
      boost::system::error_code v6Ec;
      _Acceptor.set_option(boost::asio::ip::v6_only(false), v6Ec);
    }
    _Acceptor.set_option(boost::asio::socket_base::reuse_address(true));
#ifdef __linux__
    int one = 1;
    (void)::setsockopt(_Acceptor.native_handle(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    _Acceptor.bind(_BindEp);
    _Acceptor.listen(128);
    _BindEp = _Acceptor.local_endpoint();
  } catch (const boost::system::system_error& ex) {
    err = ex.code();
  } catch (const std::system_error& ex) {
    err = ex.code();
  } catch (const std::exception&) {
    err = std::make_error_code(std::errc::io_error);
  }

  if (err) {
    if (_Acceptor.is_open()) {
      boost::system::error_code ignoreEc;
      _Acceptor.close(ignoreEc);
    }
    co_return err;
  }
  co_return ErrorCode{};
}

auto TcpPool::DoWork() -> Omni::Fiber::Coroutine<void> {
  auto& currentFiber = co_await Omni::Fiber::GetCurrentOmniFiber();
  if (_HasListener) {
    _AcceptFiber =
        currentFiber.Spawn("TcpPool:AcceptLoop", [this]() -> Omni::Fiber::Coroutine<void> { co_await AcceptLoop(); });
  }
  co_await RpcServiceBase::DoWork();
}

auto TcpPool::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_Acceptor.is_open()) {
    boost::system::error_code ignoreEc;
    _Acceptor.close(ignoreEc);
  }
  for (auto& hsCancel : _HandshakeCancels) {
    if (hsCancel) {
      hsCancel->Trigger();
    }
  }
  _HandshakeCancels.clear();
  for (auto& tarpit : _Tarpits) {
    tarpit.Stop->Trigger();
    if (tarpit.Sock && tarpit.Sock->is_open()) {
      boost::system::error_code ignoreEc;
      tarpit.Sock->close(ignoreEc);
    }
  }
  _Tarpits.clear();

  if (_AcceptFiber) {
    co_await (co_await Omni::Fiber::GetCurrentOmniFiber()).Join(_AcceptFiber);
    _AcceptFiber.reset();
  }

  for (auto& channel : std::exchange(_Channels, {})) {
    if (channel->GetState() == ServiceBase::State::kRunning || channel->GetState() == ServiceBase::State::kStarting) {
      co_await channel->Stop();
    }
  }
  co_return ErrorCode{};
}

auto TcpPool::CreateChannel(std::vector<uint8_t> psk, TcpPoolChannelConfig chCfg,
                            UdpDynMux::ChannelNotificationTarget* target)
    -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>> {
  co_return co_await CreateChannel(std::move(psk), nullptr, chCfg, target);
}

auto TcpPool::CreateChannel(std::vector<uint8_t> psk, std::shared_ptr<ResolverEndpoint> resolver,
                            TcpPoolChannelConfig chCfg, UdpDynMux::ChannelNotificationTarget* target)
    -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>> {
  if (psk.size() < kMinTransportPskSize) {
    throw std::invalid_argument("TcpPool::CreateChannel: PSK must be at least 16 bytes");
  }
  auto reply = co_await RunInService([this, psk = std::move(psk), resolver = std::move(resolver), chCfg,
                                      target]() mutable -> Omni::Fiber::Coroutine<std::shared_ptr<Channel>> {
    auto channel = std::make_shared<Channel>(*this, std::move(psk), std::move(resolver), chCfg, target);
    auto err = co_await channel->Start();
    if (err) {
      throw std::system_error(err, "TcpPool::Channel start failed");
    }
    _Channels.push_back(channel);
    co_return channel;
  });
  if (!reply.has_value()) {
    throw std::system_error(Error(AppErrorCategory::kOperationAborted), "TcpPool stopped during CreateChannel");
  }
  co_return reply.value();
}

auto TcpPool::RemoveChannel(std::shared_ptr<Channel> channel) -> Omni::Fiber::Coroutine<void> {
  if (!channel) {
    co_return;
  }
  (void)co_await RunInService([this, ch = std::move(channel)]() -> Omni::Fiber::Coroutine<void> {
    const auto removed = std::erase(_Channels, ch);
    if (removed > 0U &&
        (ch->GetState() == ServiceBase::State::kRunning || ch->GetState() == ServiceBase::State::kStarting)) {
      co_await ch->Stop();
    }
  });
}

auto TcpPool::AcceptLoop() -> Omni::Fiber::Coroutine<void> {
  auto& fiber = co_await Omni::Fiber::GetCurrentOmniFiber();
  std::vector<std::shared_ptr<Omni::Fiber::Fiber>> hsFibers;
  while (!_Service.value()._Stop.IsTriggered() && _Acceptor.is_open()) {
    ReapFinishedFibers(fiber, hsFibers);
    auto [acceptEc, sock] = co_await _Acceptor.async_accept(_Service.value()._Stop.AsioSlot()());
    if (acceptEc) {
      if (acceptEc == boost::asio::error::operation_aborted || !_Acceptor.is_open()) {
        break;
      }
      continue;
    }
    boost::system::error_code nbEc;
    sock.non_blocking(true, nbEc);
    TuneTcpSocket(sock, _Cfg.Bbr, 0, 0);
    hsFibers.push_back(fiber.Spawn(std::format("TcpPool:Handshake:{}", ++_AcceptFiberSeq),
                                   [this, accepted = std::move(sock)]() mutable -> Omni::Fiber::Coroutine<void> {
                                     co_await HandleAcceptedSocket(std::move(accepted));
                                   }));
  }
  co_await fiber.WaitAll();
}

auto TcpPool::RunTarpit(boost::asio::ip::tcp::socket sock) -> Omni::Fiber::Coroutine<void> {
  ++_TarpitActivations;
  if (_Cfg.MaxTarpitConns == 0U || _Service.value()._Stop.IsTriggered()) {
    boost::system::error_code ignoreEc;
    sock.close(ignoreEc);
    co_return;
  }
  while (_Tarpits.size() >= _Cfg.MaxTarpitConns) {
    auto oldest = std::move(_Tarpits.front());
    _Tarpits.pop_front();
    oldest.Stop->Trigger();
    if (oldest.Sock && oldest.Sock->is_open()) {
      boost::system::error_code ignoreEc;
      oldest.Sock->close(ignoreEc);
    }
  }

  auto entrySock = std::make_shared<boost::asio::ip::tcp::socket>(std::move(sock));
  auto entryStop = std::make_shared<Cancel>();
  _Tarpits.push_back({.Sock = entrySock, .Stop = entryStop});

  const uint32_t lowMs = _Cfg.TarpitMinMs;
  const uint32_t highMs = std::max(lowMs, _Cfg.TarpitMaxMs);
  std::uniform_int_distribution<uint32_t> dist(lowMs, highMs);
  const uint32_t waitMs = dist(_Rng);

  auto& fiber = co_await Omni::Fiber::GetCurrentOmniFiber();
  auto timerFiber =
      fiber.Spawn("TcpPool:TarpitTimer", [this, entrySock, entryStop, waitMs]() -> Omni::Fiber::Coroutine<void> {
        boost::asio::steady_timer timer(_Executor);
        timer.expires_after(std::chrono::milliseconds(waitMs));
        (void)co_await timer.async_wait(entryStop->AsioSlot()());
        entryStop->Trigger();
        if (entrySock->is_open()) {
          boost::system::error_code ignoreEc;
          entrySock->close(ignoreEc);
        }
      });

  std::array<uint8_t, 2048> discard{};
  std::size_t drained = 0;
  while (!entryStop->IsTriggered() && !_Service.value()._Stop.IsTriggered() && entrySock->is_open() &&
         drained < 65536U) {
    auto [readEc, readBytes] =
        co_await entrySock->async_read_some(boost::asio::buffer(discard), entryStop->AsioSlot()());
    if (readEc || readBytes == 0U) {
      break;
    }
    drained += readBytes;
  }

  entryStop->Trigger();
  if (entrySock->is_open()) {
    boost::system::error_code ignoreEc;
    entrySock->close(ignoreEc);
  }
  co_await fiber.Join(timerFiber);
  std::erase_if(_Tarpits, [&entrySock](const TarpitEntry& item) { return item.Sock == entrySock; });
}

auto TcpPool::HandleAcceptedSocket(boost::asio::ip::tcp::socket sock) -> Omni::Fiber::Coroutine<void> {
  using namespace TcpPoolProto;

  auto hsCancel = std::make_shared<Cancel>();
  _HandshakeCancels.push_back(hsCancel);
  auto& fiber = co_await Omni::Fiber::GetCurrentOmniFiber();
  const uint32_t hsTimeoutMs = std::max<uint32_t>(_Cfg.HandshakeTimeoutMs, 200U);
  auto timeoutFiber = fiber.Spawn("TcpPool:HsTimeout", [this, hsCancel, hsTimeoutMs]() -> Omni::Fiber::Coroutine<void> {
    boost::asio::steady_timer timer(_Executor);
    timer.expires_after(std::chrono::milliseconds(hsTimeoutMs));
    (void)co_await timer.async_wait(hsCancel->AsioSlot()());
    hsCancel->Trigger();
  });

  std::array<uint8_t, 256> buf{};
  std::size_t got = 0;
  bool badProbe = false;
  bool ioFailed = false;

  while (got < kRecordHeaderSize) {
    if (_Service.value()._Stop.IsTriggered() || hsCancel->IsTriggered()) {
      ioFailed = true;
      break;
    }
    auto [readEc, readBytes] = co_await sock.async_read_some(
        boost::asio::buffer(std::span<uint8_t>(buf).subspan(got).data(), buf.size() - got), hsCancel->AsioSlot()());
    if (readEc || readBytes == 0U) {
      ioFailed = true;
      break;
    }
    got += readBytes;
  }

  uint16_t recLen = 0;
  if (!ioFailed) {
    if (!ParseRecordHeader(std::span<const uint8_t>(buf).first(kRecordHeaderSize), recLen) ||
        recLen < kClientHelloMinLen || recLen > kClientHelloMaxLen) {
      badProbe = true;
    }
  }

  while (!ioFailed && !badProbe && got < kRecordHeaderSize + recLen) {
    const std::size_t remain = (kRecordHeaderSize + recLen) - got;
    auto [readEc, readBytes] = co_await sock.async_read_some(
        boost::asio::buffer(std::span<uint8_t>(buf).subspan(got, remain).data(), remain), hsCancel->AsioSlot()());
    if (readEc || readBytes == 0U) {
      ioFailed = true;
      break;
    }
    got += readBytes;
  }

  hsCancel->Trigger();
  co_await fiber.Join(timeoutFiber);
  std::erase(_HandshakeCancels, hsCancel);

  if (ioFailed) {
    boost::system::error_code ignoreEc;
    sock.close(ignoreEc);
    co_return;
  }
  if (badProbe) {
    ++_AuthFailures;
    co_await RunTarpit(std::move(sock));
    co_return;
  }

  const auto body = std::span<const uint8_t>(buf).subspan(kRecordHeaderSize, recLen);
  uint8_t protoVer = 0;
  uint8_t flags = 0;
  uint16_t remoteSlotIdx = 0;
  uint64_t clientTs = 0;
  std::array<uint8_t, kTransportNonceSize> clientNonce{};
  uint8_t padLen = 0;

  PacketParser<int, ClientHelloPrefixComponent, 0>{body}([&](uint8_t ver, uint8_t flg, uint16_t slot, uint64_t tsSec,
                                                             std::span<const uint8_t, kTransportNonceSize> nonceSpan,
                                                             uint8_t plen) -> int {
    protoVer = ver;
    flags = flg;
    remoteSlotIdx = slot;
    clientTs = tsSec;
    std::ranges::copy(nonceSpan, clientNonce.begin());
    padLen = plen;
    return 0;
  });
  const uint8_t expectedFlags = EncodeHandshakeFlags(_Cfg.Cipher, _Cfg.ObfuscateLength);
  if (protoVer != kProtoVersion || flags != expectedFlags || padLen > kMaxHandshakePad ||
      recLen != kClientHelloMinLen + padLen) {
    ++_AuthFailures;
    co_await RunTarpit(std::move(sock));
    co_return;
  }

  const uint64_t nowSec = UnixSeconds();
  const uint64_t diffSec = (nowSec > clientTs) ? (nowSec - clientTs) : (clientTs - nowSec);
  if (diffSec > _Cfg.ReplayWindowSec) {
    ++_AuthFailures;
    co_await RunTarpit(std::move(sock));
    co_return;
  }

  const std::size_t signedLen = kClientHelloPrefixLen + padLen;
  const auto recvMac = body.subspan(signedLen, kSha256DigestSize).first<kSha256DigestSize>();

  std::shared_ptr<Channel> matchedCh;
  for (const auto& channel : _Channels) {
    const auto expected = HmacSha256(channel->_Psk, {AsBytes(kLabelC2S), body.first(signedLen)});
    if (ConstantTimeEqual32(expected, recvMac)) {
      matchedCh = channel;
      break;
    }
  }

  if (!matchedCh || !_ReplayWindow.CheckAndRecord(clientNonce, nowSec, _Cfg.ReplayWindowSec)) {
    ++_AuthFailures;
    co_await RunTarpit(std::move(sock));
    co_return;
  }

  std::array<uint8_t, kTransportNonceSize> serverNonce{};
  FillRandomBytes(serverNonce);
  std::array<uint8_t, 1> padSeed{};
  FillRandomBytes(padSeed);
  const auto srvPadLen = static_cast<uint8_t>(padSeed[0] & 0x3FU);

  std::array<uint8_t, kRecordHeaderSize + kServerAcceptMaxLen> resp{};
  const std::size_t respBodyLen = kServerAcceptMinLen + srvPadLen;
  WriteRecordHeader(resp, static_cast<uint16_t>(respBodyLen));

  auto respBody = std::span<uint8_t>(resp).subspan(kRecordHeaderSize, respBodyLen);
  PacketBuilder<ServerAcceptPrefixComponent, 0>{respBody}(
      kProtoVersion, expectedFlags, std::span<const uint8_t, kTransportNonceSize>(serverNonce), srvPadLen);
  if (srvPadLen > 0U) {
    FillRandomBytes(respBody.subspan(kServerAcceptPrefixLen, srvPadLen));
  }

  const std::size_t respSignedLen = kServerAcceptPrefixLen + srvPadLen;
  const auto respMac = HmacSha256(matchedCh->_Psk, {AsBytes(kLabelS2C), clientNonce, respBody.first(respSignedLen)});
  std::ranges::copy(respMac, respBody.subspan(respSignedLen, kSha256DigestSize).begin());

  const std::size_t totalResp = kRecordHeaderSize + respBodyLen;
  std::size_t sent = 0;
  while (sent < totalResp) {
    auto [writeEc, written] = co_await sock.async_write_some(
        boost::asio::buffer(std::span<const uint8_t>(resp).subspan(sent).data(), totalResp - sent),
        _Service.value()._Stop.AsioSlot()());
    if (writeEc || written == 0U) {
      boost::system::error_code ignoreEc;
      sock.close(ignoreEc);
      co_return;
    }
    sent += written;
  }

  TuneTcpSocket(sock, _Cfg.Bbr, matchedCh->_Cfg.RecvBuf, matchedCh->_Cfg.SendBuf);
  auto slot = std::make_shared<ConnSlot>(_Executor, remoteSlotIdx);
  DeriveTransportAeadPair(matchedCh->_Psk, clientNonce, serverNonce, kLabelKeys, true, _Cfg.Cipher,
                          _Cfg.ObfuscateLength, slot->TxAead, slot->RxAead);
  slot->Socket = std::move(sock);
  const uint64_t nowMs = MonoMillis();
  slot->CreatedMs = nowMs;
  slot->LastRxMs = nowMs;
  slot->LastTxMs = nowMs;
  slot->Ready = true;

  const std::size_t consumed = kRecordHeaderSize + recLen;
  if (got > consumed) {
    const std::size_t extra = got - consumed;
    std::ranges::copy(std::span<const uint8_t>(buf).subspan(consumed, extra), slot->InBuf.begin());
    slot->InLen = extra;
  }

  matchedCh->AttachServerSlot(std::move(slot));
}

// ==================== TcpPool::Channel ====================

TcpPool::Channel::Channel(TcpPool& parent, std::vector<uint8_t> psk, std::shared_ptr<ResolverEndpoint> resolver,
                          TcpPoolChannelConfig cfg, UdpDynMux::ChannelNotificationTarget* target)
    : _Parent(parent), _Psk(std::move(psk)), _PeerResolver(std::move(resolver)), _Cfg(cfg), _Target(target) {
  _Cfg.Conns = std::clamp<std::size_t>(_Cfg.Conns, 1U, 32U);
}

void TcpPool::Channel::NotifyReadyStateChanged() {
  if (_StateWaiter) {
    auto waiter = std::exchange(_StateWaiter, nullptr);
    waiter->Fire();
  }
}

TcpPool::Channel::~Channel() = default;

auto TcpPool::Channel::GetName() const -> std::string {
  return std::format("TcpPoolChannel:{}:[psk0:{:02x}]", _Parent.GetName(), _Psk.empty() ? 0U : _Psk[0]);
}

auto TcpPool::Channel::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> { co_return ErrorCode{}; }

auto TcpPool::Channel::DoWork() -> Omni::Fiber::Coroutine<void> {
  auto& fiber = co_await Omni::Fiber::GetCurrentOmniFiber();
  _WorkFiber = std::ref(fiber);

  (void)fiber.Spawn("TcpPoolChannel:Maint", [this]() -> Omni::Fiber::Coroutine<void> { co_await MaintenanceLoop(); });

  if (_PeerResolver) {
    _Slots.resize(_Cfg.Conns);
    for (std::size_t idx = 0; idx < _Cfg.Conns; ++idx) {
      (void)fiber.Spawn(std::format("TcpPoolChannel:ClientSlot:{}", idx),
                        [this, idx]() -> Omni::Fiber::Coroutine<void> { co_await ClientSlotLoop(idx); });
    }
  }

  bool notifiedEstablished = false;
  while (!_Service.value()._Stop.IsTriggered()) {
    if (_Target != nullptr) {
      const bool readyNow = (GetStatsSnapshot().ReadyConns > 0U);
      if (readyNow && !notifiedEstablished) {
        notifiedEstablished = true;
        co_await _Parent._Notification.get().OnChannelEstablished(*_Target);
        continue;
      }
      if (!readyNow && notifiedEstablished) {
        notifiedEstablished = false;
        co_await _Parent._Notification.get().OnChannelClosed(*_Target);
        continue;
      }
    }

    auto waiter = std::make_shared<Omni::Fiber::Event<void>>();
    _StateWaiter = waiter;
    if (_Target != nullptr && ((GetStatsSnapshot().ReadyConns > 0U) != notifiedEstablished)) {
      _StateWaiter.reset();
      continue;
    }
    (void)co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(*waiter, []() -> void {}));
    if (_StateWaiter == waiter) {
      _StateWaiter.reset();
    }
  }

  const auto slotsCopy = _Slots;
  for (const auto& slot : slotsCopy) {
    if (slot) {
      CloseSlot(slot);
    }
  }
  if (_RxWaiter) {
    auto waiter = std::exchange(_RxWaiter, nullptr);
    waiter->Fire();
  }

  if (_Target != nullptr && notifiedEstablished) {
    notifiedEstablished = false;
    co_await _Parent._Notification.get().OnChannelClosed(*_Target);
  }

  co_await fiber.WaitAll();
  _DynamicFibers.clear();
  _WorkFiber = std::nullopt;
}

auto TcpPool::Channel::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  co_await _PipelineUsageCounter.WaitPipeline();
  _Slots.clear();
  _RxQueue.clear();
  co_return ErrorCode{};
}

void TcpPool::Channel::AttachServerSlot(std::shared_ptr<ConnSlot> slot) {
  if (!_WorkFiber.has_value() || !_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
    CloseSlot(slot);
    return;
  }
  std::erase_if(_Slots, [](const std::shared_ptr<ConnSlot>& item) { return !item || item->Closed; });
  while (_Slots.size() >= _Parent._Cfg.MaxServerConns) {
    auto oldestIt = std::ranges::min_element(
        _Slots, [](const auto& lhs, const auto& rhs) { return lhs->LastRxMs < rhs->LastRxMs; });
    if (oldestIt != _Slots.end()) {
      CloseSlot(*oldestIt);
      _Slots.erase(oldestIt);
    } else {
      break;
    }
  }
  _Slots.push_back(slot);
  NotifyReadyStateChanged();
  auto& workFib = _WorkFiber->get();
  ReapFinishedFibers(workFib, _DynamicFibers);
  _DynamicFibers.push_back(
      workFib.Spawn(std::format("TcpPoolChannel:ServerSlotRead:{}", ++_FiberSeq),
                    [this, serverSlot = std::move(slot)]() mutable -> Omni::Fiber::Coroutine<void> {
                      co_await SlotReadLoop(std::move(serverSlot));
                    }));
}

void TcpPool::Channel::CloseSlot(const std::shared_ptr<ConnSlot>& slot) {
  if (!slot || slot->Closed) {
    return;
  }
  slot->Closed = true;
  slot->Ready = false;
  slot->Draining = true;
  slot->SlotCancel.Trigger();
  if (slot->Socket.is_open()) {
    boost::system::error_code ignoreEc;
    slot->Socket.close(ignoreEc);
  }
}

auto TcpPool::Channel::ResolvePeerEndpoint(bool forceRefresh)
    -> Omni::Fiber::Coroutine<std::optional<boost::asio::ip::tcp::endpoint>> {
  const uint64_t now = TcpPoolProto::MonoMillis();
  if (_CachedPeerEp.has_value() && (!forceRefresh || (now - _CachedPeerMs < 3000ULL))) {
    co_return _CachedPeerEp;
  }
  while (_ResolvingWaiter != nullptr) {
    auto waiter = _ResolvingWaiter;
    (void)co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(*waiter, []() -> void {}));
    if (_Service.value()._Stop.IsTriggered()) {
      co_return std::nullopt;
    }
    if (_CachedPeerEp.has_value() && (TcpPoolProto::MonoMillis() - _CachedPeerMs < 3000ULL)) {
      co_return _CachedPeerEp;
    }
  }
  auto waiter = std::make_shared<Omni::Fiber::Event<void>>();
  _ResolvingWaiter = waiter;
  auto res = co_await _PeerResolver->Resolve(_Service.value()._Stop);
  if (res.has_value()) {
    _CachedPeerEp = UnwrapMappedTcpEndpoint(res.value().address(), res.value().port());
    _CachedPeerMs = TcpPoolProto::MonoMillis();
  }
  _ResolvingWaiter.reset();
  waiter->Fire();
  co_return res.has_value() ? _CachedPeerEp : std::nullopt;
}

auto TcpPool::Channel::ClientSlotLoop(std::size_t slotIdx) -> Omni::Fiber::Coroutine<void> {
  using namespace TcpPoolProto;

  const auto initMs = static_cast<uint32_t>(200U + (slotIdx * 35U));
  uint32_t curBackoffMs = initMs;
  std::mt19937 backoffRng(static_cast<uint32_t>(MonoNanos() ^ (slotIdx * 0x9e3779b9ULL)));
  auto nextBackoff = [&]() -> std::chrono::milliseconds {
    std::uniform_int_distribution<uint32_t> dist(curBackoffMs, (curBackoffMs * 130U) / 100U);
    const uint32_t waitMs = dist(backoffRng);
    curBackoffMs = std::min<uint32_t>(8000U, curBackoffMs + 500U);
    return std::chrono::milliseconds(waitMs);
  };
  bool forceReResolve = false;

  while (!_Service.value()._Stop.IsTriggered()) {
    auto epOpt = co_await ResolvePeerEndpoint(forceReResolve);
    forceReResolve = false;
    if (!epOpt.has_value()) {
      forceReResolve = true;
      boost::asio::steady_timer retryTimer(_Parent._Executor);
      retryTimer.expires_after(nextBackoff());
      (void)co_await retryTimer.async_wait(_Service.value()._Stop.AsioSlot()());
      continue;
    }

    const auto& tcpEp = epOpt.value();
    auto slot = std::make_shared<ConnSlot>(_Parent._Executor, slotIdx);
    _Slots[slotIdx] = slot;

    boost::system::error_code openEc;
    slot->Socket.open(tcpEp.protocol(), openEc);
    if (openEc) {
      CloseSlot(slot);
      continue;
    }
    slot->Socket.non_blocking(true, openEc);
    TcpPool::TuneTcpSocket(slot->Socket, _Parent._Cfg.Bbr, _Cfg.RecvBuf, _Cfg.SendBuf);

    const uint32_t hsTimeoutMs = std::max<uint32_t>(_Parent._Cfg.HandshakeTimeoutMs, 200U);
    bool connOk = false;
    {
      auto connCancel = std::make_shared<Cancel>();
      auto& fiber = co_await Omni::Fiber::GetCurrentOmniFiber();
      auto timeoutFib =
          fiber.Spawn("TcpPool:ConnTimeout", [this, connCancel, hsTimeoutMs]() -> Omni::Fiber::Coroutine<void> {
            boost::asio::steady_timer timer(_Parent._Executor);
            timer.expires_after(std::chrono::milliseconds(hsTimeoutMs));
            (void)co_await timer.async_wait(connCancel->AsioSlot()());
            connCancel->Trigger();
          });

      auto [connEc] = co_await slot->Socket.async_connect(tcpEp, connCancel->AsioSlot()());
      connOk = !connEc && !_Service.value()._Stop.IsTriggered();
      connCancel->Trigger();
      co_await fiber.Join(timeoutFib);
    }

    if (!connOk) {
      CloseSlot(slot);
      forceReResolve = true;
      ++_Reconnects;
      boost::asio::steady_timer retryTimer(_Parent._Executor);
      retryTimer.expires_after(nextBackoff());
      (void)co_await retryTimer.async_wait(_Service.value()._Stop.AsioSlot()());
      continue;
    }

    std::array<uint8_t, kTransportNonceSize> clientNonce{};
    FillRandomBytes(clientNonce);
    std::array<uint8_t, 1> padSeed{};
    FillRandomBytes(padSeed);
    const auto padLen = static_cast<uint8_t>(padSeed[0] & 0x3FU);

    std::array<uint8_t, kRecordHeaderSize + kClientHelloMaxLen> hello{};
    const std::size_t helloBodyLen = kClientHelloMinLen + padLen;
    WriteRecordHeader(hello, static_cast<uint16_t>(helloBodyLen));

    auto helloBody = std::span<uint8_t>(hello).subspan(kRecordHeaderSize, helloBodyLen);
    const uint8_t expectedFlags = EncodeHandshakeFlags(_Parent._Cfg.Cipher, _Parent._Cfg.ObfuscateLength);
    PacketBuilder<ClientHelloPrefixComponent, 0>{helloBody}(
        kProtoVersion, expectedFlags, static_cast<uint16_t>(slotIdx), UnixSeconds(),
        std::span<const uint8_t, kTransportNonceSize>(clientNonce), padLen);
    if (padLen > 0U) {
      FillRandomBytes(helloBody.subspan(kClientHelloPrefixLen, padLen));
    }
    const std::size_t signedLen = kClientHelloPrefixLen + padLen;
    const auto helloMac = HmacSha256(_Psk, {AsBytes(kLabelC2S), helloBody.first(signedLen)});
    std::ranges::copy(helloMac, helloBody.subspan(signedLen, kSha256DigestSize).begin());

    bool hsOk = false;
    {
      auto hsCancel = std::make_shared<Cancel>();
      auto& fiber = co_await Omni::Fiber::GetCurrentOmniFiber();
      auto timeoutFib =
          fiber.Spawn("TcpPool:CliHsTimeout", [this, hsCancel, hsTimeoutMs]() -> Omni::Fiber::Coroutine<void> {
            boost::asio::steady_timer timer(_Parent._Executor);
            timer.expires_after(std::chrono::milliseconds(hsTimeoutMs));
            (void)co_await timer.async_wait(hsCancel->AsioSlot()());
            hsCancel->Trigger();
          });

      const std::size_t totalHello = kRecordHeaderSize + helloBodyLen;
      std::size_t sent = 0;
      bool ioOk = true;
      while (sent < totalHello) {
        auto [writeEc, written] = co_await slot->Socket.async_write_some(
            boost::asio::buffer(std::span<const uint8_t>(hello).subspan(sent).data(), totalHello - sent),
            hsCancel->AsioSlot()());
        if (writeEc || written == 0U) {
          ioOk = false;
          break;
        }
        sent += written;
      }

      std::array<uint8_t, 256> rbuf{};
      std::size_t got = 0;
      uint16_t respLen = 0;
      while (ioOk && got < kRecordHeaderSize) {
        auto [readEc, readBytes] = co_await slot->Socket.async_read_some(
            boost::asio::buffer(std::span<uint8_t>(rbuf).subspan(got).data(), rbuf.size() - got),
            hsCancel->AsioSlot()());
        if (readEc || readBytes == 0U) {
          ioOk = false;
          break;
        }
        got += readBytes;
      }
      if (ioOk) {
        if (!ParseRecordHeader(std::span<const uint8_t>(rbuf).first(kRecordHeaderSize), respLen) ||
            respLen < kServerAcceptMinLen || respLen > kServerAcceptMaxLen) {
          ioOk = false;
        }
      }
      while (ioOk && got < kRecordHeaderSize + respLen) {
        const std::size_t remain = (kRecordHeaderSize + respLen) - got;
        auto [readEc, readBytes] = co_await slot->Socket.async_read_some(
            boost::asio::buffer(std::span<uint8_t>(rbuf).subspan(got, remain).data(), remain), hsCancel->AsioSlot()());
        if (readEc || readBytes == 0U) {
          ioOk = false;
          break;
        }
        got += readBytes;
      }

      if (ioOk) {
        const auto srvBody = std::span<const uint8_t>(rbuf).subspan(kRecordHeaderSize, respLen);
        uint8_t srvVer = 0;
        uint8_t srvFlags = 0;
        uint8_t srvPad = 0;
        std::array<uint8_t, kTransportNonceSize> serverNonce{};
        PacketParser<int, ServerAcceptPrefixComponent, 0>{srvBody}(
            [&](uint8_t ver, uint8_t flg, std::span<const uint8_t, kTransportNonceSize> sNonce, uint8_t plen) -> int {
              srvVer = ver;
              srvFlags = flg;
              std::ranges::copy(sNonce, serverNonce.begin());
              srvPad = plen;
              return 0;
            });

        if (srvVer == kProtoVersion && srvFlags == expectedFlags && srvPad <= kMaxHandshakePad &&
            respLen == kServerAcceptMinLen + srvPad) {
          const std::size_t srvSigned = kServerAcceptPrefixLen + srvPad;
          const auto expected = HmacSha256(_Psk, {AsBytes(kLabelS2C), clientNonce, srvBody.first(srvSigned)});
          const auto gotMac = srvBody.subspan(srvSigned, kSha256DigestSize).first<kSha256DigestSize>();
          if (ConstantTimeEqual32(expected, gotMac)) {
            DeriveTransportAeadPair(_Psk, clientNonce, serverNonce, kLabelKeys, false, _Parent._Cfg.Cipher,
                                    _Parent._Cfg.ObfuscateLength, slot->TxAead, slot->RxAead);
            const std::size_t consumed = kRecordHeaderSize + respLen;
            if (got > consumed) {
              const std::size_t extra = got - consumed;
              std::ranges::copy(std::span<const uint8_t>(rbuf).subspan(consumed, extra), slot->InBuf.begin());
              slot->InLen = extra;
            }
            hsOk = true;
          }
        }
      }

      hsCancel->Trigger();
      co_await fiber.Join(timeoutFib);
    }

    if (!hsOk || _Service.value()._Stop.IsTriggered()) {
      CloseSlot(slot);
      ++_Reconnects;
      boost::asio::steady_timer retryTimer(_Parent._Executor);
      retryTimer.expires_after(nextBackoff());
      (void)co_await retryTimer.async_wait(_Service.value()._Stop.AsioSlot()());
      continue;
    }

    curBackoffMs = initMs;
    const uint64_t nowMs = MonoMillis();
    slot->CreatedMs = nowMs;
    slot->LastRxMs = nowMs;
    slot->LastTxMs = nowMs;
    slot->Ready = true;
    NotifyReadyStateChanged();

    std::array<uint8_t, 8> pingTs{};
    WriteU64BE(pingTs, MonoNanos());
    EnqueueControlFrame(slot, FrameType::kPing, pingTs);

    co_await SlotReadLoop(slot);
    CloseSlot(slot);
    NotifyReadyStateChanged();

    if (!_Service.value()._Stop.IsTriggered()) {
      ++_Reconnects;
      boost::asio::steady_timer retryTimer(_Parent._Executor);
      retryTimer.expires_after(std::chrono::milliseconds(220U + (slotIdx * 35U)));
      (void)co_await retryTimer.async_wait(_Service.value()._Stop.AsioSlot()());
    }
  }
}

void TcpPool::Channel::SealStagedToPending(ConnSlot& slot) {
  if (slot.StagePkts == 0U || slot.StageLen <= 1U) {
    return;
  }
  const std::size_t wireBodyLen = slot.StageLen + slot.TxAead.TagOverhead();
  const std::size_t wireNeed = TcpPoolProto::kRecordHeaderSize + wireBodyLen;
  const std::size_t oldSize = slot.TxPending.size();
  slot.TxPending.resize(oldSize + wireNeed);
  auto dst = std::span<uint8_t>(slot.TxPending).subspan(oldSize, wireNeed);
  const uint64_t recSeq = slot.TxRecSeq++;
  TcpPoolProto::WriteRecordHeader(dst, static_cast<uint16_t>(wireBodyLen));
  slot.TxAead.MaskTcpPoolHeader(recSeq, dst.first<TcpPoolProto::kRecordHeaderSize>());
  (void)slot.TxAead.SealTcpPoolBody(recSeq, std::span<const uint8_t>(slot.StageBuf).first(slot.StageLen),
                                    dst.subspan(TcpPoolProto::kRecordHeaderSize));
  slot.StageLen = 1;
  slot.StagePkts = 0;
  ++_TxRecords;
}

void TcpPool::Channel::FlushSlotNow(const std::shared_ptr<ConnSlot>& slot) {
  if (!slot || slot->Closed || !slot->Socket.is_open()) {
    return;
  }
  SealStagedToPending(*slot);
  if (slot->WriterActive || slot->TxPending.empty()) {
    return;
  }

  std::size_t off = 0;
#ifdef __linux__
  const int rawFd = slot->Socket.native_handle();
  const std::size_t total = slot->TxPending.size();
  while (off < total) {
    const auto chunk = std::span<const uint8_t>(slot->TxPending).subspan(off, total - off);
    const ssize_t sent = ::send(rawFd, chunk.data(), chunk.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
    if (sent > 0) {
      const auto sentBytes = static_cast<std::size_t>(sent);
      off += sentBytes;
      slot->CachedUnsent += static_cast<int>(sentBytes);
      slot->BytesSinceIoctl += sentBytes;
      slot->LastTxMs = TcpPoolProto::MonoMillis();
    } else if (sent < 0 && errno == EINTR) {
      continue;
    } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      break;
    } else {
      CloseSlot(slot);
      return;
    }
  }
  if (off >= total) {
    slot->TxPending.clear();
    return;
  }
#endif

  if (_WorkFiber.has_value() && _Service.has_value() && !_Service.value()._Stop.IsTriggered()) {
    std::swap(slot->TxInflight, slot->TxPending);
    slot->InflightOff = off;
    slot->TxPending.clear();
    slot->WriterActive = true;
    auto& workFib = _WorkFiber->get();
    ReapFinishedFibers(workFib, _DynamicFibers);
    _DynamicFibers.push_back(workFib.Spawn(
        std::format("TcpPool:SlotDrainWrite:{}", ++_FiberSeq),
        [this, drainSlot = slot]() -> Omni::Fiber::Coroutine<void> { co_await SlotDrainWriteLoop(drainSlot); }));
  } else {
    CloseSlot(slot);
  }
}

auto TcpPool::Channel::SlotDrainWriteLoop(std::shared_ptr<ConnSlot> slot) -> Omni::Fiber::Coroutine<void> {
  while (!slot->Closed && !_Service.value()._Stop.IsTriggered()) {
    while (slot->InflightOff < slot->TxInflight.size()) {
      const auto remain = std::span<const uint8_t>(slot->TxInflight).subspan(slot->InflightOff);
      auto [writeEc, written] = co_await slot->Socket.async_write_some(
          boost::asio::buffer(remain.data(), remain.size()), slot->SlotCancel.AsioSlot()());
      if (writeEc) {
        if (writeEc == boost::asio::error::would_block || writeEc == boost::asio::error::try_again) {
          continue;
        }
        slot->WriterActive = false;
        CloseSlot(slot);
        co_return;
      }
      if (written == 0U) {
        slot->WriterActive = false;
        CloseSlot(slot);
        co_return;
      }
      slot->InflightOff += written;
      slot->CachedUnsent += static_cast<int>(written);
      slot->BytesSinceIoctl += written;
      slot->LastTxMs = TcpPoolProto::MonoMillis();
    }

    slot->TxInflight.clear();
    slot->InflightOff = 0;
    SealStagedToPending(*slot);
    if (slot->TxPending.empty()) {
      slot->WriterActive = false;
      co_return;
    }
    std::swap(slot->TxInflight, slot->TxPending);
  }
  slot->WriterActive = false;
}

void TcpPool::Channel::ScheduleSlotFlush(const std::shared_ptr<ConnSlot>& slot) {
  if (slot->FlushPosted || slot->Closed) {
    return;
  }
  slot->FlushPosted = true;
  std::weak_ptr<Channel> weakSelf = this->weak_from_this();
  boost::asio::post(_Parent._Executor, [weakSelf, this, slot]() {
    slot->FlushPosted = false;
    auto locked = weakSelf.lock();
    if (!locked || slot->Closed) {
      return;
    }
    FlushSlotNow(slot);
  });
}

void TcpPool::Channel::EnqueueControlFrame(const std::shared_ptr<ConnSlot>& slot, TcpPoolProto::FrameType type,
                                           std::span<const uint8_t> body) {
  if (!slot || slot->Closed || !slot->Ready) {
    return;
  }
  SealStagedToPending(*slot);

  const std::size_t frameLen = 1U + body.size();
  if (frameLen > 128U) {
    return;
  }
  std::array<uint8_t, 128> plainCtrl{};
  plainCtrl[0] = static_cast<uint8_t>(type);
  if (!body.empty()) {
    std::ranges::copy(body, std::span<uint8_t>(plainCtrl).subspan(1U).begin());
  }
  const std::size_t wireBodyLen = frameLen + slot->TxAead.TagOverhead();
  const std::size_t wireNeed = TcpPoolProto::kRecordHeaderSize + wireBodyLen;
  if (slot->TxPending.size() + wireNeed > kWireOutBufCap) {
    return;
  }
  const std::size_t oldSize = slot->TxPending.size();
  slot->TxPending.resize(oldSize + wireNeed);
  auto dst = std::span<uint8_t>(slot->TxPending).subspan(oldSize, wireNeed);
  const uint64_t recSeq = slot->TxRecSeq++;
  TcpPoolProto::WriteRecordHeader(dst, static_cast<uint16_t>(wireBodyLen));
  slot->TxAead.MaskTcpPoolHeader(recSeq, dst.first<TcpPoolProto::kRecordHeaderSize>());
  (void)slot->TxAead.SealTcpPoolBody(recSeq, std::span<const uint8_t>(plainCtrl).first(frameLen),
                                     dst.subspan(TcpPoolProto::kRecordHeaderSize));
  ++_TxRecords;
  FlushSlotNow(slot);
}

void TcpPool::Channel::EnqueuePacketInternal(std::span<const uint8_t> payload) {
  using namespace TcpPoolProto;
  if (payload.empty() || payload.size() > 65535U) {
    return;
  }

  std::array<std::size_t, 64> readyIndices{};
  std::size_t readyCnt = 0;
  for (std::size_t idx = 0; idx < _Slots.size() && readyCnt < readyIndices.size(); ++idx) {
    const auto& slot = _Slots[idx];
    if (slot && slot->Ready && !slot->Closed && !slot->Draining && !slot->Stalled) {
      readyIndices.at(readyCnt++) = idx;
    }
  }
  if (readyCnt == 0U) {
    for (std::size_t idx = 0; idx < _Slots.size() && readyCnt < readyIndices.size(); ++idx) {
      const auto& slot = _Slots[idx];
      if (slot && slot->Ready && !slot->Closed && !slot->Draining) {
        readyIndices.at(readyCnt++) = idx;
      }
    }
  }
  if (readyCnt == 0U) {
    return;
  }

  const auto flow = ClassifyTunnelPacket(payload);
  int maxUnsent = _Cfg.UdpMaxUnsent;
  if (flow.IsPriority) {
    maxUnsent = _Cfg.PrioMaxUnsent;
  } else if (flow.L4Proto == 6U) {
    maxUnsent = _Cfg.TcpMaxUnsent;
  }
  const std::size_t maxUserBuf = flow.IsPriority ? (kWireOutBufCap - 8192U) : (kWireOutBufCap - 32768U);

  std::shared_ptr<ConnSlot> chosen;

  if (_Cfg.Affinity == FlowAffinity::kFiveTuple) {
    const std::size_t primaryOrd =
        flow.IsValidIp ? (static_cast<std::size_t>(flow.Hash) % readyCnt) : _NonIpStriper.NextSlotIndex(readyCnt);
    auto& primary = _Slots[readyIndices.at(primaryOrd)];
    const int primaryUnsent = primary->EstimateUnsent();
    const int primaryCap = (flow.L4Proto == 17U && !flow.IsPriority) ? _Cfg.UdpSpillover : maxUnsent;
    if (primary->PendingUserBytes() + 32U + payload.size() <= maxUserBuf && primaryUnsent <= primaryCap) {
      chosen = primary;
    } else if (!flow.IsValidIp || flow.L4Proto != 6U) {
      uint64_t bestScore = UINT64_MAX;
      for (std::size_t step = 0; step < readyCnt; ++step) {
        const std::size_t ord = (_RrCursor + step) % readyCnt;
        auto& cand = _Slots[readyIndices.at(ord)];
        const int unsent = cand->EstimateUnsent();
        if (cand->PendingUserBytes() + 32U + payload.size() > maxUserBuf || unsent > maxUnsent) {
          continue;
        }
        const uint64_t score =
            (static_cast<uint64_t>(cand->OutAvail()) * 8ULL) + static_cast<uint64_t>(unsent) + (cand->RttUs / 4ULL);
        if (score < bestScore) {
          bestScore = score;
          chosen = cand;
        }
      }
      _RrCursor = (_RrCursor + 1U) % readyCnt;
    }
  } else if (_Cfg.Affinity == FlowAffinity::kLeastUnsent) {
    uint64_t bestScore = UINT64_MAX;
    for (std::size_t step = 0; step < readyCnt; ++step) {
      const std::size_t ord = (_RrCursor + step) % readyCnt;
      auto& cand = _Slots[readyIndices.at(ord)];
      const int unsent = cand->EstimateUnsent();
      if (cand->PendingUserBytes() + 32U + payload.size() > maxUserBuf || unsent > maxUnsent) {
        continue;
      }
      const uint64_t score = (static_cast<uint64_t>(cand->OutAvail()) * 8ULL) + static_cast<uint64_t>(unsent);
      if (score < bestScore) {
        bestScore = score;
        chosen = cand;
      }
    }
    _RrCursor = (_RrCursor + 1U) % readyCnt;
  } else {
    for (std::size_t step = 0; step < readyCnt; ++step) {
      const std::size_t ord = (_RrCursor + step) % readyCnt;
      auto& cand = _Slots[readyIndices.at(ord)];
      if (cand->PendingUserBytes() + 32U + payload.size() <= maxUserBuf && cand->EstimateUnsent() <= maxUnsent) {
        chosen = cand;
        _RrCursor = (ord + 1U) % readyCnt;
        break;
      }
    }
  }

  if (!chosen) {
    if (flow.L4Proto == 6U) {
      ++_AqmDropsTcp;
    } else {
      ++_AqmDropsUdp;
    }
    return;
  }

  if (chosen->StageLen + 2U + payload.size() > 1U + kMaxCoalescePayload) {
    FlushSlotNow(chosen);
    if (chosen->Closed) {
      return;
    }
  }

  auto stageDst = std::span<uint8_t>(chosen->StageBuf).subspan(chosen->StageLen);
  WriteU16BE(stageDst, static_cast<uint16_t>(payload.size()));
  std::ranges::copy(payload, stageDst.subspan(2U).begin());
  chosen->StageLen += 2U + payload.size();
  ++chosen->StagePkts;

  ++_TxPackets;
  _TxBytes += payload.size();

  if (chosen->StageLen >= 10800U || chosen->StagePkts >= 8U) {
    FlushSlotNow(chosen);
  } else {
    ScheduleSlotFlush(chosen);
  }
}

auto TcpPool::Channel::Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  EnqueuePacketInternal(packet.Data());
  co_return ErrorCode{};
}

void TcpPool::Channel::DeliverRxPacket(std::span<const uint8_t> payload) {
  ++_RxPackets;
  _RxBytes += payload.size();

  if (_RxQueue.size() >= kMaxRxQueuePackets) {
    _RxQueue.pop_front();
  }
  Packet pkt(payload.size(), _ReadHeadroom.load(std::memory_order_relaxed));
  std::ranges::copy(payload, pkt.Data().begin());
  _RxQueue.push_back(std::move(pkt));

  if (_RxWaiter) {
    auto waiter = std::exchange(_RxWaiter, nullptr);
    waiter->Fire();
  }
}

auto TcpPool::Channel::Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  while (_RxQueue.empty()) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }
    if (!_Service.has_value() || _Service.value()._Stop.IsTriggered()) {
      packet._Length = 0;
      co_return Error(AppErrorCategory::kEndOfStream);
    }
    auto waiter = std::make_shared<Omni::Fiber::Event<void>>();
    _RxWaiter = waiter;
    (void)co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(cancel.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), []() -> void {}),
        Omni::Fiber::SelectPair(*waiter, []() -> void {}));
    if (_RxWaiter == waiter) {
      _RxWaiter.reset();
    }
  }
  Packet src = std::move(_RxQueue.front());
  _RxQueue.pop_front();
  const std::size_t need = std::max(packet._Offset, _ReadHeadroom.load(std::memory_order_relaxed));
  if (src._Offset < need) {
    Packet padded(src._Length, need);
    std::ranges::copy(src.Data(), padded.Data().begin());
    if (src.HasMark()) {
      padded.SetMark(src._Mark);
    }
    packet = std::move(padded);
  } else {
    packet = std::move(src);
  }
  co_return ErrorCode{};
}

auto TcpPool::Channel::SlotReadLoop(std::shared_ptr<ConnSlot> slot) -> Omni::Fiber::Coroutine<void> {
  using namespace TcpPoolProto;

  std::vector<uint8_t> plainRecordBuf(kMaxRecordPayload + kPoly1305TagSize);
  auto parseRecords = [&]() -> bool {
    while (slot->InAvail() >= kRecordHeaderSize) {
      const auto availSpan = std::span<const uint8_t>(slot->InBuf).subspan(slot->InOff, slot->InAvail());
      std::array<uint8_t, kRecordHeaderSize> hdrCopy{};
      std::ranges::copy(availSpan.first(kRecordHeaderSize), hdrCopy.begin());
      slot->RxAead.MaskTcpPoolHeader(slot->RxRecSeq, hdrCopy);
      uint16_t recLen = 0;
      if (!ParseRecordHeader(hdrCopy, recLen) || recLen > kMaxRecordPayload + slot->RxAead.TagOverhead()) {
        return false;
      }
      if (availSpan.size() < kRecordHeaderSize + recLen) {
        break;
      }
      const uint64_t curRecSeq = slot->RxRecSeq++;
      if (recLen > 0U) {
        const auto wireBody = availSpan.subspan(kRecordHeaderSize, recLen);
        std::size_t plainLen = 0;
        if (!slot->RxAead.OpenTcpPoolBody(curRecSeq, wireBody, plainRecordBuf, plainLen) || plainLen == 0U) {
          return false;
        }
        const auto recBody = std::span<const uint8_t>(plainRecordBuf).first(plainLen);
        ++_RxRecords;
        const auto ftype = static_cast<FrameType>(recBody[0]);
        if (ftype == FrameType::kDataBatch) {
          std::size_t off = 1;
          while (off + 2U <= recBody.size()) {
            const uint16_t subLen = ReadU16BE(recBody.subspan(off, 2U));
            off += 2U;
            if (off + subLen > recBody.size()) {
              return false;
            }
            if (subLen > 0U) {
              DeliverRxPacket(recBody.subspan(off, subLen));
            }
            off += subLen;
          }
          if (off != recBody.size()) {
            return false;
          }
        } else if (ftype == FrameType::kPing && recBody.size() >= 9U) {
          EnqueueControlFrame(slot, FrameType::kPong, recBody.subspan(1U, 8U));
        } else if (ftype == FrameType::kPong && recBody.size() >= 9U) {
          const uint64_t sentNs = ReadU64BE(recBody.subspan(1U, 8U));
          const uint64_t nowNs = MonoNanos();
          if (nowNs >= sentNs) {
            slot->RttUs = (nowNs - sentNs) / 1000ULL;
            slot->Stalled = false;
          }
        } else if (ftype == FrameType::kGoAway) {
          slot->Draining = true;
        }
      }
      slot->InOff += kRecordHeaderSize + recLen;
    }
    if (slot->InOff == slot->InLen) {
      slot->InOff = 0;
      slot->InLen = 0;
    }
    return true;
  };

  if (slot->InAvail() > 0U && !parseRecords()) {
    CloseSlot(slot);
    co_return;
  }

  while (!slot->Closed && !_Service.value()._Stop.IsTriggered()) {
    if (slot->InOff > 0U && (slot->InBuf.size() - slot->InLen < 32768U)) {
      const std::size_t avail = slot->InAvail();
      if (avail > 0U) {
        std::memmove(slot->InBuf.data(), std::span<const uint8_t>(slot->InBuf).subspan(slot->InOff, avail).data(),
                     avail);
      }
      slot->InOff = 0;
      slot->InLen = avail;
    }
    if (slot->InLen == slot->InBuf.size()) {
      break;
    }

    auto writeTail = std::span<uint8_t>(slot->InBuf).subspan(slot->InLen);
    auto [readEc, readBytes] = co_await slot->Socket.async_read_some(
        boost::asio::buffer(writeTail.data(), writeTail.size()), slot->SlotCancel.AsioSlot()());
    if (readEc || readBytes == 0U) {
      break;
    }
    slot->InLen += readBytes;
    slot->LastRxMs = MonoMillis();
    if (!parseRecords()) {
      break;
    }
  }
  CloseSlot(slot);
  NotifyReadyStateChanged();
}

auto TcpPool::Channel::MaintenanceLoop() -> Omni::Fiber::Coroutine<void> {
  using namespace TcpPoolProto;
  boost::asio::steady_timer timer(_Parent._Executor);

  while (!_Service.value()._Stop.IsTriggered()) {
    timer.expires_after(std::chrono::milliseconds(1000));
    auto [waitEc] = co_await timer.async_wait(_Service.value()._Stop.AsioSlot()());
    if (waitEc || _Service.value()._Stop.IsTriggered()) {
      break;
    }

    const uint64_t now = MonoMillis();
    uint64_t minRtt = UINT64_MAX;
    std::size_t readyCount = 0;
    for (const auto& slot : _Slots) {
      if (slot && slot->Ready && !slot->Closed) {
        ++readyCount;
        if (slot->RttUs > 0U && slot->RttUs < minRtt) {
          minRtt = slot->RttUs;
        }
      }
    }

    for (const auto& slot : _Slots) {
      if (!slot || slot->Closed || !slot->Ready) {
        continue;
      }

      if (now - slot->LastRxMs > _Cfg.TimeoutMs) {
        CloseSlot(slot);
        continue;
      }

      if (_Cfg.RotateSec > 0U && _PeerResolver && readyCount >= 2U) {
        const uint64_t maxAgeMs =
            (static_cast<uint64_t>(_Cfg.RotateSec) * 1000ULL) + (static_cast<uint64_t>(slot->SlotIdx) * 17000ULL);
        if (!slot->Draining && (now - slot->CreatedMs > maxAgeMs)) {
          EnqueueControlFrame(slot, FrameType::kGoAway);
          slot->Draining = true;
        }
        if (slot->Draining && slot->RefreshUnsent() == 0 && slot->OutAvail() == 0U) {
          CloseSlot(slot);
          continue;
        }
      }

      const int unsent = slot->RefreshUnsent();
      if (unsent > 65536 && unsent >= slot->LastMaintUnsent && (now - slot->LastRxMs > _Cfg.StallMinMs)) {
        if (slot->UnsentStuckSinceMs == 0U) {
          slot->UnsentStuckSinceMs = now;
        }
        if (readyCount >= 2U && (now - slot->UnsentStuckSinceMs >= _Cfg.StallMinMs)) {
          slot->Stalled = true;
        }
      } else {
        slot->UnsentStuckSinceMs = 0;
        slot->Stalled =
            (minRtt < UINT64_MAX && slot->RttUs > (minRtt * 4ULL) && slot->RttUs > 250000ULL && readyCount >= 2U);
      }
      slot->LastMaintUnsent = unsent;

      if ((now - slot->LastTxMs >= _Cfg.KeepaliveMs) || (now - slot->LastRxMs >= _Cfg.KeepaliveMs)) {
        std::array<uint8_t, 8> tsBuf{};
        WriteU64BE(tsBuf, MonoNanos());
        EnqueueControlFrame(slot, FrameType::kPing, tsBuf);
      }
    }

    if (!_PeerResolver) {
      std::erase_if(_Slots, [](const std::shared_ptr<ConnSlot>& item) { return !item || item->Closed; });
    }
    if (_WorkFiber.has_value()) {
      ReapFinishedFibers(_WorkFiber->get(), _DynamicFibers);
    }
  }
}

auto TcpPool::Channel::GetStatsSnapshot() const noexcept -> TcpPoolStatsSnapshot {
  TcpPoolStatsSnapshot snap{};
  snap.TxPackets = _TxPackets;
  snap.RxPackets = _RxPackets;
  snap.TxBytes = _TxBytes;
  snap.RxBytes = _RxBytes;
  snap.TxRecords = _TxRecords;
  snap.RxRecords = _RxRecords;
  snap.AqmDropsTcp = _AqmDropsTcp;
  snap.AqmDropsUdp = _AqmDropsUdp;
  snap.AuthFailures = _Parent.AuthFailures();
  snap.TarpitActivations = _Parent.TarpitActivations();
  snap.Reconnects = _Reconnects;

  uint64_t minRtt = UINT64_MAX;
  uint64_t maxRtt = 0;
  for (const auto& slot : _Slots) {
    if (slot && slot->Ready && !slot->Closed && !slot->Draining) {
      ++snap.ReadyConns;
      if (slot->RttUs > 0U) {
        minRtt = std::min(minRtt, slot->RttUs);
        maxRtt = std::max(maxRtt, slot->RttUs);
      }
    }
  }
  snap.MinRttUs = (minRtt == UINT64_MAX) ? 0U : minRtt;
  snap.MaxRttUs = maxRtt;
  return snap;
}

auto TcpPool::GetAggregateStatsSnapshot() const noexcept -> TcpPoolStatsSnapshot {
  TcpPoolStatsSnapshot total{};
  total.AuthFailures = _AuthFailures;
  total.TarpitActivations = _TarpitActivations;
  uint64_t minRtt = UINT64_MAX;
  uint64_t maxRtt = 0;
  for (const auto& channel : _Channels) {
    if (!channel) {
      continue;
    }
    const auto sub = channel->GetStatsSnapshot();
    total.TxPackets += sub.TxPackets;
    total.RxPackets += sub.RxPackets;
    total.TxBytes += sub.TxBytes;
    total.RxBytes += sub.RxBytes;
    total.TxRecords += sub.TxRecords;
    total.RxRecords += sub.RxRecords;
    total.AqmDropsTcp += sub.AqmDropsTcp;
    total.AqmDropsUdp += sub.AqmDropsUdp;
    total.Reconnects += sub.Reconnects;
    total.ReadyConns += sub.ReadyConns;
    if (sub.MinRttUs > 0U) {
      minRtt = std::min(minRtt, sub.MinRttUs);
    }
    maxRtt = std::max(maxRtt, sub.MaxRttUs);
  }
  total.MinRttUs = (minRtt == UINT64_MAX) ? 0U : minRtt;
  total.MaxRttUs = maxRtt;
  return total;
}

} // namespace gh
