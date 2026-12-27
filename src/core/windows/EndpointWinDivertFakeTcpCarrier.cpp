#include "EndpointWinDivertFakeTcpCarrier.hpp"

#include <cassert>
#include <chrono>
#include <format>
#include <utility>

#include <boost/log/trivial.hpp>

#include <iphlpapi.h>
#include <windivert.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include "Asio.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "WinDivertFakeTcpFilter.hpp"

namespace gh {

namespace {

constexpr uint32_t kCarrierCaptureMask = PcapNgWriter::ToMask(PcapNgWriter::PacketType::kOutboundForward) |
                                         PcapNgWriter::ToMask(PcapNgWriter::PacketType::kInboundInject);

} // namespace

WinDivertFakeTcpCarrier::WinDivertFakeTcpCarrier(boost::asio::any_io_executor executor, std::string name,
                                                 WinDivertFakeTcpCarrierConfig cfg)
    : _Executor(std::move(executor)), _Name(std::move(name)), _Cfg(std::move(cfg)),
      _FilterExpression(BuildWinDivertFakeTcpFilter(_Cfg)) {}

WinDivertFakeTcpCarrier::~WinDivertFakeTcpCarrier() { assert(_WinDivertHandle == INVALID_HANDLE_VALUE); }

auto WinDivertFakeTcpCarrier::GetName() const -> std::string {
  return std::format("WinDivertFakeTcpCarrier:{}[{}]", _Name, _WinDivertHandle);
}

auto WinDivertFakeTcpCarrier::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  _WinDivertHandle = WinDivertOpen(_FilterExpression.c_str(), WINDIVERT_LAYER_NETWORK, _Cfg.Priority, 0);
  if (_WinDivertHandle == INVALID_HANDLE_VALUE) {
    auto err = SysError(GetLastError());
    BOOST_LOG_TRIVIAL(error) << GetName() << ": WinDivertOpen failed (" << _FilterExpression << "): " << err.message();
    co_return err;
  }

  _ReadEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  _WriteEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (_ReadEvent == nullptr || _WriteEvent == nullptr) {
    auto err = SysError(GetLastError());
    BOOST_LOG_TRIVIAL(error) << GetName() << ": CreateEventW failed: " << err.message();
    if (_ReadEvent != nullptr) {
      CloseHandle(_ReadEvent);
      _ReadEvent = nullptr;
    }
    if (_WriteEvent != nullptr) {
      CloseHandle(_WriteEvent);
      _WriteEvent = nullptr;
    }
    WinDivertClose(_WinDivertHandle);
    _WinDivertHandle = INVALID_HANDLE_VALUE;
    co_return err;
  }

  _ReadObjectHandle.emplace(_Executor, _ReadEvent);
  _WriteObjectHandle.emplace(_Executor, _WriteEvent);

  _PcapWriter = PcapNgWriter::OpenFromEnv(L"GREATHOLE_WINDIVERT_FAKETCP_PCAP", L"GREATHOLE_WINDIVERT_FAKETCP_PCAP_MASK",
                                          kCarrierCaptureMask);

  BOOST_LOG_TRIVIAL(info) << GetName() << ": Started with filter [" << _FilterExpression << "]";
  co_return ErrorCode{};
}

auto WinDivertFakeTcpCarrier::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  BOOST_LOG_TRIVIAL(info) << GetName() << ": Stopping...";

  if (_WinDivertHandle != INVALID_HANDLE_VALUE) {
    WinDivertClose(_WinDivertHandle);
    _WinDivertHandle = INVALID_HANDLE_VALUE;
  }

  if (_ReadObjectHandle.has_value()) {
    _ReadObjectHandle->cancel();
    _ReadObjectHandle->close();
    _ReadObjectHandle.reset();
    _ReadEvent = nullptr;
  }

  if (_WriteObjectHandle.has_value()) {
    _WriteObjectHandle->cancel();
    _WriteObjectHandle->close();
    _WriteObjectHandle.reset();
    _WriteEvent = nullptr;
  }

  co_await _PipelineUsageCounter.WaitPipeline();

  _PcapWriter.reset();

  if (_ReadEvent != nullptr) {
    CloseHandle(_ReadEvent);
    _ReadEvent = nullptr;
  }

  if (_WriteEvent != nullptr) {
    CloseHandle(_WriteEvent);
    _WriteEvent = nullptr;
  }

  BOOST_LOG_TRIVIAL(info) << GetName() << ": Stopped successfully";
  co_return ErrorCode{};
}

auto WinDivertFakeTcpCarrier::ResolveEgressInterfaceIndex(uint32_t dstIpNetworkOrder, ErrorCode& errOut) noexcept
    -> uint32_t {
  errOut = ErrorCode{};
  if (_Cfg.ExplicitInterfaceIndex > 0U) {
    return _Cfg.ExplicitInterfaceIndex;
  }

  const auto now = std::chrono::steady_clock::now();
  if (_CachedIfIdx > 0U && _CachedDstIpNetOrder == dstIpNetworkOrder && now < _CachedRouteExpiry) {
    return _CachedIfIdx;
  }

  sockaddr_in destSin{};
  destSin.sin_family = AF_INET;
  destSin.sin_addr.s_addr = dstIpNetworkOrder;

  DWORD bestIfIdx = 0;
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  const DWORD status = ::GetBestInterfaceEx(reinterpret_cast<sockaddr*>(&destSin), &bestIfIdx);
  if (status != NO_ERROR || bestIfIdx == 0U) {
    errOut = SysError(status != NO_ERROR ? status : ERROR_NETWORK_UNREACHABLE);
    return 0U;
  }

  _CachedDstIpNetOrder = dstIpNetworkOrder;
  _CachedIfIdx = static_cast<uint32_t>(bestIfIdx);
  _CachedRouteExpiry = now + std::chrono::seconds(10);
  return _CachedIfIdx;
}

auto WinDivertFakeTcpCarrier::Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  OVERLAPPED overlapped = {};
  overlapped.hEvent = _ReadEvent;
  ResetEvent(_ReadEvent);
  Cancel::HandleTracker handleTracker(cancel, _WinDivertHandle, &overlapped);

  WINDIVERT_ADDRESS addr = {};
  UINT addrLen = sizeof(addr);
  UINT recvLen = 0;

  while (true) {
    if (cancel.IsTriggered()) {
      co_return Error(AppErrorCategory::kOperationAborted);
    }

    ResetEvent(_ReadEvent);
    addrLen = sizeof(addr);
    recvLen = 0;
    Packet winPacket;

    if (WinDivertRecvEx(_WinDivertHandle, winPacket.Data().data(), static_cast<UINT>(winPacket.Data().size()), &recvLen,
                        0, &addr, &addrLen, &overlapped) == FALSE) {
      auto err = SysError(GetLastError());
      if (err.value() != ERROR_IO_PENDING) {
        co_return err;
      }

      auto [waitErr] = co_await _ReadObjectHandle->async_wait(Omni::Fiber::AsioUseFiber);
      if (waitErr) {
        CancelIoEx(_WinDivertHandle, &overlapped);
        DWORD transferred = 0;
        GetOverlappedResult(_WinDivertHandle, &overlapped, &transferred, TRUE);
        co_return waitErr;
      }

      DWORD transferred = 0;
      if (GetOverlappedResult(_WinDivertHandle, &overlapped, &transferred, FALSE) == TRUE) {
        recvLen = transferred;
      } else {
        co_return SysError(GetLastError());
      }
    }

    winPacket._Length = recvLen;

    // Defense-in-depth: if an unrelated packet ever slipped past driver queue attach, re-inject
    // it transparently so host traffic is never dropped.
    if (!MatchesInboundFakeTcpFilter(_Cfg, winPacket.Data())) {
      UINT passLen = 0;
      (void)WinDivertSendEx(_WinDivertHandle, winPacket.Data().data(), static_cast<UINT>(winPacket.DataSize()),
                            &passLen, 0, &addr, sizeof(addr), nullptr);
      continue;
    }

    if (_PcapWriter.has_value()) {
      // NOLINTNEXTLINE(cppcoreguidelines-pro-type-union-access)
      _PcapWriter->WritePacket(winPacket.Data(), addr.Network.IfIdx, PcapNgWriter::Direction::kInbound,
                               PcapNgWriter::PacketType::kInboundInject);
    }

    // Swallow matching inbound FakeTcp segment (do NOT re-inject to Windows TCP stack -> 0 kernel RSTs!)
    packet = std::move(winPacket);
    co_return ErrorCode{};
  }
}

auto WinDivertFakeTcpCarrier::Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  uint32_t dstIpNetOrder = 0;
  if (!ExtractOutboundIpv4TcpDestination(packet.Data(), dstIpNetOrder)) {
    co_return Error(AppMinorErrorCategory::kInvalidPacketSize);
  }

  ErrorCode routeErr;
  const uint32_t egressIfIdx = ResolveEgressInterfaceIndex(dstIpNetOrder, routeErr);
  if (routeErr) {
    BOOST_LOG_TRIVIAL(warning) << GetName() << ": failed to resolve egress IfIdx: " << routeErr.message();
    co_return routeErr;
  }

  WINDIVERT_ADDRESS addr = {};
  addr.Layer = WINDIVERT_LAYER_NETWORK;
  addr.Outbound = 1;
  addr.Impostor = 1;                              // Bypasses VpnClient's inner "!impostor" WinDivert capture cleanly!
  addr.Network.IfIdx = egressIfIdx;               // NOLINT(cppcoreguidelines-pro-type-union-access)
  addr.Network.SubIfIdx = _Cfg.SubInterfaceIndex; // NOLINT(cppcoreguidelines-pro-type-union-access)

  (void)WinDivertHelperCalcChecksums(packet.Data().data(), static_cast<UINT>(packet.DataSize()), &addr, 0);

  if (_PcapWriter.has_value()) {
    _PcapWriter->WritePacket(packet.Data(), egressIfIdx, PcapNgWriter::Direction::kOutbound,
                             PcapNgWriter::PacketType::kOutboundForward);
  }

  OVERLAPPED overlapped = {};
  overlapped.hEvent = _WriteEvent;
  ResetEvent(_WriteEvent);
  Cancel::HandleTracker handleTracker(cancel, _WinDivertHandle, &overlapped);

  UINT sendLen = 0;
  if (WinDivertSendEx(_WinDivertHandle, packet.Data().data(), static_cast<UINT>(packet.DataSize()), &sendLen, 0, &addr,
                      sizeof(addr), &overlapped) != TRUE) {
    auto err = SysError(GetLastError());
    if (err.value() != ERROR_IO_PENDING) {
      co_return err;
    }

    auto [waitErr] = co_await _WriteObjectHandle->async_wait(Omni::Fiber::AsioUseFiber);
    if (waitErr) {
      CancelIoEx(_WinDivertHandle, &overlapped);
      DWORD transferred = 0;
      GetOverlappedResult(_WinDivertHandle, &overlapped, &transferred, TRUE);
      co_return waitErr;
    }

    DWORD transferred = 0;
    if (GetOverlappedResult(_WinDivertHandle, &overlapped, &transferred, FALSE) == 0) {
      co_return SysError(GetLastError());
    }
  }

  co_return ErrorCode{};
}

} // namespace gh
