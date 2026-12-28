#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

#include <boost/asio.hpp>

#include <windivert.h>
#include <windows.h>

#include "Endpoint.hpp"
#include "PcapNgWriter.hpp"
#include "WinDivertFakeTcpFilter.hpp"

namespace gh {

// Dedicated Windows outer L3 IPv4+TCP carrier Endpoint for FakeTcp:
// - Read(): intercepts inbound outer IPv4+TCP segments matching WinDivertFakeTcpCarrierConfig
//   and swallows them (never delivering them to the Windows TCP stack, suppressing kernel RSTs).
// - Write(): resolves the egress network interface (explicit IfIdx or cached GetBestInterfaceEx)
//   and injects outer IPv4+TCP segments with Outbound = 1 and Impostor = 1 (automatically
//   bypassing VpnClient's inner "!impostor" WinDivert tunnel capture without routing loops).
class WinDivertFakeTcpCarrier final : public Endpoint {
public:
  WinDivertFakeTcpCarrier(boost::asio::any_io_executor executor, std::string name,
                          WinDivertFakeTcpCarrierConfig cfg = {});
  ~WinDivertFakeTcpCarrier() override;

  WinDivertFakeTcpCarrier(const WinDivertFakeTcpCarrier&) = delete;
  auto operator=(const WinDivertFakeTcpCarrier&) -> WinDivertFakeTcpCarrier& = delete;
  WinDivertFakeTcpCarrier(WinDivertFakeTcpCarrier&&) = delete;
  auto operator=(WinDivertFakeTcpCarrier&&) -> WinDivertFakeTcpCarrier& = delete;

  [[nodiscard]] auto GetConfig() const noexcept -> const WinDivertFakeTcpCarrierConfig& { return _Cfg; }
  [[nodiscard]] auto GetFilterExpression() const -> const std::string& { return _FilterExpression; }

  auto Read(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Write(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> override;

protected:
  [[nodiscard]] auto GetName() const -> std::string override;
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  [[nodiscard]] auto ResolveEgressInterfaceIndex(uint32_t dstIpNetworkOrder, ErrorCode& errOut) noexcept -> uint32_t;

  boost::asio::any_io_executor _Executor;
  std::string _Name;
  WinDivertFakeTcpCarrierConfig _Cfg;
  std::string _FilterExpression;
  std::optional<PcapNgWriter> _PcapWriter;

  HANDLE _WinDivertHandle = INVALID_HANDLE_VALUE;
  HANDLE _ReadEvent = nullptr;
  HANDLE _WriteEvent = nullptr;

  std::optional<boost::asio::windows::object_handle> _ReadObjectHandle;
  std::optional<boost::asio::windows::object_handle> _WriteObjectHandle;

  uint32_t _CachedDstIpNetOrder = 0;
  uint32_t _CachedIfIdx = 0;
  std::chrono::steady_clock::time_point _CachedRouteExpiry{};
};

} // namespace gh
