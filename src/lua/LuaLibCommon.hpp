#pragma once

#include <memory>
#include <stdexcept>
#include <string>

#include <boost/asio.hpp>
#include <lua.hpp>

#include "LuaInterface.hpp"

#include "EndpointUdpDynMux.hpp"
#include "FecConfig.hpp"
#include "InterfaceCommonTypes.hpp"

namespace gh {

template <size_t N> struct FixedString {
  char value[N]{};
  constexpr FixedString(const char (&str)[N]) {
    for (size_t i = 0; i < N; ++i) {
      value[i] = str[i];
    }
  }
};

inline auto FormatLuaArgError(lua_State* L, int index, const char* expected) -> std::string {
  if (index > 0) {
    return std::string("bad argument #") + std::to_string(index) + " (" + expected + " expected, got " +
           luaL_typename(L, index) + ")";
  }
  return std::string("bad value (") + expected + " expected, got " + luaL_typename(L, index) + ")";
}

inline void SafeCheckType(lua_State* L, int index, int expectedType) {
  if (lua_type(L, index) != expectedType) {
    throw std::runtime_error(FormatLuaArgError(L, index, lua_typename(L, expectedType)));
  }
}

inline void SafeCheckAny(lua_State* L, int index) {
  if (lua_type(L, index) == LUA_TNONE) {
    if (index > 0) {
      throw std::runtime_error(std::string("bad argument #") + std::to_string(index) + " (value expected)");
    }
    throw std::runtime_error("bad value (value expected)");
  }
}

inline auto SafeCheckLString(lua_State* L, int index, size_t* len) -> const char* {
  if (lua_isstring(L, index) == 0) {
    throw std::runtime_error(FormatLuaArgError(L, index, "string"));
  }
  const char* str = lua_tolstring(L, index, len);
  if (str == nullptr) {
    throw std::runtime_error(FormatLuaArgError(L, index, "string"));
  }
  return str;
}

inline auto SafeCheckString(lua_State* L, int index) -> const char* {
  return SafeCheckLString(L, index, nullptr);
}

inline auto SafeCheckInteger(lua_State* L, int index) -> lua_Integer {
  int isNum = 0;
  lua_Integer val = lua_tointegerx(L, index, &isNum);
  if (isNum == 0) {
    throw std::runtime_error(FormatLuaArgError(L, index, "integer"));
  }
  return val;
}

inline auto SafeCheckNumber(lua_State* L, int index) -> lua_Number {
  int isNum = 0;
  lua_Number val = lua_tonumberx(L, index, &isNum);
  if (isNum == 0) {
    throw std::runtime_error(FormatLuaArgError(L, index, "number"));
  }
  return val;
}

template <FixedString TypeTag, typename Type> class LuaSafeUserData {
public:
  static constexpr auto GetTypeTag() -> const char* { return TypeTag.value; }
  static auto Get(lua_State* L, int index) -> Type* {
    auto* ptr = TryGet(L, index);
    if (ptr == nullptr) {
      throw std::runtime_error(FormatLuaArgError(L, index, TypeTag.value));
    }
    return ptr;
  }
  static auto TryGet(lua_State* L, int index) -> Type* {
    return static_cast<Type*>(luaL_testudata(L, index, TypeTag.value));
  }
  template <typename... Args> static auto New(lua_State* L, Args&&... args) -> Type* {
    return new (lua_newuserdata(L, sizeof(Type))) Type(std::forward<Args>(args)...);
  }
  template <typename ElementType = typename Type::element_type, typename... Args>
  static auto MakeShared(lua_State* L, Args&&... args) -> Type* {
    return new (lua_newuserdata(L, sizeof(Type))) Type(std::make_shared<ElementType>(std::forward<Args>(args)...));
  }
  static auto Gc(lua_State* L) -> int {
    if (auto* ptr = TryGet(L, 1)) {
      ptr->~Type();
    }
    return 0;
  }
};

class PipelineGraph;
class PipelineNodeBase;
template <typename Msg> class PipelineSink;
class GraphWorkerNode;
class FecSession;
class FecEncodeNode;
class FecDecodeNode;
class BatchCollectorSink;
class BatchAdapterNode;
class BatchFilterNode;
class UnbatchNode;
class EndpointNode;
template <typename Msg> class FanInNode;
template <typename Msg> class FanOutNode;
class Packet;
class Endpoint;
class Tun;
class Filter;
class FakeTcp;
class TcpPool;
class Udp;
class UdpMux;
class EndpointTunSplitIp;
class TunnelStatsLogger;
class VpnServer;

using LuaPipelineGraph = LuaSafeUserData<"Hole.graph", std::shared_ptr<PipelineGraph>>;
using LuaEndpointNode = LuaSafeUserData<"Hole.endpoint-node", std::shared_ptr<EndpointNode>>;
using LuaPipelineNode = LuaSafeUserData<"Hole.pipeline-node", std::shared_ptr<PipelineSink<Packet>>>;
using LuaFanInNode = LuaSafeUserData<"Hole.fan-in", std::shared_ptr<FanInNode<Packet>>>;
using LuaFanOutNode = LuaSafeUserData<"Hole.fan-out", std::shared_ptr<FanOutNode<Packet>>>;
using LuaFecSession = LuaSafeUserData<"Hole.fec-session", std::shared_ptr<FecSession>>;
using LuaFecEncodeNode = LuaSafeUserData<"Hole.fec-encode-node", std::shared_ptr<FecEncodeNode>>;
using LuaFecDecodeNode = LuaSafeUserData<"Hole.fec-decode-node", std::shared_ptr<FecDecodeNode>>;
using LuaBatchCollectorSink = LuaSafeUserData<"Hole.batch-collector", std::shared_ptr<BatchCollectorSink>>;
using LuaBatchAdapterNode = LuaSafeUserData<"Hole.batch-adapter", std::shared_ptr<BatchAdapterNode>>;
using LuaBatchFilterNode = LuaSafeUserData<"Hole.batch-filter", std::shared_ptr<BatchFilterNode>>;
using LuaUnbatchNode = LuaSafeUserData<"Hole.unbatch", std::shared_ptr<UnbatchNode>>;
using LuaEndpoint = LuaSafeUserData<"Hole.endpoint", std::shared_ptr<Endpoint>>;
using LuaTun = LuaSafeUserData<"Hole.tun", std::shared_ptr<Tun>>;
using LuaFilter = LuaSafeUserData<"Hole.filter", std::shared_ptr<Filter>>;
using LuaFakeTcp = LuaSafeUserData<"Hole.fake-tcp", std::shared_ptr<FakeTcp>>;
using LuaTcpPool = LuaSafeUserData<"Hole.tcp-pool", std::shared_ptr<TcpPool>>;
using LuaUdp = LuaSafeUserData<"Hole.udp", std::shared_ptr<Udp>>;
using LuaUdpMux = LuaSafeUserData<"Hole.udp-mux-server", std::shared_ptr<UdpMux>>;
using LuaUdpDynMux = LuaSafeUserData<"Hole.udp-dyn-mux", std::shared_ptr<UdpDynMux>>;
using LuaTunSplitIp = LuaSafeUserData<"Hole.tun-split-ip", std::shared_ptr<EndpointTunSplitIp>>;
using LuaTunnelStatsLogger = LuaSafeUserData<"Hole.stats-logger", std::shared_ptr<TunnelStatsLogger>>;
using LuaVpnServer = LuaSafeUserData<"Hole.vpn-server", std::shared_ptr<VpnServer>>;
using LuaChannelNotification =
    LuaSafeUserData<"Hole.channel-notification", std::shared_ptr<UdpDynMux::ChannelNotification>>;

template <int F(lua_State* L)> inline auto SafeCall(lua_State* L) -> int {
  bool hasError = false;
  try {
    return F(L);
  } catch (std::exception const& e) {
    lua_pushstring(L, e.what());
    hasError = true;
  } catch (...) {
    lua_pushliteral(L, "unknown C++ exception");
    hasError = true;
  }
  if (hasError) {
    return lua_error(L);
  }
  return 0;
}

inline auto SafeYieldContinue(lua_State* L, int /*status*/, lua_KContext /*ctx*/) -> int {
  bool ok = lua_toboolean(L, -1) != 0;
  lua_pop(L, 1);
  if (!ok) {
    return lua_error(L);
  }
  auto nargs = static_cast<int>(lua_tointeger(L, -1));
  lua_pop(L, 1);
  return nargs;
}

template <void F(lua_State* L)> inline auto SafeYield(lua_State* L) -> int {
  bool hasError = false;
  try {
    F(L);
  } catch (std::exception const& e) {
    lua_pushstring(L, e.what());
    hasError = true;
  } catch (...) {
    lua_pushliteral(L, "unknown C++ exception");
    hasError = true;
  }
  if (hasError) {
    return lua_error(L);
  }
  return lua_yieldk(L, 0, 0, SafeYieldContinue);
}

inline auto GetAddress(const char* str) -> boost::asio::ip::address_v6 {
  auto address = boost::asio::ip::make_address(str);
  if (address.is_v4()) {
    return boost::asio::ip::make_address_v6(boost::asio::ip::v4_mapped_t(), address.to_v4());
  } else {
    return address.to_v6();
  }
}

auto CheckLuaEndpoint(lua_State* L, int index) -> std::shared_ptr<Endpoint>;
auto CheckLuaPipelineNode(lua_State* L, int index) -> std::shared_ptr<PipelineSink<Packet>>;
auto CheckLuaPipelineBatchNode(lua_State* L, int index) -> std::shared_ptr<PipelineSink<std::span<Packet>>>;
auto CheckLuaGraphWorkerNode(lua_State* L, int index) -> std::shared_ptr<GraphWorkerNode>;
auto ParseLuaFecConfig(lua_State* L, int index) -> FecConfig;
void PushGraphSnapshot(lua_State* L, const Interface::GraphSnapshot& snapshot);

void RegisterFec(lua_State* L, LuaInterface& interface);
void RegisterFilter(lua_State* L, LuaInterface& interface);
void RegisterPipelineGraph(lua_State* L, LuaInterface& interface);
void RegisterEndpoint(lua_State* L, LuaInterface& interface);
void RegisterFakeTcp(lua_State* L, LuaInterface& interface);
void RegisterTcpPool(lua_State* L, LuaInterface& interface);
void RegisterUdp(lua_State* L, LuaInterface& interface);
void RegisterUdpMux(lua_State* L, LuaInterface& interface);
void RegisterUdpDynMux(lua_State* L, LuaInterface& interface);
void RegisterTunSplitIp(lua_State* L, LuaInterface& interface);
void RegisterTunnelStats(lua_State* L, LuaInterface& interface);
void RegisterVpnServer(lua_State* L, LuaInterface& interface);

} // namespace gh
