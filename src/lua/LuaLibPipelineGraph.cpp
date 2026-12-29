#include "LuaLibCommon.hpp"

#include <array>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "Endpoint.hpp"
#include "EndpointNode.hpp"
#include "ErrorCode.hpp"
#include "FecNodes.hpp"
#include "Filter.hpp"
#include "PipelineBatchNodes.hpp"
#include "PipelineGraph.hpp"
#include "PipelineNode.hpp"
#include "PipelineRoutingNodes.hpp"
#include "TunnelStatsLogger.hpp"

namespace gh {

void PushGraphSnapshot(lua_State* L, const Interface::GraphSnapshot& snapshot) {
  lua_createtable(L, 0, 2);

  lua_createtable(L, static_cast<int>(snapshot.Workers.size()), 0);
  for (std::size_t idx = 0; idx < snapshot.Workers.size(); ++idx) {
    lua_pushlstring(L, snapshot.Workers[idx].data(), snapshot.Workers[idx].size());
    lua_rawseti(L, -2, static_cast<lua_Integer>(idx + 1));
  }
  lua_setfield(L, -2, "workers");

  lua_createtable(L, static_cast<int>(snapshot.Edges.size()), 0);
  for (std::size_t idx = 0; idx < snapshot.Edges.size(); ++idx) {
    lua_createtable(L, 0, 2);
    lua_pushlstring(L, snapshot.Edges[idx].From.data(), snapshot.Edges[idx].From.size());
    lua_setfield(L, -2, "from");
    lua_pushlstring(L, snapshot.Edges[idx].To.data(), snapshot.Edges[idx].To.size());
    lua_setfield(L, -2, "to");
    lua_rawseti(L, -2, static_cast<lua_Integer>(idx + 1));
  }
  lua_setfield(L, -2, "edges");
}

auto CheckLuaPipelineNode(lua_State* L, int index) -> std::shared_ptr<PipelineSink<Packet>> {
  if (auto* node = LuaPipelineNode::TryGet(L, index)) {
    return *node;
  }
  if (auto* fanIn = LuaFanInNode::TryGet(L, index)) {
    return *fanIn;
  }
  if (auto* fanOut = LuaFanOutNode::TryGet(L, index)) {
    return *fanOut;
  }
  if (auto* fecEnc = LuaFecEncodeNode::TryGet(L, index)) {
    return *fecEnc;
  }
  if (auto* fecDec = LuaFecDecodeNode::TryGet(L, index)) {
    return *fecDec;
  }
  if (auto* collector = LuaBatchCollectorSink::TryGet(L, index)) {
    return *collector;
  }
  if (auto* epNode = LuaEndpointNode::TryGet(L, index)) {
    return (*epNode)->GetOutputSink();
  }
  throw std::runtime_error("expected Packet pipeline node or endpoint node");
}

auto CheckLuaPipelineBatchNode(lua_State* L, int index) -> std::shared_ptr<PipelineSink<std::span<Packet>>> {
  if (auto* adapter = LuaBatchAdapterNode::TryGet(L, index)) {
    return *adapter;
  }
  if (auto* bfilter = LuaBatchFilterNode::TryGet(L, index)) {
    return *bfilter;
  }
  if (auto* unbatch = LuaUnbatchNode::TryGet(L, index)) {
    return *unbatch;
  }
  if (auto* epNode = LuaEndpointNode::TryGet(L, index)) {
    return (*epNode)->GetBatchOutputSink();
  }
  throw std::runtime_error("expected batch pipeline node or endpoint node");
}

auto CheckLuaGraphWorkerNode(lua_State* L, int index) -> std::shared_ptr<GraphWorkerNode> {
  if (auto* fecEnc = LuaFecEncodeNode::TryGet(L, index)) {
    return *fecEnc;
  }
  if (auto* fecDec = LuaFecDecodeNode::TryGet(L, index)) {
    return *fecDec;
  }
  if (auto* epNode = LuaEndpointNode::TryGet(L, index)) {
    return *epNode;
  }
  if (auto* stats = LuaTunnelStatsLogger::TryGet(L, index)) {
    return *stats;
  }
  throw std::runtime_error("expected graph worker node");
}

namespace {

// --- PipelineGraph ---

auto GraphNew(lua_State* L) -> int {
  std::string name = "LuaPipelineGraph";
  if (lua_gettop(L) >= 1 && !lua_isnil(L, 1)) {
    name = SafeCheckString(L, 1);
  }

  LuaPipelineGraph::MakeShared(L, std::move(name));
  luaL_getmetatable(L, LuaPipelineGraph::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

void GraphStart(lua_State* L) {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(L, lua_upvalueindex(1)));

  interface.ScheduleResult([graph](this auto self, lua_State* /*L*/,
                                   int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    ErrorCode err = co_await graph->Start();
    if (err) {
      co_return std::unexpected("graph start error: " + err.message());
    }
    co_return 0;
  });
}

void GraphStop(lua_State* L) {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(L, lua_upvalueindex(1)));

  interface.Schedule([graph](this auto self, lua_State* /*L*/, int /*nres*/) -> Omni::Fiber::Coroutine<int> {
    co_await graph->Stop();
    co_return 0;
  });
}

void GraphAttach(lua_State* L) {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto& epNode = *LuaEndpointNode::Get(L, 2);
  std::shared_ptr<PipelineSink<Packet>> target;
  if (lua_gettop(L) >= 3 && !lua_isnil(L, 3)) {
    target = CheckLuaPipelineNode(L, 3);
  }
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(L, lua_upvalueindex(1)));

  interface.ScheduleResult([graph, epNode, target = std::move(target)](
                               this auto self, lua_State* /*L*/,
                               int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    ErrorCode err = co_await graph->AttachEndpoint(epNode, target);
    if (err) {
      co_return std::unexpected("graph attach error: " + err.message());
    }
    co_return 0;
  });
}

void GraphAttachBatch(lua_State* L) {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto& epNode = *LuaEndpointNode::Get(L, 2);
  std::shared_ptr<PipelineSink<std::span<Packet>>> target;
  if (lua_gettop(L) >= 3 && !lua_isnil(L, 3)) {
    target = CheckLuaPipelineBatchNode(L, 3);
  }
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(L, lua_upvalueindex(1)));

  interface.ScheduleResult([graph, epNode, target = std::move(target)](
                               this auto self, lua_State* /*L*/,
                               int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    ErrorCode err = co_await graph->AttachEndpoint(epNode, target);
    if (err) {
      co_return std::unexpected("graph attach_batch error: " + err.message());
    }
    co_return 0;
  });
}

void GraphDetach(lua_State* L) {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto& epNode = *LuaEndpointNode::Get(L, 2);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(L, lua_upvalueindex(1)));

  interface.ScheduleResult([graph, epNode](this auto self, lua_State* /*L*/,
                                           int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    ErrorCode err = co_await graph->DetachEndpoint(epNode);
    if (err) {
      co_return std::unexpected("graph detach error: " + err.message());
    }
    co_return 0;
  });
}

void GraphAttachWorker(lua_State* L) {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto worker = CheckLuaGraphWorkerNode(L, 2);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(L, lua_upvalueindex(1)));

  interface.ScheduleResult([graph, worker = std::move(worker)](
                               this auto self, lua_State* /*L*/,
                               int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    ErrorCode err = co_await graph->AttachWorker(worker);
    if (err) {
      co_return std::unexpected("graph attach_worker error: " + err.message());
    }
    co_return 0;
  });
}

void GraphDetachWorker(lua_State* L) {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto worker = CheckLuaGraphWorkerNode(L, 2);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(L, lua_upvalueindex(1)));

  interface.ScheduleResult([graph, worker = std::move(worker)](
                               this auto self, lua_State* /*L*/,
                               int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    ErrorCode err = co_await graph->DetachWorker(worker);
    if (err) {
      co_return std::unexpected("graph detach_worker error: " + err.message());
    }
    co_return 0;
  });
}

void GraphReplaceEndpoint(lua_State* L) {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto& epNode = *LuaEndpointNode::Get(L, 2);
  auto newEp = CheckLuaEndpoint(L, 3);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(L, lua_upvalueindex(1)));

  interface.ScheduleResult([graph, epNode, newEp = std::move(newEp)](
                               this auto self, lua_State* /*L*/,
                               int /*nres*/) -> Omni::Fiber::Coroutine<std::expected<int, std::string>> {
    ErrorCode err = co_await graph->ReplaceEndpoint(epNode, newEp);
    if (err) {
      co_return std::unexpected("graph replace_endpoint error: " + err.message());
    }
    co_return 0;
  });
}

auto GraphHasWorker(lua_State* L) -> int {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto worker = CheckLuaGraphWorkerNode(L, 2);
  lua_pushboolean(L, graph->HasWorker(worker) ? 1 : 0);
  return 1;
}

auto GraphSnapshot(lua_State* L) -> int {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  PushGraphSnapshot(L, graph->GetSnapshot());
  return 1;
}

auto GraphName(lua_State* L) -> int {
  auto& graph = *LuaPipelineGraph::Get(L, 1);
  auto name = graph->GetName();
  lua_pushlstring(L, name.data(), name.size());
  return 1;
}

const auto kGraphMethods = std::to_array<const struct luaL_Reg>({
    {.name = "start", .func = SafeYield<GraphStart>},
    {.name = "stop", .func = SafeYield<GraphStop>},
    {.name = "attach", .func = SafeYield<GraphAttach>},
    {.name = "attach_batch", .func = SafeYield<GraphAttachBatch>},
    {.name = "detach", .func = SafeYield<GraphDetach>},
    {.name = "attach_worker", .func = SafeYield<GraphAttachWorker>},
    {.name = "detach_worker", .func = SafeYield<GraphDetachWorker>},
    {.name = "has_worker", .func = SafeCall<GraphHasWorker>},
    {.name = "replace_endpoint", .func = SafeYield<GraphReplaceEndpoint>},
    {.name = "snapshot", .func = SafeCall<GraphSnapshot>},
    {.name = "name", .func = SafeCall<GraphName>},
    {.name = nullptr, .func = nullptr},
});

// --- EndpointNode ---

auto EndpointNodeNew(lua_State* L) -> int {
  auto endpoint = CheckLuaEndpoint(L, 1);
  std::string name;
  if (lua_gettop(L) >= 2 && !lua_isnil(L, 2)) {
    name = SafeCheckString(L, 2);
  }

  LuaEndpointNode::MakeShared(L, std::move(endpoint), std::move(name));
  luaL_getmetatable(L, LuaEndpointNode::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

auto IsEndpointNode(lua_State* L) -> int {
  lua_pushboolean(L, LuaEndpointNode::TryGet(L, 1) != nullptr);
  return 1;
}

auto EndpointNodeSink(lua_State* L) -> int {
  auto& epNode = *LuaEndpointNode::Get(L, 1);
  LuaPipelineNode::New(L, epNode->GetOutputSink());
  luaL_getmetatable(L, LuaPipelineNode::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

auto EndpointNodeName(lua_State* L) -> int {
  auto& epNode = *LuaEndpointNode::Get(L, 1);
  auto name = epNode->GetName();
  lua_pushlstring(L, name.data(), name.size());
  return 1;
}

auto EndpointNodeStats(lua_State* L) -> int {
  auto& epNode = *LuaEndpointNode::Get(L, 1);
  auto stats = epNode->GetTrafficStats();
  lua_createtable(L, 0, 4);
  lua_pushinteger(L, static_cast<lua_Integer>(stats.ForwardBytes));
  lua_setfield(L, -2, "forward_bytes");
  lua_pushinteger(L, static_cast<lua_Integer>(stats.BackwardBytes));
  lua_setfield(L, -2, "backward_bytes");
  lua_pushinteger(L, static_cast<lua_Integer>(stats.ForwardPackets));
  lua_setfield(L, -2, "forward_packets");
  lua_pushinteger(L, static_cast<lua_Integer>(stats.BackwardPackets));
  lua_setfield(L, -2, "backward_packets");
  return 1;
}

const auto kEndpointNodeMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaEndpointNode::Gc>},
    {.name = "sink", .func = SafeCall<EndpointNodeSink>},
    {.name = "name", .func = SafeCall<EndpointNodeName>},
    {.name = "stats", .func = SafeCall<EndpointNodeStats>},
    {.name = nullptr, .func = nullptr},
});

// --- PipelineNode & FilterNode ---

auto PipelineNodeName(lua_State* L) -> int {
  auto& node = *LuaPipelineNode::Get(L, 1);
  auto base = std::dynamic_pointer_cast<PipelineNodeBase>(node);
  auto name = base ? base->GetName() : std::string("unknown");
  lua_pushlstring(L, name.data(), name.size());
  return 1;
}

const auto kPipelineNodeMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaPipelineNode::Gc>},
    {.name = "name", .func = SafeCall<PipelineNodeName>},
    {.name = nullptr, .func = nullptr},
});

auto FilterNodeNew(lua_State* L) -> int {
  if (lua_gettop(L) < 3) {
    throw std::runtime_error("filter_node: expected (name, filter, next_node)");
  }
  std::string name = SafeCheckString(L, 1);
  auto& filter = *LuaFilter::Get(L, 2);
  std::shared_ptr<PipelineSink<Packet>> next;
  if (!lua_isnil(L, 3)) {
    next = CheckLuaPipelineNode(L, 3);
  }

  bool reverse = (lua_gettop(L) >= 4 && !lua_isnil(L, 4)) ? (lua_toboolean(L, 4) != 0) : false;
  LuaPipelineNode::MakeShared<FilterNode>(L, std::move(name), filter, std::move(next), reverse);
  luaL_getmetatable(L, LuaPipelineNode::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

// --- FanInNode ---

auto FanInNodeNew(lua_State* L) -> int {
  std::string name = SafeCheckString(L, 1);
  std::shared_ptr<PipelineSink<Packet>> output;
  if (lua_gettop(L) >= 2 && !lua_isnil(L, 2)) {
    output = CheckLuaPipelineNode(L, 2);
  }

  LuaFanInNode::MakeShared(L, std::move(name), std::move(output));
  luaL_getmetatable(L, LuaFanInNode::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

auto FanInNodeSetOutput(lua_State* L) -> int {
  auto& fanIn = *LuaFanInNode::Get(L, 1);
  std::shared_ptr<PipelineSink<Packet>> output;
  if (lua_gettop(L) >= 2 && !lua_isnil(L, 2)) {
    output = CheckLuaPipelineNode(L, 2);
  }
  fanIn->SetOutput(std::move(output));
  return 0;
}

void FanInNodeDrain(lua_State* L) {
  auto& fanIn = *LuaFanInNode::Get(L, 1);
  auto& interface = *static_cast<LuaInterface*>(lua_touserdata(L, lua_upvalueindex(1)));

  interface.Schedule([fanIn](this auto self, lua_State* /*L*/, int /*nres*/) -> Omni::Fiber::Coroutine<int> {
    co_await fanIn->Drain();
    co_return 0;
  });
}

auto FanInNodeName(lua_State* L) -> int {
  auto& fanIn = *LuaFanInNode::Get(L, 1);
  auto name = fanIn->GetName();
  lua_pushlstring(L, name.data(), name.size());
  return 1;
}

const auto kFanInNodeMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaFanInNode::Gc>},
    {.name = "set_output", .func = SafeCall<FanInNodeSetOutput>},
    {.name = "drain", .func = SafeYield<FanInNodeDrain>},
    {.name = "name", .func = SafeCall<FanInNodeName>},
    {.name = nullptr, .func = nullptr},
});

// --- FanOutNode ---

auto FanOutNodeNew(lua_State* L) -> int {
  std::string name = SafeCheckString(L, 1);
  bool isolateSecondaryErrors = (lua_gettop(L) >= 2 && !lua_isnil(L, 2)) ? (lua_toboolean(L, 2) != 0) : true;

  LuaFanOutNode::MakeShared(L, std::move(name), isolateSecondaryErrors);
  luaL_getmetatable(L, LuaFanOutNode::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

auto FanOutNodeAddTarget(lua_State* L) -> int {
  auto& fanOut = *LuaFanOutNode::Get(L, 1);
  auto target = CheckLuaPipelineNode(L, 2);
  bool isPrimary = lua_gettop(L) >= 3 ? (lua_toboolean(L, 3) != 0) : false;

  auto portId = fanOut->AddTarget(std::move(target), isPrimary);
  lua_pushinteger(L, static_cast<lua_Integer>(portId));
  return 1;
}

auto FanOutNodeRemoveTarget(lua_State* L) -> int {
  auto& fanOut = *LuaFanOutNode::Get(L, 1);
  auto portId = static_cast<PortId>(SafeCheckInteger(L, 2));
  fanOut->RemoveTarget(portId);
  return 0;
}

auto FanOutNodeName(lua_State* L) -> int {
  auto& fanOut = *LuaFanOutNode::Get(L, 1);
  auto name = fanOut->GetName();
  lua_pushlstring(L, name.data(), name.size());
  return 1;
}

const auto kFanOutNodeMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaFanOutNode::Gc>},
    {.name = "add_target", .func = SafeCall<FanOutNodeAddTarget>},
    {.name = "remove_target", .func = SafeCall<FanOutNodeRemoveTarget>},
    {.name = "name", .func = SafeCall<FanOutNodeName>},
    {.name = nullptr, .func = nullptr},
});

// --- Batch Wrappers ---

auto BatchCollectorNew(lua_State* L) -> int {
  auto downstream = CheckLuaPipelineBatchNode(L, 1);
  std::string name = "batch-collector";
  if (lua_gettop(L) >= 2 && !lua_isnil(L, 2)) {
    name = SafeCheckString(L, 2);
  }
  LuaBatchCollectorSink::MakeShared(L, std::move(name), std::move(downstream));
  luaL_getmetatable(L, LuaBatchCollectorSink::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

auto BatchCollectorName(lua_State* L) -> int {
  auto& node = *LuaBatchCollectorSink::Get(L, 1);
  auto name = node->GetName();
  lua_pushlstring(L, name.data(), name.size());
  return 1;
}

const auto kBatchCollectorMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaBatchCollectorSink::Gc>},
    {.name = "name", .func = SafeCall<BatchCollectorName>},
    {.name = nullptr, .func = nullptr},
});

auto BatchAdapterNew(lua_State* L) -> int {
  std::string name = SafeCheckString(L, 1);
  auto inner = CheckLuaPipelineNode(L, 2);
  auto& collector = *LuaBatchCollectorSink::Get(L, 3);
  LuaBatchAdapterNode::MakeShared(L, std::move(name), std::move(inner), collector);
  luaL_getmetatable(L, LuaBatchAdapterNode::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

auto BatchAdapterName(lua_State* L) -> int {
  auto& node = *LuaBatchAdapterNode::Get(L, 1);
  auto name = node->GetName();
  lua_pushlstring(L, name.data(), name.size());
  return 1;
}

const auto kBatchAdapterMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaBatchAdapterNode::Gc>},
    {.name = "name", .func = SafeCall<BatchAdapterName>},
    {.name = nullptr, .func = nullptr},
});

auto BatchFilterNew(lua_State* L) -> int {
  std::string name = SafeCheckString(L, 1);
  std::shared_ptr<Filter> filter;
  if (!lua_isnil(L, 2)) {
    filter = *LuaFilter::Get(L, 2);
  }
  auto next = CheckLuaPipelineBatchNode(L, 3);
  bool reverse = false;
  if (lua_gettop(L) >= 4 && !lua_isnil(L, 4)) {
    reverse = (lua_toboolean(L, 4) != 0);
  }
  LuaBatchFilterNode::MakeShared(L, std::move(name), std::move(filter), std::move(next), reverse);
  luaL_getmetatable(L, LuaBatchFilterNode::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

auto BatchFilterName(lua_State* L) -> int {
  auto& node = *LuaBatchFilterNode::Get(L, 1);
  auto name = node->GetName();
  lua_pushlstring(L, name.data(), name.size());
  return 1;
}

const auto kBatchFilterMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaBatchFilterNode::Gc>},
    {.name = "name", .func = SafeCall<BatchFilterName>},
    {.name = nullptr, .func = nullptr},
});

auto UnbatchNew(lua_State* L) -> int {
  std::string name = SafeCheckString(L, 1);
  auto next = CheckLuaPipelineNode(L, 2);
  LuaUnbatchNode::MakeShared(L, std::move(name), std::move(next));
  luaL_getmetatable(L, LuaUnbatchNode::GetTypeTag());
  lua_setmetatable(L, -2);
  return 1;
}

auto UnbatchName(lua_State* L) -> int {
  auto& node = *LuaUnbatchNode::Get(L, 1);
  auto name = node->GetName();
  lua_pushlstring(L, name.data(), name.size());
  return 1;
}

const auto kUnbatchMetatable = std::to_array<const struct luaL_Reg>({
    {.name = "__gc", .func = SafeCall<LuaUnbatchNode::Gc>},
    {.name = "name", .func = SafeCall<UnbatchName>},
    {.name = nullptr, .func = nullptr},
});

} // namespace

void RegisterPipelineGraph(lua_State* L, LuaInterface& interface) {
  // Module-level constructors & helpers (module table is at top of stack)
  lua_pushcfunction(L, SafeCall<GraphNew>);
  lua_setfield(L, -2, "graph");

  lua_pushcfunction(L, SafeCall<EndpointNodeNew>);
  lua_setfield(L, -2, "endpoint_node");

  lua_pushcfunction(L, SafeCall<IsEndpointNode>);
  lua_setfield(L, -2, "is_endpoint_node");

  lua_pushcfunction(L, SafeCall<FilterNodeNew>);
  lua_setfield(L, -2, "filter_node");

  lua_pushcfunction(L, SafeCall<FanInNodeNew>);
  lua_setfield(L, -2, "fan_in");

  lua_pushcfunction(L, SafeCall<FanOutNodeNew>);
  lua_setfield(L, -2, "fan_out");

  lua_pushcfunction(L, SafeCall<BatchCollectorNew>);
  lua_setfield(L, -2, "batch_collector");

  lua_pushcfunction(L, SafeCall<BatchAdapterNew>);
  lua_setfield(L, -2, "batch_adapter");

  lua_pushcfunction(L, SafeCall<BatchFilterNew>);
  lua_setfield(L, -2, "batch_filter");

  lua_pushcfunction(L, SafeCall<UnbatchNew>);
  lua_setfield(L, -2, "unbatch");

  // PipelineGraph metatable with separate __index methods table exposed to init.lua
  luaL_newmetatable(L, LuaPipelineGraph::GetTypeTag());
  lua_pushcfunction(L, SafeCall<LuaPipelineGraph::Gc>);
  lua_setfield(L, -2, "__gc");

  lua_newtable(L);
  lua_pushlightuserdata(L, &interface);
  luaL_setfuncs(L, kGraphMethods.data(), 1);
  // Expose methods table to init.lua so high-level helpers can be attached to Graph instances
  lua_pushvalue(L, -1);
  lua_setfield(L, -4, "_graph_methods");
  lua_setfield(L, -2, "__index");
  lua_pop(L, 1);

  // EndpointNode metatable
  luaL_newmetatable(L, LuaEndpointNode::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  luaL_setfuncs(L, kEndpointNodeMetatable.data(), 0);
  lua_pop(L, 1);

  // PipelineNode metatable
  luaL_newmetatable(L, LuaPipelineNode::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  luaL_setfuncs(L, kPipelineNodeMetatable.data(), 0);
  lua_pop(L, 1);

  // FanInNode metatable
  luaL_newmetatable(L, LuaFanInNode::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  lua_pushlightuserdata(L, &interface);
  luaL_setfuncs(L, kFanInNodeMetatable.data(), 1);
  lua_pop(L, 1);

  // FanOutNode metatable
  luaL_newmetatable(L, LuaFanOutNode::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  luaL_setfuncs(L, kFanOutNodeMetatable.data(), 0);
  lua_pop(L, 1);

  luaL_newmetatable(L, LuaBatchCollectorSink::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  luaL_setfuncs(L, kBatchCollectorMetatable.data(), 0);
  lua_pop(L, 1);

  luaL_newmetatable(L, LuaBatchAdapterNode::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  luaL_setfuncs(L, kBatchAdapterMetatable.data(), 0);
  lua_pop(L, 1);

  luaL_newmetatable(L, LuaBatchFilterNode::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  luaL_setfuncs(L, kBatchFilterMetatable.data(), 0);
  lua_pop(L, 1);

  luaL_newmetatable(L, LuaUnbatchNode::GetTypeTag());
  lua_pushvalue(L, -1);
  lua_setfield(L, -2, "__index");
  luaL_setfuncs(L, kUnbatchMetatable.data(), 0);
  lua_pop(L, 1);
}

} // namespace gh
