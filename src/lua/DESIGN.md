# GreatHole Lua Module Internal Design (`src/lua`)

This document describes the internal architecture of the Lua scripting host, coroutine bridging with OmniFiber, userdata type safety, and the two-layer `PipelineGraph` binding.

---

## 1. Execution & Coroutine Bridge (`LuaEngine`, `LuaInterface`)

- **`LuaEngine::DoFile`** initializes a Lua thread (`lua_newthread`), opens standard libraries, registers the C++ `hole` module via `LuaOpenHole(co, _Interface)`, runs the embedded `init.lua` binary blob (`_binary_init_lua_start`..`_end` linked via `ld -r --format=binary`), and then loads and runs the user script.
- **Async Yield/Resume Model**:
  - Synchronous C++ bindings are wrapped in `SafeCall<Fn>` (catches `std::exception` and converts to `luaL_error`).
  - Asynchronous C++ bindings (anything that `co_await`s OmniFiber operations such as `Start()`, `Stop()`, `AttachEndpoint()`, `Drain()`) are wrapped in `SafeYield<Fn>`.
  - Inside `Fn`, the binding calls `interface.Schedule([capture...](lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> { ... })` and `SafeYield` immediately returns `lua_yield(L, 0)`.
  - `LuaEngine::RunLoop` catches `LUA_YIELD`, `co_await`s `_Interface.Resume(co, nres)` on the OmniFiber scheduler, and resumes the Lua coroutine with the returned result count.

---

## 2. Type-Safe UserData (`LuaSafeUserData`)

Defined in `LuaLibCommon.hpp`:
- `LuaSafeUserData<FixedString TypeTag, typename Type>` wraps `std::shared_ptr<T>` inside Lua full userdata with compile-time metatable tag checking (`luaL_checkudata` / `luaL_testudata`) and placement-new / explicit destructor `__gc`.
- Polymorphic node acceptance is handled by `CheckLuaPipelineNode(lua_State* L, int index)`, which accepts:
  - `LuaPipelineNode` (`std::shared_ptr<PipelineNode>`)
  - `LuaFanInNode` (`std::shared_ptr<FanInNode>`)
  - `LuaFanOutNode` (`std::shared_ptr<FanOutNode>`)
  - `LuaEndpointNode` (`std::shared_ptr<EndpointNode>`, automatically resolving to `GetOutputSink()`)

---

## 3. Two-Layer `PipelineGraph` Binding (`LuaLibPipelineGraph.cpp` + `init.lua`)

### C++ Primitive Layer
- Registers constructors (`hole.graph`, `hole.endpoint_node`, `hole.is_endpoint_node`, `hole.filter_node`, `hole.fan_in`, `hole.fan_out`) and metatables for `Hole.graph`, `Hole.endpoint-node`, `Hole.pipeline-node`, `Hole.fan-in`, and `Hole.fan-out`.
- `PushGraphSnapshot` converts `Interface::GraphSnapshot` into `{ workers = { ... }, edges = { { from = ..., to = ... }, ... } }` and is shared between `graph:snapshot()` and `vpn_server:snapshot()`.

### `init.lua` Extension Mechanism
- `Hole.graph`'s metatable separates `__gc` from its `__index` methods table.
- During `RegisterPipelineGraph`, the `__index` methods table is temporarily exposed on `hole._graph_methods`.
- When embedded `init.lua` runs (immediately after `LuaOpenHole` and before any user script), it grabs `hole._graph_methods`, clears `hole._graph_methods = nil`, and attaches high-level helpers (`connect`, `connect_one_way`) directly onto the `Graph` method table without requiring Lua's `debug` library.
- `graph:connect(a, b, opts)` rolls back the first `attach` via `pcall` if the second `attach` fails, relying on Lua 5.2+ yieldable `pcall`.
