# GreatHole Lua Module Internal Design (`src/lua`)

This document describes the internal architecture of the Lua scripting host, coroutine bridging with OmniFiber, userdata type safety, and the two-layer `PipelineGraph` binding.

---

## 1. Execution & Coroutine Bridge (`LuaEngine`, `LuaInterface`)

- **`LuaEngine::DoFile`** initializes a Lua thread (`lua_newthread`), opens standard libraries, registers the C++ `hole` module via `LuaOpenHole(co, _Interface)`, runs the embedded `init.lua` binary blob (`_binary_init_lua_start`..`_end` linked via `ld -r --format=binary`), and then loads and runs the user script.
- **Async Yield/Resume Model & No-`longjmp`-in-C++ Rule**:
  - Standard Lua C error-raising APIs (`luaL_check*`, `luaL_opt*`, `luaL_argerror`, `luaL_error`, `lua_error`) unwind via `longjmp`, which skips C++ destructors of live stack objects (`std::string`, `std::vector`, `std::shared_ptr`, `std::exception`, etc.) and causes undefined behavior / leaks.
  - **Rule**: No C++ binding body wrapped in `SafeCall<Fn>` or `SafeYield<Fn>` (nor `LuaSafeUserData::Get` / `Gc`) may call any `longjmp`-raising Lua API on argument/type validation failures. All validation must use the `Safe*` helpers in `LuaLibCommon.hpp` (or throw C++ exceptions directly).
  - Synchronous C++ bindings are wrapped in `SafeCall<Fn>` and asynchronous bindings (anything that `co_await`s OmniFiber operations such as `Start()`, `Stop()`, `AttachWorker()`, `Drain()`) are wrapped in `SafeYield<Fn>`.
  - Inside `SafeCall` / `SafeYield`, `catch (std::exception const& e)` (and `catch (...)`) pushes the error string onto the Lua stack with `lua_pushstring` (avoiding `luaL_error` format-string hazards), sets a `bool hasError = true` flag, and exits the `try`/`catch` block so the caught exception object is destroyed cleanly before invoking `return lua_error(L);`.
  - Inside `SafeYield<Fn>`, `Fn` calls `interface.Schedule([capture...](lua_State* L, int nres) -> Omni::Fiber::Coroutine<int> { ... })` and `SafeYield` returns `lua_yieldk(L, 0, 0, SafeYieldContinue)` after exiting the `try`/`catch` block.
  - `LuaEngine::RunLoop` catches `LUA_YIELD` and wraps `co_await _Interface.Resume(co, nres)` in `try`/`catch`:
    - On success, it pushes `nargs` and `true` onto `co` and calls `lua_resume(..., nargs + 2, &nres)`. `SafeYieldContinue` pops the flag and `nargs` and returns `nargs`.
    - On C++ exception, it pushes `e.what()` and `false` onto `co` and calls `lua_resume(..., 2, &nres)`. `SafeYieldContinue` pops `false` and calls `lua_error(L)` with no live C++ objects on the stack, allowing Lua 5.2+ yieldable `pcall` (such as `graph:connect` rollback) to catch async C++ errors cleanly.

---

## 2. Type-Safe UserData (`LuaSafeUserData`) & `Safe*` Argument Validation Helpers

Defined in `LuaLibCommon.hpp`:
- **Exception-Safe Argument Validation (`Safe*` helpers)**:
  - `SafeCheckType(L, index, expectedType)` — validates via `lua_type` and throws `std::runtime_error` on mismatch.
  - `SafeCheckAny(L, index)` — validates `lua_type != LUA_TNONE` and throws `std::runtime_error` if missing.
  - `SafeCheckLString(L, index, len)` / `SafeCheckString(L, index)` — validates via `lua_isstring` + `lua_tolstring` and throws `std::runtime_error` on mismatch.
  - `SafeCheckInteger(L, index)` — validates via `lua_tointegerx` and throws `std::runtime_error` on mismatch.
  - `SafeCheckNumber(L, index)` — validates via `lua_tonumberx` and throws `std::runtime_error` on mismatch.
- **`LuaSafeUserData<FixedString TypeTag, typename Type>`**:
  - Wraps `std::shared_ptr<T>` inside Lua full userdata with compile-time metatable tag checking via `luaL_testudata` (`TryGet`) and placement-new / explicit destructor `__gc`.
  - `Get(L, index)` delegates to `TryGet` and throws `std::runtime_error` on mismatch (never calls `luaL_checkudata`).
  - `Gc(L)` guards destruction with `if (auto* ptr = TryGet(L, 1)) { ptr->~Type(); }` so invalid userdata cannot trigger a `longjmp` or null dereference.
- Polymorphic node acceptance is handled by `CheckLuaPipelineNode(lua_State* L, int index)`, which accepts:
  - `LuaPipelineNode` (`std::shared_ptr<PipelineSink<Packet>>`)
  - `LuaPacketOperatorNode` (`std::shared_ptr<PacketOperatorNode>`, also accepted by `CheckLuaGraphWorkerNode` for `graph:attach_worker` / `graph:detach_worker`)
  - `LuaFanInNode` (`std::shared_ptr<FanInNode<Packet>>`)
  - `LuaFanOutNode` (`std::shared_ptr<FanOutNode<Packet>>`)
  - `LuaEndpointNode` (`std::shared_ptr<EndpointNode>`, automatically resolving to `GetOutputSink()`)
- `LuaFecSession` (`std::shared_ptr<FecSession>`) exposes shared FEC session telemetry (`:stats()`) and feeds `hole.fec_encode_node` / `hole.fec_decode_node`, both of which return a generic `LuaPacketOperatorNode`.

---

## 3. Two-Layer `PipelineGraph` Binding (`LuaLibPipelineGraph.cpp` + `init.lua`)

### C++ Primitive Layer
- Registers constructors (`hole.graph`, `hole.endpoint_node`, `hole.is_endpoint_node`, `hole.filter_node` for single-filter `FilterNode(name, filter, next)`, `hole.fan_in`, `hole.fan_out`) and metatables for `Hole.graph`, `Hole.endpoint-node`, `Hole.pipeline-node`, `Hole.fan-in`, and `Hole.fan-out`.
- All Lua pipeline node bindings are currently scoped to `Packet` (`PipelineSink<Packet>`, `FanInNode<Packet>`, `FanOutNode<Packet>`). Incompatible type checks and constraint failures from `AttachWorker()` throw C++ exceptions caught cleanly by `SafeCall` / `SafeYield` (no `longjmp` in C++).
- `PushGraphSnapshot` converts `Interface::GraphSnapshot` into `{ workers = { ... }, edges = { { from = ..., to = ... }, ... } }` and is shared between `graph:snapshot()` and `vpn_server:snapshot()`.

### `init.lua` Extension Mechanism
- `Hole.graph`'s metatable separates `__gc` from its `__index` methods table.
- During `RegisterPipelineGraph`, the `__index` methods table is temporarily exposed on `hole._graph_methods`.
- When embedded `init.lua` runs (immediately after `LuaOpenHole` and before any user script), it grabs `hole._graph_methods`, clears `hole._graph_methods = nil`, and attaches high-level helpers (`connect`, `connect_fec`, `connect_one_way`) directly onto the `Graph` method table without requiring Lua's `debug` library.
- `graph:connect(a, b, opts)` rolls back the first `attach` via `pcall` if the second `attach` fails, relying on Lua 5.2+ yieldable `pcall`.
