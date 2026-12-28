# GreatHole Lua Scripting Module (`great-hole`)

The `src/lua` module provides the standalone Linux CLI executable (`great-hole`) driven by Lua configuration scripts. Scripts construct endpoints, filters, VPN servers, and directed acyclic graph (`PipelineGraph`) data planes via the built-in `hole` global module.

---

## Global Module: `hole`

### Lifecycle
- `hole.wait_for_exit()`: Yields until the process receives a stop signal (e.g. `SIGINT` / `SIGTERM`).

### Endpoints & Transports
- `hole.tun(name [, { send_buffer_bytes = int }])` -> `Tun` (`:start()`, `:stop()`, usable as an `Endpoint`; omit or pass `nil` to keep the system default)
- `hole.tun_split_ip(name)` -> `TunSplitIp` (`:start()`, `:stop()`, `:create_channel(ips)`, `:remove_channel(ch)`)
- `hole.udp([port])` -> `Udp` (`:start()`, `:stop()`, `:create_channel(endpoint | host, port)`)
- `hole.udp_mux_server([port])` -> `UdpMux` (`:start()`, `:stop()`, `:create_channel(id [, endpoint | host, port])`)
- `hole.tcp_pool([port [, opts]] | [opts])` -> `TcpPool` (`:start()`, `:stop()`, `:create_channel(psk [, endpoint | host, port] [, ch_opts])`, `:stats()`)
- `hole.udp_dyn_mux([port])` -> `UdpDynMux` (`:start()`, `:stop()`, `:create_channel(psk16 [, endpoint | host, port])`, `:remove_channel(ch)`, `:set_channel_notification(notif)`)

### Filters
- `hole.filter_xor(key)` -> `Filter` (XOR key must be at least 32 bytes).

### VPN Server
- `hole.vpn_server(tun_split, udp_dyn_mux [, filters])` -> `VpnServer`
  - `vpn:start()` / `vpn:stop()`
  - `vpn:register_peer(psk16, { ip1, ip2, ... })`
  - `vpn:unregister_peer(psk16)`
  - `vpn:as_udp_dyn_mux_channel_notification()`
  - `vpn:snapshot()` -> `{ workers = { ... }, edges = { { from = ..., to = ... }, ... } } | nil`

---

## PipelineGraph API

The legacy `hole.pipeline(...)` API has been removed. All packet forwarding topologies are built on `PipelineGraph` using two layers: low-level C++ DAG primitives and high-level `init.lua` helpers.

### 1. Low-Level DAG Primitives (C++)

#### `hole.graph([name])` -> `Graph`
Control-plane owner for worker fibers and DAG routing.
- `graph:start()` — Starts the graph control plane. Must be called before `attach` / `replace_endpoint`.
- `graph:stop()` — Stops all attached endpoint workers and clears read targets.
- `graph:attach(ep_node, target_node)` — Attaches an `EndpointNode` reader worker forwarding packets into `target_node` (any `PipelineNode`, `FanInNode`, `FanOutNode`, `EndpointNode` (auto-resolved to its output sink), or `nil`).
- `graph:detach(ep_node)` — Detaches and joins the `EndpointNode` worker.
- `graph:replace_endpoint(ep_node, new_ep)` — Hot-swaps the underlying `Endpoint` of a running `EndpointNode`.
- `graph:snapshot()` -> `{ workers = { string... }, edges = { { from = string, to = string }... } }`
- `graph:name()` -> `string`

#### `hole.endpoint_node(ep [, name])` -> `EndpointNode`
Single-caller adapter around an `Endpoint` (no internal mutex or queue).
- `ep_node:sink()` -> `PipelineNode` (output sink for writing into the endpoint)
- `ep_node:name()` -> `string`
- `ep_node:stats()` -> `{ forward_bytes, backward_bytes, forward_packets, backward_packets }`
- `hole.is_endpoint(value)` -> `boolean`
- `hole.is_endpoint_node(value)` -> `boolean`

#### `hole.filter_node(name, filters, next_node [, reverse])` -> `PipelineNode`
Applies a single `Filter` or an array `{ f1, f2, ... }` inline before forwarding to `next_node` (`PipelineNode` or `EndpointNode`). Set `reverse = true` to apply filters in reverse order.
- `node:name()` -> `string`

#### `hole.fan_in(name [, output_node])` -> `FanInNode`
Direct-mode `N -> 1` serializer. Required whenever multiple upstream fibers write to the same `EndpointNode`.
- `fan_in:set_output(output_node)` — Updates the downstream target (or `nil` to drop).
- `fan_in:drain()` — Waits for any in-flight downstream `Push()` to finish (useful after `replace_endpoint` before stopping the old endpoint).
- `fan_in:name()` -> `string`

#### `hole.fan_out(name [, isolate_secondary_errors])` -> `FanOutNode`
Broadcast / Tee `1 -> N` node (`isolate_secondary_errors` defaults to `true`).
- `fan_out:add_target(target_node [, is_primary])` -> `port_id` (integer)
- `fan_out:remove_target(port_id)`
- `fan_out:name()` -> `string`

### 2. High-Level Helpers (`init.lua`)

#### `hole.chain(filters, target [, opts])` -> `PipelineNode`
Wraps `target` with `hole.filter_node` if `filters` is non-empty; otherwise returns `target` (or `target:sink()` if `target` is an `EndpointNode`). `opts` supports `{ name = string, reverse = boolean }`.

#### `graph:connect(a, b [, opts])` -> `{ a = EndpointNode, b = EndpointNode, detach = function() }`
Creates a bidirectional link between two endpoints (or existing `EndpointNode`s). When `opts.filters` is provided, filters are applied forward on `a -> b` and in reverse on `b -> a`.
- `opts`: `{ filters = { ... }, name_a = string, name_b = string, filter_name_ab = string, filter_name_ba = string }`

#### `graph:connect_one_way(src, dst [, opts])` -> `EndpointNode`
Attaches a unidirectional path `src -> [filters] -> dst`. `dst` may be a `PipelineNode`, `FanInNode`, `FanOutNode`, `EndpointNode`, raw `Endpoint` (auto-wrapped in an `EndpointNode`), or `nil`.
- `opts`: `{ filters = { ... }, reverse = boolean, name = string, dst_name = string, filter_name = string }`

---

## Examples

### Bidirectional Link (Simple)
```lua
local g = hole.graph("udp-bridge")
g:start()

local link = g:connect(c1, c2, {
  filters = { xor_filter },
  name_a = "c1",
  name_b = "c2",
})

hole.wait_for_exit()
g:stop()
```

### Multi-Channel FanIn / FanOut with Hot-Swap & Introspection
```lua
local g = hole.graph("multi-channel")
g:start()

local tun_node = hole.endpoint_node(tun, "tun0")
local ch1_node = hole.endpoint_node(ch1, "ch1")
local ch2_node = hole.endpoint_node(ch2, "ch2")

local tun_in = hole.fan_in("tun-in", tun_node)
local tee = hole.fan_out("broadcast")
tee:add_target(hole.filter_node("xor-1", { xor_filter }, ch1_node), true)
tee:add_target(hole.filter_node("xor-2", { xor_filter }, ch2_node), false)

g:attach(tun_node, tee)
g:attach(ch1_node, hole.filter_node("xor-1-rev", { xor_filter }, tun_in, true))
g:attach(ch2_node, hole.filter_node("xor-2-rev", { xor_filter }, tun_in, true))

local snap = g:snapshot()
local stats = tun_node:stats()

-- Hot-swap underlying TUN endpoint safely
g:replace_endpoint(tun_node, new_tun)
tun_in:drain()
```
