# GreatHole Lua Scripting Module (`great-hole`)

The `src/lua` module provides the standalone Linux CLI executable (`great-hole`) driven by Lua configuration scripts. Scripts construct endpoints, filters, VPN servers, and directed acyclic graph (`PipelineGraph`) data planes via the built-in `hole` global module.

---

## Global Module: `hole`

### Lifecycle
- `hole.wait_for_exit()`: Yields until the process receives a stop signal (e.g. `SIGINT` / `SIGTERM`).
- `hole.worker_id` / `hole.worker_count`: 1-based queue index and total worker count when launched with `great-hole --workers N` (`-w N`, `0` = auto hardware concurrency).
- `hole.derive_worker_psk(master_psk [, worker_id [, out_len]])` -> `string`: Derives a deterministic per-worker sub-PSK for multi-queue FEC/channel sharding.
- `hole.stable_hash(data [, seed])` -> `integer`: Deterministic SipHash-2-4 hash (two's-complement signed 64-bit Lua integer; may be negative when bit 63 is set, bit-preserving for `hole.jump_hash`).
- `hole.jump_hash(key, buckets)` -> `integer`: Jump Consistent Hash bucket in `[0, buckets)`.

### Endpoints & Transports
- `hole.tun(name [, { send_buffer_bytes = int, multi_queue = bool }])` -> `Tun` (`:start()`, `:stop()`, usable as an `Endpoint`; omit `send_buffer_bytes` or pass `nil` to keep the system default)
- `hole.tun_split_ip(name)` -> `TunSplitIp` (`:start()`, `:stop()`, `:create_channel(ips)`, `:remove_channel(ch)`)
- `hole.udp([port [, { reuse_port = bool }]])` -> `Udp` (`:start()`, `:stop()`, `:create_channel(endpoint | host, port)`)
- `hole.udp_mux_server([port])` -> `UdpMux` (`:start()`, `:stop()`, `:create_channel(id [, endpoint | host, port])`)
- `hole.tcp_pool([port [, opts]] | [opts])` -> `TcpPool` (`:start()`, `:stop()`, `:create_channel(psk [, endpoint | host, port] [, ch_opts])`, `:stats()`)
- `hole.fake_tcp([carrier_ep,] [opts])` -> `FakeTcp` (`:start()`, `:stop()`, `:create_channel(psk [, endpoint | host, port] [, ch_opts])`, `:stats()`)
- `hole.udp_dyn_mux([port [, { reuse_port = bool }]])` -> `UdpDynMux` (`:start()`, `:stop()`, `:create_channel(psk16 [, endpoint | host, port])`, `:remove_channel(ch)`, `:set_channel_notification(notif)`, `:set_rx_id_sharding(worker_index, worker_count)`)

### Filters
- `hole.filter_xor(key)` -> `Filter` (non-empty XOR key; `FilterXor` throws on empty key, Lua requires at least 32 bytes).
- `hole.filter_chacha20_poly1305(key [, opts])` -> `Filter` (RFC 8439 AEAD; `opts`: `{ replay_protection = bool }`). Cloned per peer/session automatically by `VpnServer`/`VpnClient`.
- `hole.filter_loss(opts)` -> `Filter` (`FilterLossSimulator`, `opts`: `{ pattern = 0..6 | string, rate = float, rate2 = float, burst = int, seed = int, drop_control_frames = bool }`).

### Telemetry & Bounded CSV Stats Logger
- `hole.stats_logger([opts])` (alias `hole.fec_stats([opts])`) -> `TunnelStatsLogger` (usable both standalone via `:start()`/`:stop()` and as a `GraphWorkerNode` via `graph:attach_worker(stats)` or `graph:connect_fec(..., { stats = stats })`)
  - `hole.is_stats_logger(value)` -> `boolean`
  - `opts`: `{ enabled = true, interval_ms = 60000, sys_interval_ms = 10000, csv = true, csv_dir = "/var/log/great-hole/stats", prefix = "tunnel-stats", sys_interface = "", keep_days = 7, max_file_mb = 8, max_total_mb = 64, min_free_mb = 256, event_log = true, ring_entries = 3600 }`
  - `stats:watch(target)` (`FecSession` | `FecEncodeNode` | `FecDecodeNode` | `EndpointNode` | `Endpoint` | `TcpPool` | `FakeTcp` | `VpnServer`)
  - `stats:sample_now()` / `stats:flush()` / `stats:snapshot()` (alias `stats:stats()`)

### VPN Server
- `hole.vpn_server(tun_split, transport [, filter [, fec [, stats_logger]]])` -> `VpnServer`
  - `transport`: `UdpDynMux`, `TcpPool`, or `FakeTcp`
  - `filter` (optional): a single `Filter` userdata or `nil` (e.g. `hole.filter_chacha20_poly1305(key32)`). Cloned per peer automatically via `Filter::Clone()`.
  - `fec` (optional): `FecSession` userdata or FEC configuration table (`{ overhead = 0.25, algo = "ewma_dynamic", ... }`)
  - `vpn:start()` / `vpn:stop()`
  - `vpn:register_peer(psk, { ip1, ip2, ... })` (`psk`: 16..64 bytes)
  - `vpn:unregister_peer(psk)` (`psk`: 16..64 bytes)
  - `vpn:set_stats_logger(stats_logger | nil)` (throws if replacing an attached owned logger or passing an unstarted logger while running)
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
- `graph:attach_batch(ep_node, batch_target)` — Attaches an `EndpointNode` in typed `std::span<Packet>` batch mode forwarding into a `BatchAdapterNode`, `BatchFilterNode`, `UnbatchNode`, or `EndpointNode`.
- `graph:detach(ep_node)` — Detaches and joins the `EndpointNode` worker.
- `graph:attach_worker(worker)` — Attaches a `GraphWorkerNode` (such as `FecEncodeNode` or `FecDecodeNode`) to the graph.
- `graph:detach_worker(worker)` — Detaches and joins a `GraphWorkerNode`.
- `graph:has_worker(worker)` -> `boolean` — Returns whether `worker` is currently attached to the graph.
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

#### `hole.filter_node(name, filter, next_node [, reverse])` -> `PipelineNode`
Applies a single `Filter` inline (`Pipe` when `reverse` is `false`/omitted, `PipeReverse` when `reverse` is `true`) before forwarding to `next_node` (`PipelineSink<Packet>` or `EndpointNode`).
- `node:name()` -> `string`

#### Generic Batch Wrappers (`PipelineBatchNodes.hpp`)
- `hole.batch_collector(downstream_batch [, name])` -> `BatchCollectorSink` — Collects single-packet outputs inside a `BatchAdapterNode` batch loop and forwards out-of-band async worker pushes directly.
- `hole.batch_adapter(name, inner_entry, collector)` -> `BatchAdapterNode` — Wraps any single-packet node or subgraph (`inner_entry -> ... -> collector`) into a `std::span<Packet>` batch node with constraint translation and `MaxBatchSize` chunking.
- `hole.batch_filter(name, filter, next_batch [, reverse])` -> `BatchFilterNode` — Zero-extra-coroutine-frame batch filter supporting `reverse` (`PipeReverse`) and headroom constraint propagation.
- `hole.unbatch(name, next_single)` -> `UnbatchNode` — Bridges `std::span<Packet>` back to any single-packet `PipelineSink<Packet>`.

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

#### `hole.fec_session([opts])` / `hole.fec_encode_node(...)` / `hole.fec_decode_node(...)`
Stateful Cauchy GF(256) RS Forward Error Correction session and `PipelineGraph` nodes:
- `hole.is_fec_session(value)` -> `boolean`
- `hole.fec_session([opts])` -> `FecSession` (`session:stats()` returns structured encoder/decoder/RTT/loss counters; `opts` configures `timeout_ms`, `overhead`, `max_overhead`, `algo`, `interleave_depth`, `reorder_hold_ms`, `loss_deadband`, `mtu`, `max_batch`, `ping_interval_ms`, etc.).
- `hole.fec_encode_node(name, session [, output_node])` -> `FecEncodeNode` (`:set_output(node)`, `:stats()`, `:name()`).
- `hole.fec_decode_node(name, session [, output_node])` -> `FecDecodeNode` (`:set_output(node)`, `:stats()`, `:name()`).

### 2. High-Level Helpers (`init.lua`)

#### `hole.chain(filter, target [, opts])` -> `PipelineNode`
Wraps `target` with `hole.filter_node` if `filter` is non-nil; otherwise returns `target` (or `target:sink()` if `target` is an `EndpointNode`). `opts` supports `{ name = string, reverse = boolean }`.

#### `graph:connect(a, b [, opts])` -> `{ a = EndpointNode, b = EndpointNode, detach = function() }`
Creates a bidirectional link between two endpoints (or existing `EndpointNode`s). When `opts.filter` is provided, it is applied forward (`reverse = false`) on `a -> b` and reverse (`reverse = true`) on `b -> a`.
- `opts`: `{ filter = Filter, name_a = string, name_b = string, filter_name_ab = string, filter_name_ba = string }`

#### `graph:connect_fec(inner, outer, session_or_opts [, opts])` -> `{ inner, outer, encode, decode, session, stats = fn, detach = fn }`
Wires a bidirectional FEC-protected link (`inner -> BatchAdapter(fec_encode) -> [BatchFilter(filter, false)] -> outer` and `outer -> [BatchFilter(filter, true)] -> BatchAdapter(fec_decode) -> inner`), staying in full typed `std::span<Packet>` batch mode both with and without `opts.filter`.
- `opts`: `{ filter = Filter, stats = TunnelStatsLogger, attach_stats = boolean, name_inner = string, name_outer = string, encode_name = string, decode_name = string, filter_name_out = string, filter_name_in = string }`

#### `graph:connect_one_way(src, dst [, opts])` -> `EndpointNode`
Attaches a unidirectional path `src -> [filter] -> dst`. `dst` may be a `PipelineNode`, `FanInNode`, `FanOutNode`, `EndpointNode`, raw `Endpoint` (auto-wrapped in an `EndpointNode`), or `nil`.
- `opts`: `{ filter = Filter, reverse = boolean, name = string, dst_name = string, filter_name = string }`

---

## Examples

### Bidirectional Link (Simple)
```lua
local g = hole.graph("udp-bridge")
g:start()

local link = g:connect(c1, c2, {
  filter = xor_filter,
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
tee:add_target(hole.filter_node("xor-1", xor_filter, ch1_node), true)
tee:add_target(hole.filter_node("xor-2", xor_filter, ch2_node), false)

g:attach(tun_node, tee)
g:attach(ch1_node, hole.filter_node("xor-1-rev", xor_filter, tun_in))
g:attach(ch2_node, hole.filter_node("xor-2-rev", xor_filter, tun_in))

local snap = g:snapshot()
local stats = tun_node:stats()

-- Hot-swap underlying TUN endpoint safely
g:replace_endpoint(tun_node, new_tun)
tun_in:drain()
```
