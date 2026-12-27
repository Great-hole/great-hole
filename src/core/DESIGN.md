# GreatHole Core Module Internal Design (`great-hole-core`)

This document describes the internal architecture, template design patterns, concurrency choices, and data flow of the `core` module.

---

## 1. PacketBuilder Design & Metaprogramming

`PacketBuilder.hpp` is a header-only library enabling zero-copy, compile-time offset computation and validation of packet headers using modern C++23 features.

### Class Layout

- **`PacketComponentContainer`**:
  - Encapsulates a layout of fields and points to the next chained component.
  - Form: `template <typename FieldsTuple, typename NextComponent> class PacketComponentContainer;`
  - Specialization: `template <typename... Fields, typename NextComponent> class PacketComponentContainer<std::tuple<Fields...>, NextComponent>`
  - Offset calculation is computed at compile-time via `consteval` lambdas using folded pack expansions and index sequences:
    ```cpp
    static constexpr const std::array<FieldInfo, sizeof...(Fields)> FieldOffsets = []() consteval {
      std::array<FieldInfo, sizeof...(Fields)> result{};
      auto process = [&]<std::size_t Is, typename Field>() {
        result[Is].Size = Field::Size;
        if constexpr (Is == 0) result[Is].Offset = 0;
        else result[Is].Offset = result[Is - 1].Offset + result[Is - 1].Size;
      };
      // ... Index sequence expansion ...
    }();
    ```

### PacketBuilder & Parser Flow

- **`PacketBuilder`**: Employs a fluent builder API where invoking `operator()` processes fields, sets the data in a zero-copy `std::span`, and returns a builder pointing to the next component:
  ```
  PacketBuilder<ComponentA> -> operator() -> PacketBuilder<ComponentB>
  ```
- **`PacketParser`**: Provides a type-safe `Get<Field>()` helper that calculates the index of `Field` inside `FieldsTuple` at compile time and reads the underlying memory with proper endian conversion.
- **Branching Component Parsing (`PacketComponentEnumMap`)**:
  - Dynamically branched packet headers use `PacketComponentEnumMap` which matches the parsed enum value at runtime to corresponding `PacketComponentEnumMapEntry` types.
  - `PacketParser::operator()` delegates to `NextParserCaller`, which implements overloaded `operator()` methods disambiguated by template constraints (`requires (!std::same_as<NextComponent, PacketComponentEnd>)` and `requires std::same_as<ComponentEnd, PacketComponentEnd>`) to handle intermediate components, final targets, and early void exits.

---

## 2. Pipeline and Concurrency Model

GreatHole uses fibers for lightweight concurrency, defined in the `omni-fiber` library.

```mermaid
graph LR
    TUN[TUN Endpoint] <--> |Fiber Read/Write| Pipeline[Pipeline Routing]
    Pipeline <--> |Fiber Read/Write| UDP[UDP/Mux Endpoint]
```

- **Thread-Safety**: Endpoints execute reading and writing concurrently using dedicated reader/writer fibers. Zero-copy transfer is preferred via `std::span<uint8_t>`.
- **Lifecycles**: `PipelineGraph::Start` / `AttachEndpoint` spawns endpoint reader fibers on the graph control fiber. Stopping the graph cancels pending IO operations and joins all worker fibers gracefully.

### 2.1 Directed DAG Graph Pipeline (`PipelineGraph`, `PipelineNode`, `EndpointNode`, `FanInNode`, `FanOutNode`)

- **Control-Plane Ownership**: `PipelineGraph` inherits from `RpcServiceBase` so RPC shutdown (`CloseRpc()`) precedes worker join during `Stop()` and unstarted graphs destroy cleanly. All `GraphWorkerNode` fibers (`EndpointNode` reader loops) are spawned and joined exclusively on `PipelineGraph`'s control fiber to satisfy OmniFiber's parent-child join rule.
- **Snapshot Derivation (`GetSnapshot()`)**: `PipelineGraph` does not maintain a parallel edge map; `GetSnapshot()` performs a BFS from each active `EndpointNode` worker's `GetReadTarget()` through `PipelineNode::GetDownstreamNodes()`, using a visited set and deduplicating `(From, To)` edges so the snapshot always matches live packet routing.
- **Minimal Virtual Interface**: `PipelineNode` exposes `GetName()`, `Push(Packet&, Cancel&)`, and `GetDownstreamNodes()`; `GraphWorkerNode` exposes `GetWorkerName()` and `RunWorker(Cancel& stop)`. Concrete node classes (`EndpointNode`, `FanInNode`, `FanOutNode`, `FilterNode`, `TapNode`) handle their own control-plane APIs.
- **Pure `EndpointNode`**: Contains no internal mutex or queue. `GetOutputSink()` caches a `std::weak_ptr<OutputSink>` (avoiding an `EndpointNode` ↔ `OutputSink` reference cycle). `RunWorker(Cancel& stop)` passes `stop` directly into `Endpoint::Read` / `PipelineNode::Push`, holds an RAII `PipelineUsageCounter` guard, skips non-critical read errors, updates `TrafficStats`, and invokes `OnEof` on `kEndOfStream`.
- **`FanInNode` (`Direct` mode)**: Moves write serialization out of `EndpointNode` using a selectable `Omni::Fiber::Mutex` paired with `Omni::Fiber::Select` and `cancel.GetFiberCancelEvent()`. Exposes `Drain()` to wait for any in-flight downstream `Push()` to finish before stopping a replaced endpoint.
- **`FanOutNode` (Broadcast / Tee)**: Snapshots targets before iterating, clones packets (including `Packet::_Mark`) to `N-1` secondary targets, passes the original packet to the primary target, and optionally isolates secondary errors.

---

## 3. Dynamic UDP Multiplexing (`EndpointUdpDynMux`)

`EndpointUdpDynMux` implements dynamic channel multiplexing on a single UDP port.

- State machines are managed via asynchronous keepalives, version negotiation, and re-keying/address migration.
- For detailed bitwise layouts, refer to [EndpointUdpDynMuxProtocol.md](file:///home/kghost/workspace/great-hole/src/core/EndpointUdpDynMuxProtocol.md).

### Renegotiation & State Transitions

- **`INVALID_CHANNEL` Reset**: If a running channel receives an `INVALID_CHANNEL` message from its peer, it resets its state to `State::kNegotiating` and clears its remote channel ID.
- **Write Verification**: When writing data packets to a channel, the channel verifies that its internal state is `State::kRunning`. Otherwise, it returns `kInvalidPacketSession`.
- **Negotiation Race Prevention**: During renegotiation (e.g., when a endpoint restarts and binds to the same port), the initiator sends `INITIATE` and waits for a response. The responder receives the message, sends its own `INITIATE` back, and transitions to `State::kRunning`. However, because sending is asynchronous, the initiator might reach `State::kRunning` first while the responder is still finishing its send coroutine and hasn't yet entered `State::kRunning`. Any data packet sent by the initiator at this exact instant will be received by the responder while it is still in `State::kNegotiating`, causing the packet to be rejected as `INVALID_CHANNEL`.
  - _Fix for Tests_: Unit tests verifying renegotiation must wait until **both** endpoints have fully transitioned to `State::kRunning` before attempting to transmit data.

### Graceful Stop & Pipe Teardown Deadlock Prevention

- **The Issue**: Previously, during `DoGracefulStop()`, channels and endpoints called `co_await GetProducer().Close()`. However, `Close()` blocks if the pipe is full (cooperatively waiting for the consumer to read). Since the consumer loop has already exited, the pipe will never be read, causing an indefinite block. If `ReadLoop` was also blocked on `Put()`, a deadlock occurred and blocked all incoming UDP packets.
- **The Solution**: We introduced `Consumer::DiscardAndClose()` on the `Pipe`, which synchronously and immediately sets the pipe state to `Closed`, discards any buffered data, and wakes up all blocked readers/writers (who return `PipeClosed`). All channel/endpoint stop routines now use `DiscardAndClose()` to prevent deadlocks and ensure non-blocking cleanup. We also renamed the cooperative producer-side `Close()` to `Shutdown()`.

---

## 4. UDP Endpoint Startup Error Handling & Resource Cleanup

During `DoStart()` in `EndpointUdp`, `EndpointUdpMux`, and `EndpointUdpDynMux`:

- Sockets execute `_Socket.open()`, `_Socket.set_option()`, and `_Socket.bind(_Local)`.
- If `bind()` fails (for example on duplicate bind attempt with `WSAEADDRINUSE`), Boost.Asio throws `boost::system::system_error` (wrapped in `boost::wrapexcept`). Because `boost::system::system_error` inherits from `std::runtime_error` rather than `std::system_error`, catching `const std::system_error&` will fail to catch it.
- Sockets explicitly catch `boost::system::system_error`, extract the underlying error code, and ensure that if the socket was already opened prior to `bind()`, `_Socket.close()` is called to prevent descriptor or port handle leaks on failed startup.

---

## 5. Packet Headroom, Non-Intrusive Batching & TUN Write Reliability

- **Zero-Copy Header Headroom (`Packet::kReservedFront = 128`)**: `Packet` reserves 128 bytes of leading headroom by default so multi-layer transport encapsulations (such as `UdpDynMux` 2-byte channel prefix, FEC headers, and outer `TcpPool` or `FakeTcp` IPv4 + 60-byte TCP headers) can `PushFront` in-place without reallocating or copying payloads.
- **Non-Intrusive Dataplane Batching (`ReadBatch` / `WriteBatch` / `PushBatch`)**:
  - `EndpointInput::ReadBatch` and `EndpointOutput::WriteBatch` provide default single-packet fallbacks so existing endpoints remain source-compatible without invasive inheritance or raw callbacks.
  - On Linux, `EndpointTun::ReadBatch` drains queued non-blocking packets after the initial async readiness wake-up, while `EndpointUdp::WriteBatchTo` and `EndpointUdpDynMux::WriteBatchTo` transmit bursts via `::sendmmsg(..., MSG_DONTWAIT)` (normalizing IPv4 peers to IPv4-mapped IPv6 addresses on dual-stack `AF_INET6` sockets and falling back to `async_send_to` on `EAGAIN`).
  - `EndpointNode::RunWorker` reuses its pre-allocated `Packet` batch vector across iterations (resetting `_Offset`, `_Length`, and `_Mark` whenever `_Data` was not moved away downstream), and `FanInNode::PushBatch` acquires its `Omni::Fiber::Mutex` once per burst.
- **TUN Partial-Write & Send-Buffer Tuning (`EndpointTun`)**: `Tun::Write` loops across partial `async_write_some` completions and transient `would_block`/`try_again` errors until the entire packet is written, preventing silent tail truncation in `NDEBUG` builds. `Tun::DoStart` opens `/dev/net/tun` with `O_CLOEXEC` and applies best-effort `TUNSETSNDBUF` (`Tun::kDefaultSendBufferBytes = 8 MiB` by default, configurable via `Tun::Options`).
