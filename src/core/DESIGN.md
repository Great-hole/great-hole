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
- **3-Way Convergence & Deadlock Prevention**:
  - **Zero `PeerRxId` While Negotiating**: Whenever a channel is in `State::kNegotiating`, periodic `INITIATE` probes emitted by `DoWorkNegotiating()` always announce `PeerRxId = 0` (even if a previous `_RemoteRxId` was cached). Announcing a cached non-zero `PeerRxId` could cause an already-`kRunning` peer to observe both `myRxMatches` and `peerRxMatches` as true and remain silent, deadlocking the negotiating side.
  - **Reply & State Convergence Invariant**: Upon receiving an `INITIATE(rxId, peerRxId)`, `HandleControlPacket()` replies with `INITIATE(_LocalRxId, _RemoteRxId)` whenever `!myRxMatches || !peerRxMatches` (stopping once both IDs match so convergence terminates without infinite ping-pong). A channel enters or stays in `State::kRunning` if and only if `myRxMatches || (_State == State::kRunning && peerRxMatches)`. This prevents a `kNegotiating` responder from prematurely entering `kRunning` on repeated `PeerRxId = 0` packets before the peer has learned `_LocalRxId`, while keeping an already-`kRunning` channel stable (without `OnChannelClosed` oscillation) when a delayed `PeerRxId = 0` retransmission arrives from the current peer.
  - **Duplicate Send Suppression (`_SkipNextNegotiateSend`)**: When `HandleControlPacket()` replies with `INITIATE(_LocalRxId, _RemoteRxId)` while remaining in (or transitioning to) `State::kNegotiating`, `_SkipNextNegotiateSend` suppresses the immediate redundant `PeerRxId = 0` probe on the next `DoWorkNegotiating()` iteration and waits one backoff interval before retransmitting.

### Graceful Stop & Pipe Teardown Deadlock Prevention

- **The Issue**: Previously, during `DoGracefulStop()`, channels and endpoints called `co_await GetProducer().Close()`. However, `Close()` blocks if the pipe is full (cooperatively waiting for the consumer to read). Since the consumer loop has already exited, the pipe will never be read, causing an indefinite block. If `ReadLoop` was also blocked on `Put()`, a deadlock occurred and blocked all incoming UDP packets.
- **The Solution**: We introduced `Consumer::DiscardAndClose()` on the `Pipe`, which synchronously and immediately sets the pipe state to `Closed`, discards any buffered data, and wakes up all blocked readers/writers (who return `PipeClosed`). All channel/endpoint stop routines now use `DiscardAndClose()` to prevent deadlocks and ensure non-blocking cleanup. We also renamed the cooperative producer-side `Close()` to `Shutdown()`.

---

## 4. UDP Endpoint Startup Error Handling & Resource Cleanup

During `DoStart()` in `EndpointUdp`, `EndpointUdpMux`, and `EndpointUdpDynMux`:

- Sockets execute `_Socket.open()`, `_Socket.set_option()`, and `_Socket.bind(_Local)`.
- If `bind()` fails (for example on duplicate bind attempt with `WSAEADDRINUSE`), Boost.Asio throws `boost::system::system_error` (wrapped in `boost::wrapexcept`). Because `boost::system::system_error` inherits from `std::runtime_error` rather than `std::system_error`, catching `const std::system_error&` will fail to catch it.
- Sockets explicitly catch `boost::system::system_error`, extract the underlying error code, and ensure that if the socket was already opened prior to `bind()`, `_Socket.close()` is called to prevent descriptor or port handle leaks on failed startup.
