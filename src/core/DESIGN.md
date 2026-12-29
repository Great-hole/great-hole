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

### 1.1 Cauchy GF(256) Reed-Solomon FEC Codec & Adaptive Redundancy

- **Declarative Wire Framing (`FecProtocol.hpp`)**: All FEC frames share a big-endian `PacketBuilder.hpp` outer header (`[version:1][feedbackLoss:1][frameType:1]`, `kFecProtocolVersion = 1`) dispatched via `PacketComponentEnumMap`:
  - `kSource` (`0x01`): `[seq:4][payloadLen:2][payload]` — systematic source shard emitted immediately without batching latency or wire zero-padding.
  - `kRepair` (`0x02`): `[batchId:4][srcCount:1][repairIdx:1][stride:1][symbolSize:2][repairSymbol]` — self-describing Cauchy repair shard sized tightly to `max(payloadLen) + 2` for the batch and paced over `Tick()`.
  - `kSmall` (`0x03`): `[smallSeq:4][copyIdx:1][payloadLen:2][payload]` — direct repeat path for small (`< 256` B) or oversized packets (`copyIdx == 0` immediate, `copyIdx > 0` paced).
  - `kPing` (`0x04`) & `kFeedback` (`0x05`): Microsecond RTT probe and peer feedback (`[hasEcho:1][echoTimestampUs:8][burstLenX10:1][lossGen:1]`) emitted exclusively by the encoder and consumed silently by the decoder.
- **Strictly MDS Cauchy Algebra (`RS256`)**: Repair rows use disjoint GF(256) Cauchy evaluation points `C[j][i] = inv((srcCount + j) ^ i)` over primitive polynomial `0x11D`, guaranteeing every square submatrix of `[I | C^T]` is invertible for all `srcCount + repairCount <= 256`.
- **Raw Pre-Recovery Loss Tracking & Ring Invariants (`RsCodec`, `AdaptiveOverhead`, `FecSession`)**:
  - Direct `kSource` arrivals are recorded in a 256-bit sliding bitmap (`kWireGrace = 32`) *before* FEC recovery so recovered losses never mask link degradation.
  - `AdaptiveOverhead::ComputeFiniteBlockRepairs` combines exact Binomial-tail sizing with Markov burst-variance inflation (`B <= 2.5`), fast attack, 2 Hz slow decay, and optional `LossDeadband` suppression.
  - Supports `1..8` staggered interleaving lanes, bounded `ReorderHoldMs` in-order gap holdback, 4096-slot source/repair rings with buffer pooling, 512-entry small-frame dedup, and unilateral peer-restart sequence resync.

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

### 2.1 Directed DAG Graph Pipeline (`PipelineGraph`, `PipelineNodeBase`, `PipelineSink<Msg>`, `PipelineConstraint`, `EndpointNode`, `FanInNode<Msg>`, `FanOutNode<Msg>`)

- **Control-Plane Ownership**: `PipelineGraph` inherits from `RpcServiceBase` so RPC shutdown (`CloseRpc()`) precedes worker join during `Stop()` and unstarted graphs destroy cleanly. All `GraphWorkerNode` fibers (`EndpointNode` reader loops) are spawned and joined exclusively on `PipelineGraph`'s control fiber to satisfy OmniFiber's parent-child join rule.
- **Statically Typed Multi-Message Edges**: `PipelineNodeBase` carries non-template metadata (`GetName()`, `GetDownstreamEdges()`, and constraint hooks), while `PipelineSink<Msg>` defines the pure typed `Push(Msg&, Cancel&)` interface. Nodes accepting multiple message types inherit from multiple `PipelineSink<T>` bases with no diamond inheritance.
- **Constraint Negotiation & Consensus (`ResolveConstraints()`)**:
  - Each `Msg` specializes `MessageTraits<Msg>` with `Constraint`, `MergeForward`, `MergeBackward`, `IsSatisfiable`, `CheckMessage`, and optional `Clone`. `ConstraintBox` type-erases constraints inside the solver using `std::function` (no raw function pointers).
  - On `AttachEndpoint()` or explicit `ResolveConstraints()`, `PipelineGraph` builds the reachable DAG, checks acyclicity via Kahn's topological sort, runs a forward pass (`TranslateForwardConstraint`) and backward pass (`TranslateBackwardConstraint`), validates `IsSatisfiable()` on every edge, notifies nodes (`OnResolvedInputConstraint` / `OnResolvedOutputConstraint`), and **bumps** `EndpointNode::_ReadHeadroom` if a new branch requires more headroom.
  - Because `Push()` is a coroutine, pre-bump in-flight packets may carry an older smaller headroom; nodes needing strict guards call `MessageTraits<Msg>::CheckMessage(constraint, msg)`.
  - `EndpointOutput::GetRequiredHeadroom()` declares endpoint demand (`UdpMux::Channel` = `1`, `UdpDynMux::Channel` = `sizeof(uint16_t)`). Hardcoded `Packet::kReservedFront` has been removed; `Packet` defaults to offset `0`.
- **Snapshot Derivation (`GetSnapshot()`)**: `PipelineGraph` does not maintain a parallel edge map; `GetSnapshot()` performs a BFS from each active `EndpointNode` worker's `GetReadTarget()` through `PipelineNodeBase::GetDownstreamEdges()`, using a visited set and deduplicating `(From, To)` edges so the snapshot always matches live packet routing.
- **Pure `EndpointNode`**: Contains no internal mutex or queue. `GetOutputSink()` caches a `std::weak_ptr<OutputSink>` (avoiding an `EndpointNode` ↔ `OutputSink` reference cycle). `RunWorker(Cancel& stop)` allocates `Packet(Packet::kCapacity, _ReadHeadroom.load(...))`, passes `stop` directly into `Endpoint::Read` / `PipelineSink<Packet>::Push`, holds an RAII `PipelineUsageCounter` guard, skips non-critical read errors, updates `TrafficStats`, and invokes `OnEof` on `kEndOfStream`.
- **`FanInNode<Msg>` (`Direct` mode)**: Moves write serialization out of `EndpointNode` using a selectable `Omni::Fiber::Mutex` paired with `Omni::Fiber::Select` and `cancel.GetFiberCancelEvent()`. Exposes `Drain()` to wait for any in-flight downstream `Push()` to finish before stopping a replaced endpoint.
- **`FanOutNode<Msg>` (Broadcast / Tee)**: Snapshots targets before iterating, clones messages via `MessageTraits<Msg>::Clone` (copying `Packet::_Mark` for `Packet`) to `N-1` secondary targets, passes the original message to the primary target, and optionally isolates secondary errors.
- **Snapshot Derivation (`GetSnapshot()`)**: `PipelineGraph` does not maintain a parallel edge map; `GetSnapshot()` performs a BFS from each active `EndpointNode` worker's `GetReadTarget()` through `PipelineNode::GetDownstreamNodes()`, using a visited set and deduplicating `(From, To)` edges so the snapshot always matches live packet routing.
- **Minimal Virtual Interface**: `PipelineNode` exposes `GetName()`, `Push(Packet&, Cancel&)`, and `GetDownstreamNodes()`; `GraphWorkerNode` exposes `GetWorkerName()` and `RunWorker(Cancel& stop)`. Concrete node classes (`EndpointNode`, `FanInNode`, `FanOutNode`, `FilterNode`, `TapNode`) handle their own control-plane APIs.
- **Pure `EndpointNode`**: Contains no internal mutex or queue. `GetOutputSink()` caches a `std::weak_ptr<OutputSink>` (avoiding an `EndpointNode` ↔ `OutputSink` reference cycle). `RunWorker(Cancel& stop)` passes `stop` directly into `Endpoint::Read` / `PipelineNode::Push`, holds an RAII `PipelineUsageCounter` guard, skips non-critical read errors, updates `TrafficStats`, and invokes `OnEof` on `kEndOfStream`.
- **`FanInNode` (`Direct` mode)**: Moves write serialization out of `EndpointNode` using a selectable `Omni::Fiber::Mutex` paired with `Omni::Fiber::Select` and `cancel.GetFiberCancelEvent()`. Exposes `Drain()` to wait for any in-flight downstream `Push()` to finish before stopping a replaced endpoint.
- **`FecEncodeNode` & `FecDecodeNode` (`FecNodes.hpp`)**: Implement both `PipelineNode` and `GraphWorkerNode`. A `Select`-cancellable `Omni::Fiber::Mutex` serializes upstream `Push()` calls with `RunWorker()` `steady_timer` ticks (`stop.AsioSlot()()`) and downstream `_Output->Push()` forwarding, while `PipelineGraph::GetSnapshot()` traverses `GetDownstreamNodes()` from attached `PipelineNode` workers.
- **`FanOutNode` (Broadcast / Tee)**: Snapshots targets before iterating, clones packets (including `Packet::_Mark`) to `N-1` secondary targets, passes the original packet to the primary target, and optionally isolates secondary errors.

### 2.2 Multi-Connection TCP Pool Transport (`EndpointTcpPool`, `TransportAuth`, `MultiConnScheduler`)

- **Zero-Dependency PSK Authentication & Tarpit (`TransportAuth.hpp`, `EndpointTcpPoolProtocol.hpp`)**: Handshakes (`ClientHello` / `ServerAccept`) are framed via `PacketBuilder.hpp` inside `[0x17 0x03 0x03 len]` records and authenticated with pure C++23 RFC 6234 SHA-256 / RFC 2104 HMAC-SHA256, timestamp window checking, random `0..63` B padding, a 512-slot circular `ReplayWindow`, and bounded silent tarpitting of invalid probes.
- **Flow Pinning & 512-Packet Non-IP Striping (`MultiConnScheduler.hpp`)**: `ClassifyTunnelPacket` validates exact IPv4 `TotalLength` and IPv6 `PayloadLength` so inner TCP (`proto == 6`) pins strictly to a single pool connection (zero intra-flow TCP reordering), inner UDP spills over above `UdpSpillover`, and non-IP/FEC frames rotate across active connections in 512-packet bursts (`NonIpBurstStriper`).
- **Double-Buffered Single-Writer Coalescing & AQM (`EndpointTcpPool.cpp`)**: Packets coalesce up to 12 KB into `kDataBatch` super-records with double-buffered `TxPending` / `TxInflight` single-writer draining (`::send(..., MSG_DONTWAIT)` fast-path on Linux + Asio `async_write_some` fallback across all platforms), 3-tier AQM tail-drop (`PrioMaxUnsent`, `TcpMaxUnsent`, `UdpMaxUnsent`), `SIOCOUTQNSD` / RTT-spike stall avoidance, and staggered `kGoAway` connection rotation.

### 2.3 Cross-Platform Carrier-Composed `FakeTcp` Engine (`EndpointFakeTcp`, `IPv4TcpPacket`)

- **Cross-Platform Carrier `Endpoint` Composition (`EndpointFakeTcp.hpp`)**: Rather than coupling the TCP state machine to Linux `/dev/net/tun` file descriptors, `FakeTcp` composes cleanly over any L3 carrier `std::shared_ptr<Endpoint>` (`CarrierReadLoop` / `CarrierWriteLoop` with `PipelineUsageCounter` guards) or virtual-wire callbacks, compiling identically across Linux, Windows, and Android.
- **Declarative `IPv4TcpPacket` & Stateful 3-Way Handshake (`IPv4TcpPacket.hpp`)**: Builds and parses fixed 20-byte IPv4 (`DF=1`) and TCP headers via `PacketBuilder.hpp` with endian-neutral RFC 1071 checksums, realistic Linux `SYN` options (`MSS=1460`, `SACK_PERM`, `TS`, `WSCALE=10` for a 16 MB window), RFC 5961 sequence-validated `RST` handling, and mutual PSK `HmacSha256` authentication with 512-slot `ReplayWindow` and silent probe tarpitting.
- **0-RTT Out-of-Order Direct Delivery & RFC 2018 SACK Hole-Patching (`EndpointFakeTcp.cpp`)**: Each TCP segment carries self-contained `[innerLen:2][frameType:1][payload]` frames. Out-of-order segments are validated, deduplicated against sorted disjoint `OooRanges`, and delivered immediately to `_RxQueue` (`OooDirectDeliveries`) without waiting for missing sequence holes, while emitting immediate `ACK + SACK` blocks (newest block first per RFC 2018) that trigger targeted single-segment `HolePatchRetransmits` alongside TLP/RTO tail recovery and RTT-inflation token-bucket pacing.

### 2.4 Pure C++23 ChaCha20-Poly1305 AEAD (`FilterChaCha20Poly1305` & Frame-Level Length Obfuscation)

- **Zero-Dependency Primitives (`ChaCha20Poly1305.hpp`, `TransportAuth.hpp`)**: Implements RFC 8439 IETF ChaCha20, 5-limb 64-bit Poly1305, AEAD `Seal`/`Open`, and RFC 5869 `HkdfSha256` without external crypto libraries.
- **Bidirectional `Filter::PipeReverse` & `FilterChaCha20Poly1305`**: Extends `Filter` with `PipeReverse()` (invoked automatically by `FilterNode` when `reverse == true` across `graph:connect`, `VpnClient`, and `VpnServer`). `FilterChaCha20Poly1305` encapsulates each packet as `[epochSalt:4B][seq64:8B][ciphertext][tag:16B]` with an 8-epoch LRU 64-packet sliding anti-replay window, dropping tampered or replayed packets via non-critical `AppMinorErrorCategory::kPacketDropped`.
- **Optional Frame-Level AEAD + Header/Length Obfuscation in `TcpPool` & `FakeTcp`**: When `Cipher == TransportCipher::kChaCha20Poly1305`, session keys and header-mask subkeys are derived via `HkdfSha256(psk, clientNonce || serverNonce, info)`. `TcpPool` encrypts super-records and XOR-masks the 5-byte outer header via a per-record ChaCha20 PRF mask; `FakeTcp` encrypts segment-aligned frames at deterministic 64-bit byte offsets `relSeq64` and XOR-masks the 2-byte frame length so **0-RTT out-of-order direct delivery** works without exposing plaintext length prefixes on the wire.

---

## 3. Dynamic UDP Multiplexing (`EndpointUdpDynMux`)

`EndpointUdpDynMux` implements dynamic channel multiplexing on a single UDP port.

- State machines are managed via asynchronous keepalives, version negotiation, and re-keying/address migration.
- For detailed bitwise layouts, refer to [EndpointUdpDynMuxProtocol.md](file:///home/kghost/workspace/great-hole/src/core/EndpointUdpDynMuxProtocol.md).

### Renegotiation & State Transitions

- **`INVALID_CHANNEL` Reset**: If a running channel receives an `INVALID_CHANNEL` message from its peer, it resets its state to `State::kNegotiating` and clears its remote channel ID.
- **Write Verification**: When writing data packets to a channel, the channel verifies that its internal state is `State::kRunning`. Otherwise, it returns `kInvalidPacketSession`.
- **Explicit `INITIATE_REQ` / `INITIATE_ACK` Handshake (Deadlock & Premature `kRunning` Prevention)**:
  - **Unrepresentable Deadlock**: `DoWorkNegotiating()` only sends `INITIATE_REQ(_LocalRxId)`, which carries no `peerRxId` field at all. A peer unconditionally replies with `INITIATE_ACK(_LocalRxId, rxId)` upon receiving any valid `INITIATE_REQ`, preventing silent deadlocks caused by cached `_RemoteRxId`.
  - **No Ping-Pong & Backoff Preservation**: `INITIATE_ACK` never triggers a reply. Inside `DoWorkNegotiating()`, the backoff timer is not reset when an incoming control packet leaves the channel in `State::kNegotiating`, so no redundant `INITIATE_REQ` is emitted immediately after replying `INITIATE_ACK`.
  - **No Premature `kRunning`**: A channel only enters `State::kRunning` when receiving a valid `INITIATE_ACK` whose echoed `peerRxId == _LocalRxId` (with both IDs non-zero). Repeated `INITIATE_REQ` packets keep a `kNegotiating` channel in `State::kNegotiating`. When already `kRunning`, an `INITIATE_REQ` with matching `rxId` (retransmission or pure IP/port migration) keeps the channel in `State::kRunning` without `OnChannelClosed` oscillation, while a changed `rxId` (peer restart) transitions back to `State::kNegotiating` for mutual reconfirmation.

### Graceful Stop & Pipe Teardown Deadlock Prevention

- **The Issue**: Previously, during `DoGracefulStop()`, channels and endpoints called `co_await GetProducer().Close()`. However, `Close()` blocks if the pipe is full (cooperatively waiting for the consumer to read). Since the consumer loop has already exited, the pipe will never be read, causing an indefinite block. If `ReadLoop` was also blocked on `Put()`, a deadlock occurred and blocked all incoming UDP packets.
- **The Solution**: We introduced `Consumer::DiscardAndClose()` on the `Pipe`, which synchronously and immediately sets the pipe state to `Closed`, discards any buffered data, and wakes up all blocked readers/writers (who return `PipeClosed`). All channel/endpoint stop routines now use `DiscardAndClose()` to prevent deadlocks and ensure non-blocking cleanup. We also renamed the cooperative producer-side `Close()` to `Shutdown()`.

---

## 4. UDP Endpoint Startup Error Handling & Resource Cleanup

During `DoStart()` in `EndpointUdp`, `EndpointUdpMux`, and `EndpointUdpDynMux`:

- Sockets execute `_Socket.open()`, `_Socket.set_option()`, and `_Socket.bind(_Local)`.
- If `bind()` fails (for example on duplicate bind attempt with `WSAEADDRINUSE`), Boost.Asio throws `boost::system::system_error` (wrapped in `boost::wrapexcept`). Because `boost::system::system_error` inherits from `std::runtime_error` rather than `std::system_error`, catching `const std::system_error&` will fail to catch it.
- Sockets explicitly catch `boost::system::system_error`, extract the underlying error code, and ensure that if the socket was already opened prior to `bind()`, `_Socket.close()` is called to prevent descriptor or port handle leaks on failed startup.
