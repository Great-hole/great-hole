# DONE: Unified Multi-Input / Multi-Output Graph Pipeline

## Problem Statement

Currently, `gh::Pipeline` ([src/core/Pipeline.hpp](../../../src/core/Pipeline.hpp)) is strictly a point-to-point, 2-endpoint bidirectional pipe (`Endpoint A <-> [Filters] <-> Endpoint B`).

Because `VpnClient` multiplexes a single OS endpoint (`EndpointWinDivert` / `EndpointTun`) across multiple VPN sessions (`UdpDynMux::Channel`) and local service endpoints (`DnsEndpointListener`), it has to stitch multiple `Pipeline` instances together using synthetic internal endpoints and extra `Omni::Fiber::Pipe<Packet>` hops:

```
EndpointWinDivert <── TunPipeline ──> TunSideEndpoint
                                          │
                 ┌────────────────────────┼────────────────────────┐
                 ▼ (Pipe)                 ▼ (Pipe)                 ▼ (Pipe)
        ChannelSideEndpoint 1    ChannelSideEndpoint 2    ChannelSideEndpoint (DNS)
                 │                        │                        │
        SessionPipeline 1        SessionPipeline 2           DnsPipeline
          (+ FilterXor)            (+ FilterXor)             (no filters)
                 │                        │                        │
                 ▼                        ▼                        ▼
            VPN Channel 1            VPN Channel 2        DnsEndpointListener
```

### Pain Points
1. **Redundant internal proxy endpoints**: `TunSideEndpoint` and `ChannelSideEndpoint` exist solely to bridge between 1-to-1 `Pipeline`s.
2. **Extra fiber hops & queue latency**: Every packet crosses multiple `Omni::Fiber::Pipe` hops and fiber context switches (e.g., `TunPipeline` → `TunSideEndpoint` → `ChannelSideEndpoint` → `SessionPipeline` → `Channel`).
3. **Complex lifecycle & shutdown ordering**: Stopping an endpoint (`DnsEndpointListener`, `VpnClientSession`) requires carefully coordinating multiple `Pipeline` instances and `PipielineUsageCounter`s to avoid deadlocks or orphaned fibers.
4. **Rigid filter placement**: Filters can only be attached linearly between two endpoints rather than per-branch or as composable nodes (e.g., PCAP tap, metrics, per-session encryption, SNAT).
5. **Datapath calling into control plane**: Lazy DNS branch creation (`GetOrCreateDnsChannelSide`) triggers a control-plane `RemoteCall` from the OS reader fiber on the first `Mark::DnsForward` packet.

---

## Proposed Architecture: Directed DAG Multi-Input / Multi-Output Pipeline

Replace multiple 1-to-1 `Pipeline`s and internal proxy endpoints with a single **directed acyclic graph (DAG)** of composable single-responsibility nodes matching `gh::Endpoint`'s existing split between `EndpointInput` (`Read`) and `EndpointOutput` (`Write`):

```mermaid
flowchart LR
    subgraph Outbound["Outbound (OS → Channels / DNS)"]
        direction LR
        OSIn["EndpointInputNode<br/>(WinDivert / TUN)"] --> OutRouter["VpnOutboundNode<br/>(Selective Fan-Out)"]
        OutRouter --> F1Fwd["FilterNode<br/>(FilterXor)"]
        F1Fwd --> Q1["QueueNode<br/>(DropTail, optional)"]
        Q1 --> Ch1Out["EndpointOutputNode<br/>(VPN Channel 1)"]

        OutRouter --> F2Fwd["FilterNode<br/>(FilterXor)"]
        F2Fwd --> Q2["QueueNode<br/>(DropTail, optional)"]
        Q2 --> Ch2Out["EndpointOutputNode<br/>(VPN Channel 2)"]

        OutRouter --> DnsOut["EndpointOutputNode<br/>(DnsEndpointListener)"]
    end

    subgraph Inbound["Inbound (Channels / DNS → OS)"]
        direction LR
        Ch1In["EndpointInputNode<br/>(VPN Channel 1)"] --> F1Rev["FilterNode<br/>(FilterXor rev)"]
        F1Rev --> InTrack1["VpnInboundNode<br/>(Conntrack + RevNAT)"]
        Ch2In["EndpointInputNode<br/>(VPN Channel 2)"] --> F2Rev["FilterNode<br/>(FilterXor rev)"]
        F2Rev --> InTrack2["VpnInboundNode<br/>(Conntrack + RevNAT)"]
        DnsIn["EndpointInputNode<br/>(DnsEndpointListener)"] --> InTrackDns["VpnInboundNode<br/>(Conntrack + RevNAT)"]

        InTrack1 --> OsFanIn["FanInNode<br/>(Direct Mutex / Queued)"]
        InTrack2 --> OsFanIn
        InTrackDns --> OsFanIn
        OsFanIn --> OSOut["EndpointOutputNode<br/>(WinDivert / TUN)"]
    end
```

### Node Types
1. **`EndpointNode`**:
   - Pure single-caller adapter around `gh::Endpoint` (`EndpointWinDivert`, `EndpointTun`, `UdpDynMux::Channel`, `DnsEndpointListener`) with **no internal mutex or queue**.
   - Owns a single reader fiber (pulling via `Endpoint::Read`), exposes a single-caller write sink (`Endpoint::Write`), and manages `PipielineUsageCounter` and `TrafficStats`.
   - Uncontended sinks (VPN channels, DNS listener) pay zero synchronization overhead.
2. **`FanInNode` (`N → 1`)**:
   - Explicitly placed before any shared output endpoint (e.g., `Ch1`, `Ch2`, `Dns` → `OSOut`), moving the mutex/queue out of `EndpointNode`.
   - Supports three modes:
     - **`Direct`**: Cooperative `Omni::Fiber::Mutex` inline on the caller fiber (zero extra fiber hops, zero copies, automatic backpressure to all upstream senders).
     - **`QueuedShared`**: Single bounded MPSC ring buffer + drain fiber (`DropTail` or `Backpressure`).
     - **`QueuedPerPort`**: Per-port bounded queues + round-robin/priority drain fiber so a flooding branch only backpressures itself without starving quiet branches (e.g., DNS).
3. **`FanOutNode` (`1 → N`, Broadcast / Tee)**:
   - Clones `Packet` for `N-1` secondary branches and moves/passes original to the primary branch (e.g., PCAPNG mirror tap, telemetry). Secondary errors can be isolated from the primary path.
4. **Selective Fan-Out / Routing Node (`VpnOutboundNode`, `1 → 1 of N`)**:
   - Evaluates `ConnectionTracker` + `RoutingMode` / `PolicyRule` on outbound packets and dispatches zero-copy to one target branch (VPN channel, registered DNS listener, or drop).
   - Coupled with per-branch **`VpnInboundNode`** for reverse-SNAT / `ConnectionDirectionInput` lookups before feeding `FanInNode`.
5. **`QueueNode` (`1 → 1`, Optional)**:
   - Bounded ring buffer + writer fiber placed before a slow downstream sink (e.g., a VPN channel) to isolate head-of-line blocking with `DropTail` or `Backpressure`.
6. **`FilterNode` & `TapNode` (`1 → 1`)**:
   - Inline synchronous zero-copy packet transforms (`FilterXor`, future AEAD encryption, compression, MTU clamping) and read-only observers (PCAP writer, metrics) executed directly on the ingress fiber with zero extra fibers.

---

## Key Design Principles & Guarantees

### Zero-Copy & Minimal Fiber Hops
- Inline synchronous nodes (`VpnOutboundNode`, `VpnInboundNode`, `FilterNode`, `TapNode`) execute directly on the ingress fiber without queuing through intermediate `Omni::Fiber::Pipe`s; only true async I/O boundaries (`Endpoint::Read`/`Write`) and explicit `QueueNode` / queued `FanInNode` nodes suspend.

### Backpressure & Cancellation Safety
- Backpressure propagates naturally by suspending the caller's fiber inside `co_await Push(packet, cancel)`.
- Any producer suspended on `FanInNode`'s mutex or `_NotFull` event must use `Omni::Fiber::Select` with `cancel.GetFiberCancelEvent()` so detaching/stopping a single branch wakes it immediately with `kOperationAborted`.
- In bidirectional tunnels (`OS ↔ Ch1`), strict backpressure in *both* directions can deadlock if both buffers fill simultaneously; using `DropTail` on at least one edge (e.g., outbound VPN channels) breaks the cycle cleanly.

### Loop & Cycle Prevention
- **Structural DAG**: Splitting `EndpointInput` (source) and `EndpointOutput` (sink) ensures bidirectional endpoints have no internal edge in the graph.
- **Mutation-time DFS check**: `PipelineGraph` runs an `O(V + E)` DFS reachability check on every control-plane `AddEdge(src, dst)` call and rejects any edge that introduces a cycle.
- **Runtime safeguards**: Snapshot/resolve target `std::shared_ptr<PipelineNode>` and release any lock / `StateMachine::Action` before `co_await target->Push(...)`. OS re-injection loops remain prevented externally by WinDivert `!impostor` and `VpnClient::Resolve` bypassing `UdpDynMux::GetLocalPort()`.

### Control-Plane Stability & Datapath Isolation
- **Control plane owns all mutations**: Graph topology only changes via `PipelineGraph`'s worker fiber (`ServiceBase` + `Omni::Fiber::RemoteCall`) during `Start`/`Stop`, session connect/disconnect, `MigrateTun`, and local endpoint attach/detach.
- **Datapath is read-only**: Packet fibers only traverse already-wired edges with no locks/atomics needed on the single-threaded Asio/OmniFiber executor; `std::shared_ptr<PipelineNode>` keeps targets alive across `co_await`.
- **Fiber-level isolation**: Control-plane async I/O does not block active datapath fibers (though all fibers share one cooperative executor thread).
- **No lazy DNS attach**: Replace `GetOrCreateDnsChannelSide()` with explicit control-plane `AttachLocalEndpoint(std::shared_ptr<DnsPacketEndpoint>)` / `DetachLocalEndpoint(...)` on `VpnClient` (called from `WinDivertDnsBridge`), so `VpnOutboundNode` only performs a lock-free `map::find(listener)` and the datapath never calls into the control plane.

### Clean Migration Path
1. Keep legacy `gh::Pipeline` intact for `VpnServer`, `LuaLibPipeline`, and `TestPipeline`.
2. Implement `PipelineNode`, `FilterNode`, `TapNode`, `FanInNode` (`Direct`, `QueuedShared`, `QueuedPerPort`), `FanOutNode`, `QueueNode`, `EndpointNode`, and `PipelineGraph` (with DFS cycle detection) in `src/core/`, verified by `TestPipelineGraph`.
3. Add `VpnOutboundNode`, `VpnInboundNode`, and explicit `AttachLocalEndpoint` / `DetachLocalEndpoint` in `src/application/` (and `WinDivertDnsBridge`), porting `VpnClient` off `TunPipeline` + `TunSideEndpoint` + `ChannelSideEndpoint` + `SessionPipeline` + `DnsPipelines`.
4. Verify `TestPipelineGraph`, `TestPipeline`, `TestVpnClient`, `TestRoutingMode`, `TestConnectionTracker`, `TestVpnServer`, and `DnsForwarderTest` pass under ASAN and update module `README.md` / `DESIGN.md` docs.

---

## Implementation Status

### Completed (Phase 1)
- **Core DAG primitives (`src/core/`)**: `PipelineNode`, `GraphWorkerNode`, `FilterNode`, `TapNode`, `EndpointNode` (pure single-caller adapter, `weak_ptr<OutputSink>`), `FanInNode` (`Direct` mode with `Select`-cancellable `Omni::Fiber::Mutex` and `Drain()`), `FanOutNode` (broadcast/tee with mark-preserving clone and optional secondary error isolation), and `PipelineGraph` (`RpcServiceBase` control fiber + `weak_ptr` edge map with DFS cycle detection).
- **Application migration (`src/application/`, `src/windows/`)**: `VpnOutboundNode` (with per-branch error/EoF isolation), `VpnInboundNode`, explicit `AttachLocalEndpoint` / `DetachLocalEndpoint` on `VpnClient`, `RoutingMode::GetLocalEndpoints()`, and `WinDivertDnsBridge::GetEndpointListener()`. `VpnClient` is fully migrated off `TunPipeline` / `TunSideEndpoint` / `ChannelSideEndpoint` / `SessionPipeline` / `DnsPipelines`.
- **Verification & docs**: Verified with `TestPipelineGraph`, `TestVpnClient`, and full `windows-ninja-debug-asan` suite; updated `src/core` and `src/application` `README.md` / `DESIGN.md`.

### Deferred (Tracked in GitHub Issues)
- **`QueueNode` (`1 → 1`) & `FanInNode` queued modes (`QueuedShared`, `QueuedPerPort`)** — tracked in **#6**: optional bounded ring buffer + writer fiber (`DropTail` / `Backpressure`) and per-port fair queuing (will reintroduce `InputPort` / `PortId` handles when needed).
- **Consolidating legacy `gh::Pipeline` (`VpnServer`, `LuaLibPipeline`)** — tracked in **#5** (note: VPN session edge registration in `VpnClient` is now implemented).
- **Optional `NodeDiagnostics` telemetry interface** — tracked in **#7**.
