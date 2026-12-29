# GreatHole Core Nodes Module Internal Design (`great-hole-core-nodes`)

This document describes the internal architecture and design invariants of the `Packet` and `Endpoint` pipeline adapters in `great-hole-core-nodes`.

---

## 1. Layering

`great-hole-core-nodes` sits directly above `great-hole-core-pipeline` (the generic, message-type-agnostic DAG engine; see [../pipeline/DESIGN.md](../pipeline/DESIGN.md)) and `great-hole-core-endpoints` (the `Packet` and `Endpoint` abstractions; see [../endpoints/DESIGN.md](../endpoints/DESIGN.md)).

---

## 2. Core Pipeline Adapters

- **`PacketConstraint` (`PacketConstraint.hpp`)**: Specializes `MessageTraits<Packet>` for headroom negotiation (`MergeForward`, `MergeBackward`, `IsSatisfiable`, `CheckMessage`, `EnsureMessage`, `Clone`). `EndpointOutput::GetRequiredHeadroom()` declares endpoint demand (`UdpMux::Channel` = `1`, `UdpDynMux::Channel` = `sizeof(uint16_t)`). `Packet` defaults to offset `0`.
- **Pure `EndpointNode` (`EndpointNode.hpp`)**: Inherits from both `PipelineNodeBase` and `GraphWorkerNode` (separate from its inner `OutputSink`, so bidirectional `TUN ↔ UDP` graphs stay acyclic). Contains no internal mutex or queue. `GetOutputSink()` caches a `std::weak_ptr<OutputSink>` (avoiding an `EndpointNode` ↔ `OutputSink` reference cycle). Exposes `_ReadTarget` via `GetDownstreamEdges()`, seeds `AvailableHeadroom` via `TranslateForwardConstraint()`, bumps `_ReadHeadroom` via `OnResolvedOutputConstraint()`, and clears `_ReadTarget` in `OnDetached()`. `RunWorker(Cancel& stop)` allocates `Packet(Packet::kCapacity, _ReadHeadroom.load(...))`, passes `stop` directly into `Endpoint::Read` / `PipelineSink<Packet>::Push`, holds an RAII `PipelineUsageCounter` guard, skips non-critical read errors, updates `TrafficStats`, and invokes `OnEof` on `kEndOfStream`. Hot-swaps use `PipelineGraph::RestartWorker(epNode, [&] { epNode->SwapEndpoint(newEp); })`.
- **`FilterNode` (`FilterNode.hpp`)**: Inline `PipelineNodeBase` + `PipelineSink<Packet>` wrapper around `gh::Filter`.
- **`PacketOperator` & `PacketOperatorNode` (`PacketOperator.hpp`, `PacketOperatorNode.hpp`)**: Separates pure synchronous `1 → 0..N` timed packet algorithms (`OnPacket(pkt, now)` / `OnTimer(now)` returning `Output { Packets, NextDeadline }`) from `PipelineGraph` runtime orchestration. Under cooperative OmniFiber scheduling, `Push()` and `RunWorker()` share the operator without an algorithm mutex (since operator methods never `co_await`). `RunWorker()` calls `OnTimer()` once on startup, sleeps on `Select(stop, _WakeEvent)` when idle (zero polling) or a single `steady_timer` armed to `_NextDeadline`, and supports immediate cross-direction wakeups via `Wake()`. Downstream `_Output->Push()` calls are serialized via `_WriteMutex.Wait(cancel.GetFiberCancelEvent())`. `TranslateForwardConstraint` returns `outEdge.MakeDefaultConstraint()` and `TranslateBackwardConstraint` returns `std::nullopt`, while `OnResolvedOutputConstraint` notifies `SetOutputHeadroom()` with `MessageTraits<Packet>::EnsureMessage` as a fallback.
