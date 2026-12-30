# GreatHole Pipeline Module Internal Design (`great-hole-core-pipeline`)

This document describes the internal architecture, concurrency invariants, and constraint-solving model of `great-hole-core-pipeline`.

## 1. Layering & Dependency Isolation

`great-hole-core-pipeline` sits directly above `omni-base`, `omni-fiber`, and `great-hole-interface`, and strictly below `great-hole-core-nodes`. It contains zero references to `Endpoint`, `EndpointNode`, `Packet`, or `Filter`:

- Message-specific constraint traits (such as `MessageTraits<Packet>` / `PacketConstraint`) live alongside their consumer adapters (e.g., `src/core/nodes/PacketConstraint.hpp`).
- Active source nodes (such as `EndpointNode` or `PacketOperatorNode`) inherit from both `PipelineNodeBase` and `GraphWorkerNode`, exposing their downstream edges via `GetDownstreamEdges()`, seeding producer constraints via `TranslateForwardConstraint(std::nullopt, outEdge)`, and applying resolved output constraints via `OnResolvedOutputConstraint()`.

## 2. Control-Plane Concurrency Model

- **Structured Concurrency**: `PipelineGraph` inherits from `RpcServiceBase` so RPC shutdown (`CloseRpc()`) precedes worker join during `Stop()`, and unstarted graphs destroy cleanly. All `GraphWorkerNode` fibers are spawned and joined exclusively on `PipelineGraph`'s control fiber via `RunInService(...)` to satisfy OmniFiber's parent-child join rule.
- **Worker Teardown vs. Hot-Swap**:
  - `DetachWorker()` and `DoGracefulStop()` stop and join worker fibers and then invoke `GraphWorkerNode::OnDetached()` (allowing workers like `EndpointNode` to release downstream target references).
  - `RestartWorker(worker, onStopped)` stops the worker, executes `onStopped()` synchronously on the control fiber, re-resolves constraints, and respawns the worker without invoking `OnDetached()`.

## 3. DAG Constraint Negotiation (`ResolveConstraintsFor`)

1. **Discovery**: Seeds from every attached `GraphWorkerNode` that also implements `PipelineNodeBase` (plus an optional `pendingWorkerNode` during `AttachWorker` / `RestartWorker`), then runs BFS over `PipelineNodeBase::GetDownstreamEdges()`.
2. **Acyclicity & Ordering**: Runs Kahn's topological sort over discovered nodes and edges; rejects cycles with `std::errc::invalid_argument`.
3. **Forward Pass (producer → consumer)**: Merges incoming `ConstraintBox`es per `std::type_index` via `MergeForward` and calls `TranslateForwardConstraint(matchingInput, outEdge)`. Source nodes with no incoming edges receive `std::nullopt` and emit their producer constraints.
4. **Backward Pass (consumer → producer)**: Combines `GetRequiredInputConstraint(inputType)` with translated downstream constraints via `TranslateBackwardConstraint(...)` and `MergeBackward`.
5. **Consensus & Commit**: Combines forward and backward constraints per edge via `Resolve(forward, backward)` (keeping producer-side capabilities distinct from consumer-side defaults), validates `IsSatisfiable()` on every edge before mutating any node, and then commits via `OnResolvedOutputConstraint()` and `OnResolvedInputConstraint()`.

## 4. Snapshot Derivation (`GetSnapshot()`)

`PipelineGraph` maintains no parallel edge map. `GetSnapshot()` seeds a BFS from all attached `GraphWorkerNode`s that implement `PipelineNodeBase`, traverses `GetDownstreamEdges()` with a visited set, and deduplicates `(From, To)` edges so the snapshot always matches live routing.
