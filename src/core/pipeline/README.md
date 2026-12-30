# GreatHole Pipeline Module (`great-hole-core-pipeline`)

The `pipeline` module provides a generic, message-type-agnostic directed acyclic graph (DAG) pipeline engine built on `omni-fiber` and `omni-base`. It has no dependency on `Endpoint`, `Packet`, `Filter`, or any networking/OS layer.

## Components Overview

- **`PipelineGraph`** (`PipelineGraph.hpp`): Control-plane owner (`RpcServiceBase`) that spawns, restarts, and joins worker fibers on its own control fiber, solves forward/backward DAG constraints, rejects cycles, and produces `Interface::GraphSnapshot` views.
  - `AttachWorker(worker)` — resolves DAG constraints (when `worker` also inherits `PipelineNodeBase`) and spawns the worker fiber.
  - `DetachWorker(worker)` — stops and joins the worker fiber, then invokes `worker->OnDetached()`.
  - `RestartWorker(worker, onStopped)` — stops the worker on the control fiber, runs `onStopped()` while stopped, re-resolves constraints, and respawns the worker (without calling `OnDetached()`).
  - `RunOnControlFiber(task)` — executes an arbitrary coroutine on the graph's control fiber.
  - `ResolveConstraints()` — re-runs forward/backward constraint negotiation across all attached worker DAGs.
  - `GetSnapshot()` — derives the live `Interface::GraphSnapshot` via BFS from attached workers.
- **`PipelineNodeBase` / `PipelineSink<Msg>` / `GraphWorkerNode`** (`PipelineNode.hpp`):
  - `PipelineNodeBase`: Non-template graph metadata (`GetName()`, `GetDownstreamEdges()`) and constraint hooks (`GetRequiredInputConstraint`, `TranslateForwardConstraint`, `TranslateBackwardConstraint`, `OnResolvedInputConstraint`, `OnResolvedOutputConstraint`).
  - `PipelineSink<Msg>`: Pure typed input port (`Push(Msg&, Cancel&)`). Nodes accepting multiple message types inherit from multiple `PipelineSink<T>` bases without diamond inheritance.
  - `GraphWorkerNode`: Active fiber worker interface (`GetWorkerName()`, `RunWorker(Cancel&)`, optional `OnDetached()`).
  - `TapNode<Msg>`: Generic read-only observer pass-through node.
- **`MessageTraits<Msg>` / `ConstraintBox`** (`PipelineConstraint.hpp`):
  - Specialize `MessageTraits<Msg>` for each message type with `Constraint`, `kTypeName`, `MergeForward`, `MergeBackward`, `Resolve`, `IsSatisfiable`, and optional `Clone`.
  - `ConstraintBox` type-erases constraints inside `PipelineGraph`'s DAG solver.
- **`FanInNode<Msg>` / `FanOutNode<Msg>`** (`PipelineRoutingNodes.hpp`):
  - `FanInNode<Msg>`: Direct-mode `N → 1` serializer using a cancel-aware `Omni::Fiber::Mutex`, with `Drain()` for hot-swap synchronization.
  - `FanOutNode<Msg>`: Broadcast/tee `1 → N` node that clones messages to secondary targets (via `MessageTraits<Msg>::Clone` if defined), forwards the original to the primary target, and optionally isolates secondary errors.

## CMake Integration

Link against `great-hole-core-pipeline` (or `great-hole-core-pipeline-asan` for ASAN builds). `great-hole-core-nodes` links `PUBLIC great-hole-core-pipeline`.
