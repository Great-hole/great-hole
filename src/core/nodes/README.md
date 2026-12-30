# GreatHole Core Nodes Module (`great-hole-core-nodes`)

The `core/nodes` module provides the `Packet`-specialized pipeline nodes, filters, and endpoint adapters that bridge `great-hole-core-endpoints` onto the generic `great-hole-core-pipeline` DAG engine.

## Components Overview

### 1. Packet Constraint Traits (`PacketConstraint.hpp`)
- **`PacketConstraint` / `MessageTraits<Packet>`**: Models edge-boundary headroom (`RequiredHeadroom`, `GuaranteedHeadroom`, `ExtraReservationNeeded()`) and negotiates packet headroom automatically across `PipelineGraph` DAGs (`MergeForward`, `MergeBackward`, `Resolve`, `IsSatisfiable`, `CheckMessage`, `EnsureMessage`, `Clone`).

### 2. Endpoint Adapter (`EndpointNode.hpp`)
- **`EndpointNode`**: Pure single-caller `PipelineNodeBase` + `GraphWorkerNode` adapter around `gh::Endpoint` (no internal mutex, atomic, or queue; designed for single-OS-thread cooperative OmniFiber execution). Allocates read packets with the negotiated `_PipelinePacketHeadroom` and forwards it to `EndpointInput::SetReadHeadroom()`, bumping automatically if a newly attached branch requires more headroom.

### 3. Filters (`Filter.hpp`, `FilterXor.hpp`, `FilterNode.hpp`)
- **`Filter`**: Asynchronous in-place packet transformation interface.
- **`FilterXor`**: Simple byte-wise XOR obfuscation filter.
- **`FilterNode`**: Inline zero-copy `PipelineSink<Packet>` wrapper around `gh::Filter`.

### 4. Packet Operators (`PacketOperator.hpp`, `PacketOperatorNode.hpp`)
- **`PacketOperator` / `PacketOperatorNode`**: Reusable boundary isolating pure synchronous stateful/timed `1 → 0..N` packet algorithms (`OnPacket`, `OnTimer` returning `Output { Packets, NextDeadline }`, optional `SetOutputHeadroom`) from `PipelineGraph` execution, deadline-driven `steady_timer` management, `Wake()` cross-direction signaling, and headroom constraint negotiation.

### 5. Submodules
- **`fec/` (`great-hole-core-nodes-fec`)**: Cauchy GF(256) Reed-Solomon FEC (`RsEncoder` / `RsDecoder` implementing `PacketOperator`), adaptive overhead controllers, `FilterLossSimulator`, and `MakeFecEncodeNode`/`MakeFecDecodeNode` factories. See [fec/README.md](fec/README.md).

## Usage Example

```cpp
#include "EndpointNode.hpp"
#include "EndpointTun.hpp"
#include "EndpointUdp.hpp"
#include "PipelineGraph.hpp"

// Setup endpoints and nodes
auto tun = std::make_shared<gh::EndpointTun>(executor, "tun0");
auto udp = std::make_shared<gh::EndpointUdp>(executor);
auto tunNode = std::make_shared<gh::EndpointNode>(tun, "tun0");
auto udpNode = std::make_shared<gh::EndpointNode>(udp, "udp0");

// Connect them in a PipelineGraph
auto graph = std::make_shared<gh::PipelineGraph>("example");
co_await graph->Start();
tunNode->SetReadTarget(udpNode->GetOutputSink());
co_await graph->AttachWorker(tunNode);
udpNode->SetReadTarget(tunNode->GetOutputSink());
co_await graph->AttachWorker(udpNode);
```

## CMake Integration

Link against `great-hole-core-nodes` (or `great-hole-core-nodes-asan` for ASAN builds). `great-hole-core-nodes` links `PUBLIC great-hole-core-pipeline` and `PUBLIC great-hole-core-endpoints`.
