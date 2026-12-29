# GreatHole Core Module (`great-hole-core`)

The `core` module provides the foundational building blocks for the GreatHole VPN application, including packet processing, obfuscation filters, network pipeline routing, and endpoint abstractions (TUN, UDP, multiplexed UDP, etc.).

## Components Overview

### 1. Endpoints (`Endpoint.hpp`)
Endpoints abstract data sources and sinks. They represent network interfaces, sockets, or protocols that can read and write packets.
- **`EndpointTun`**: Support for Linux/Android virtual TUN devices (`Tun::Options` supports optional `TUNSETSNDBUF`—defaulting to system default when unset—with loop-complete `Write`, plus optional `IFF_MULTI_QUEUE` for share-nothing multi-worker sharding).
- **`EndpointTunSplitIp`**: Routes traffic between a virtual TUN device and multiple channels based on destination IP address routing rules.
- **`EndpointUdp`**: Standard UDP socket endpoint.
- **`EndpointUdpMux`**: A static multiplexed UDP endpoint supporting multiple virtual channels over a single UDP socket.
- **`EndpointTcpPool`** (`EndpointTcpPool.hpp`): Multi-connection framed TCP pool endpoint (`TcpPool` / `TcpPool::Channel`) with zero-dependency PSK HMAC-SHA256 + 512-slot replay-protected handshake, tarpit defense, 5-tuple flow pinning, 512-packet non-IP burst striping, super-record coalescing, 3-tier AQM tail-drop, and staggered `kGoAway` rotation.
- **`EndpointFakeTcp`** (`EndpointFakeTcp.hpp`, `IPv4TcpPacket.hpp`): Cross-platform user-space stateful TCP packet engine (`FakeTcp` / `FakeTcp::Channel`) composed over any L3 carrier `Endpoint` (e.g. `Tun`, `WinDivert`, or virtual wire), eliminating TCP-over-TCP head-of-line blocking via segment-aligned framing with 0-RTT out-of-order direct delivery, RFC 2018 SACK selective hole-patching, TLP/RTO recovery, and RTT-inflation token-bucket pacing.
- **`ChaCha20Poly1305` & `FilterChaCha20Poly1305`** (`ChaCha20Poly1305.hpp`, `FilterChaCha20Poly1305.hpp`): Zero-OpenSSL pure C++23 RFC 8439 ChaCha20-Poly1305 AEAD & RFC 5869 HKDF-SHA256 primitives providing both a packet-self-contained `PipelineGraph` `Filter` (with 12-byte epoch+counter nonces and per-epoch 64-packet anti-replay windows) and optional frame-level AEAD + header/length obfuscation inside `TcpPool` and `FakeTcp`.
- **`EndpointUdpDynMux`**: A dynamic multiplexed UDP endpoint that negotiates channels and parameters dynamically.

### 2. Filters (`Filter.hpp`)
Filters process packet payloads as they flow through pipelines.
- **`FilterXor`**: Simple byte-wise XOR obfuscation filter.
- **`FilterLossSimulator`** (`LossSimulator.hpp`): Deterministic/seeded packet-loss simulator supporting 7 loss models (`Disabled`, `Bernoulli`, `Gilbert`, `GilbertElliott`, `Sinusoidal`, `Step`, `CongestionWave`) with optional FEC control-frame bypass.

### 3. Directed Graph Pipeline (`PipelineGraph.hpp`, `PipelineConstraint.hpp`)
- **`PipelineGraph`**: Directed acyclic graph (DAG) pipeline engine for point-to-point and multi-input / multi-output topologies with build-time constraint negotiation:
  - **`PipelineNodeBase` / `PipelineSink<Msg>` / `GraphWorkerNode`**: Split non-template graph metadata (`GetName()`, `GetDownstreamEdges()`, constraint translation hooks) from pure typed input ports (`Push(Msg&, Cancel&)`). Nodes supporting multiple message types inherit from multiple `PipelineSink<T>` bases.
  - **`MessageTraits<Msg>` / `ConstraintBox`**: Static constraint schema per message type (`MergeForward`, `MergeBackward`, `IsSatisfiable`, `CheckMessage`, optional `Clone`). `PacketConstraint` negotiates headroom automatically (replacing hardcoded `Packet::kReservedFront`).
  - **`EndpointNode`**: Pure single-caller adapter around `gh::Endpoint` (no internal mutex or queue). Allocates read packets with the negotiated `_ReadHeadroom`, which bumps automatically if a newly attached branch requires more headroom.
  - **`FanInNode<Msg>`**: Direct-mode `N → 1` serializer (`Select`-cancellable `Omni::Fiber::Mutex`, plus `Drain()` for hot-swap synchronization).
  - **`FanOutNode<Msg>`**: Broadcast/tee `1 → N` node (clones messages via `MessageTraits<Msg>::Clone` when defined, passes original to primary, optional error isolation).
  - **`FilterNode` / `TapNode<Msg>`**: Inline zero-copy transforms and read-only observers.

### 4. Packet Builder & Parser (`PacketBuilder.hpp`)
A header-only declarative framework for validating, building, and parsing binary packets at compile time.
- **`PacketField`**: Concepts for numeric types, enums, raw arrays, and aliases.
- **`PacketComponentContainer`**: Containers mapping fields to layout offsets and chaining next components.
- **`PacketComponentEnumMap`**: Maps dynamic packet structures based on a leading enum indicator.

### 5. Forward Error Correction Codec (`RS256.hpp`, `FecProtocol.hpp`, `AdaptiveOverhead.hpp`, `FecCodec.hpp`, `RsCodec.hpp`)
Cross-platform C++23 systematic Reed-Solomon packet erasure recovery and adaptive redundancy control:
- **`RS256`**: GF(256) (`0x11D`) Cauchy systematic Reed-Solomon encoder/decoder (strictly MDS for all `srcCount + repairCount <= 256`).
- **`FecProtocol`**: Versioned (`kFecProtocolVersion = 1`) big-endian wire framing built on `PacketBuilder.hpp` (`kSource`, `kRepair`, `kSmall`, `kPing`, `kFeedback`).
- **`AdaptiveOverhead`**: 8 pluggable redundancy controllers (`Static`, `EwmaStatic`, `EwmaDynamic`, `Pi`, `Mimd`, `Quantile`, `BurstAware`, `Gradient`) plus `ComputeFiniteBlockRepairs` exact Binomial-tail and Markov burst-variance (`B <= 2.5`) repair sizing.
- **`FecEncodeNode` & `FecDecodeNode`** (`FecNodes.hpp`): First-class `PipelineNode` + `GraphWorkerNode` nodes integrating stateful FEC encoding, timer-driven batch flushes, paced repairs, `PING`/`FEEDBACK` probes, and reorder holdback directly into `PipelineGraph`.
- **`FecSession` & `RsCodec`**: Lock-free shared session telemetry (`FecMetricsSnapshot`, RTT EWMA, raw wire loss/burst feedback) and stateful Cauchy RS encoder/decoder supporting 1..8 lane block interleaving, bounded `ReorderHoldMs`, 512-packet small-frame dedup, `LossDeadband`, and unilateral peer-restart sequence resync.

---

## Usage Guide & Examples

### Using PacketBuilder to Define and Parse Packets
To build and parse packets with compile-time safety:

```cpp
#include "PacketBuilder.hpp"

// Define custom fields
using FieldVersion = gh::PacketFieldNumeric<uint8_t>;
using FieldMsgType = gh::PacketFieldEnum<MyMsgType>;
using FieldPayload = gh::PacketFieldRaw<16>;

// Define the packet component layout
// Arguments: std::tuple<Fields...>, NextComponent
using MyPacketHeader = gh::PacketComponentContainer<
    std::tuple<FieldVersion, FieldMsgType>,
    gh::PacketComponentEnd
>;

// 1. Build a packet
std::array<uint8_t, 32> buffer{};
gh::PacketWrapper<MyPacketHeader> wrapper(buffer);

// Chain calls to set the field values sequentially
wrapper.Build()(uint8_t(1), MyMsgType::kConnect);

// 2. Parse and validate a packet
auto parserOpt = wrapper.Parse();
if (parserOpt.has_value()) {
  uint8_t version = parserOpt->Get<FieldVersion>();
  MyMsgType msgType = parserOpt->Get<FieldMsgType>();
}
```

### Setting up a PipelineGraph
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
co_await graph->AttachEndpoint(tunNode, udpNode->GetOutputSink());
co_await graph->AttachEndpoint(udpNode, tunNode->GetOutputSink());
```

### Share-Nothing Multi-Queue Sharding (`MultiQueueWorker.hpp`)
- **`MultiQueueRunner`**: Spawns `N` isolated OS threads, each owning an independent `boost::asio::io_context` and `Omni::Fiber::Manager` (zero cross-thread packet hops or locks, paired with Linux TUN `IFF_MULTI_QUEUE` and UDP/`UdpDynMux` `SO_REUSEPORT`).
- **`DeriveWorkerSubkey`**: Deterministic SHA-256 HMAC counter KDF deriving per-worker subkeys from a master PSK so RS(256) FEC blocks remain strictly queue-aligned across workers.
