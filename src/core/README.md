# GreatHole Core Module (`great-hole-core`)

The `core` module provides the foundational building blocks for the GreatHole VPN application, including packet processing, obfuscation filters, network pipeline routing, and endpoint abstractions (TUN, UDP, multiplexed UDP, etc.).

## Components Overview

### 1. Endpoints (`Endpoint.hpp`)
Endpoints abstract data sources and sinks. They represent network interfaces, sockets, or protocols that can read and write packets.
- **`EndpointTun`**: Integrates with Linux/Android virtual TUN devices for intercepting IP traffic.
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

### 3. Directed Graph Pipeline (`PipelineGraph.hpp`)
- **`PipelineGraph`**: Directed acyclic graph (DAG) pipeline engine for point-to-point and multi-input / multi-output topologies:
  - **`PipelineNode` / `GraphWorkerNode`**: Minimal virtual datapath edge contract (`GetName()`, `Push(Packet&, Cancel&)`) and optional fiber-worker contract.
  - **`EndpointNode`**: Pure single-caller adapter around `gh::Endpoint` (no internal mutex or queue).
  - **`FanInNode`**: Direct-mode `N → 1` serializer (`Select`-cancellable `Omni::Fiber::Mutex`, plus `Drain()` for hot-swap synchronization).
  - **`FanOutNode`**: Broadcast/tee `1 → N` node (clones packets to secondary targets, passes original to primary, optional error isolation).
  - **`FilterNode` / `TapNode`**: Inline zero-copy transforms and read-only observers.

### 4. Packet Builder & Parser (`PacketBuilder.hpp`)
A header-only declarative framework for validating, building, and parsing binary packets at compile time.
- **`PacketField`**: Concepts for numeric types, enums, raw arrays, and aliases.
- **`PacketComponentContainer`**: Containers mapping fields to layout offsets and chaining next components.
- **`PacketComponentEnumMap`**: Maps dynamic packet structures based on a leading enum indicator.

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
