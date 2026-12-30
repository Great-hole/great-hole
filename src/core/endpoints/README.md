# GreatHole Core Endpoints Module (`great-hole-core-endpoints`)

The `core/endpoints` module provides the `Packet` buffer abstraction and network/OS endpoint implementations (TUN, UDP, static/dynamic multiplexed UDP, and Windows WinDivert). It has no dependency on `great-hole-core-pipeline` or pipeline node adapters.

## Components Overview

### 1. Packet & Usage Tracking (`Packet.hpp`, `PipelineUsageCounter.hpp`)
- **`Packet`**: Contiguous byte buffer with configurable front headroom (`FrontSpace()`), back space (`BackSpace()`), zero-copy `PushFront`/`PopFront`/`PushBack`/`PopBack` helpers, `EnsureFrontSpace(std::size_t)` fallback padding, and optional `PacketMark` metadata.
- **`PipelineUsageCounter`**: Fiber-aware reference counter used by `Endpoint` implementations to wait for active pipeline readers/writers to drain during graceful shutdown.

### 2. Endpoints (`Endpoint.hpp`)
Endpoints abstract data sources and sinks representing network interfaces, sockets, or multiplexed channels. `EndpointInput` exposes `GetProvidedHeadroom()` and `SetReadHeadroom(std::size_t)` for negotiated zero-copy read headroom; `EndpointOutput` exposes `GetRequiredHeadroom()`.
- **`EndpointTun`**: Integrates with Linux/Android virtual TUN devices (`Tun::Options` supports optional `TUNSETSNDBUF` via `std::optional<int>`, defaulting to `std::nullopt` / system default, with a loop-complete `Write`).
- **`EndpointTunSplitIp`**: Routes traffic between a virtual TUN device and multiple channels based on destination IP address routing rules; propagates `SetReadHeadroom` to its `ReadLoop`.
- **`EndpointUdp`**: Standard UDP socket endpoint; propagates `SetReadHeadroom` to `Udp::ReadLoop`.
- **`EndpointUdpMux`**: A static multiplexed UDP endpoint supporting multiple virtual channels over a single UDP socket (`GetProvidedHeadroom() == GetRequiredHeadroom() == 1`); propagates `SetReadHeadroom` to `UdpMux::ReadLoop` accounting for the stripped 1-byte channel ID.
- **`EndpointUdpDynMux`**: A dynamic multiplexed UDP endpoint that negotiates channels and parameters dynamically (`GetProvidedHeadroom() == GetRequiredHeadroom() == 2`); propagates `SetReadHeadroom` to `UdpDynMux::ReadLoop` accounting for the stripped 2-byte channel ID.
- **`EndpointWinDivert`** (`windows/`): Windows user-mode packet capture and injection endpoint built on WinDivert (see [windows/README.md](windows/README.md)).

### 3. Helpers (`BackoffTimer.hpp`)
- **`BackoffTimerDuration`**: Randomized exponential/linear backoff duration generator used by dynamic protocol handshakes.

## CMake Integration

Link against `great-hole-core-endpoints` (or `great-hole-core-endpoints-asan` for ASAN builds). `great-hole-core-nodes` links `PUBLIC great-hole-core-endpoints`.
