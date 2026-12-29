# GreatHole Application Module

The `great-hole-application` module provides high-level application components for managing VPN servers, multi-channel VPN clients, and connection tracking.

## Components

### 1. ConnectionTracker
`ConnectionTracker` tracks active network connections (TCP, UDP, ICMP) to map them to specific `ConnectionMark` instances (e.g., VPN sessions). This enables routing reply traffic and associating related control/error messages (like ICMP Destination Unreachable) back to their originating channel.

#### Public API

*   **`LookupAndUpdate`**:
    Looks up an existing tracking entry or registers/selects a new one.
    ```cpp
    template <typename Direction>
    std::expected<std::shared_ptr<ConnectionMark>, ErrorCode>
    LookupAndUpdate(const Packet& packet, Selector& selector);
    ```
    *   `Direction`: Specifies if the packet is `ConnectionDirectionOutput` (outgoing) or `ConnectionDirectionInput` (incoming).
    *   `selector`: A reference to a `Selector` interface used to select a new mark when no tracked entry exists or the existing entry is invalid.
    *   Returns the matched or registered `ConnectionMark` shared pointer, or an `ErrorCode` if parsing or tracking failed.

*   **`Selector`**:
    An interface used to define how new or invalid connections are routed and optionally SNATed:
    ```cpp
    class Selector {
    public:
      struct Action {
        struct Snat4 { boost::asio::ip::address_v4 LocalAddress; std::optional<uint16_t> LocalPort; };
        struct Snat6 { boost::asio::ip::address_v6 LocalAddress; std::optional<uint16_t> LocalPort; };
        std::shared_ptr<ConnectionMark> Mark;
        std::variant<std::monostate, Snat4, Snat6> Nat;
      };
      virtual auto Select(const ConnectionKey& key) -> std::optional<Action> = 0;
    };
    ```
    Returning `std::nullopt` drops the packet with `AppMinorErrorCategory::kPacketDropped` without inserting a conntrack entry. `ConnectionKey` is a `std::variant` containing one of the protocol-specific keys (`Ip4TcpKey`, `Ip6TcpKey`, `Ip4UdpKey`, `Ip6UdpKey`, `IcmpKey`, `Icmp6Key`).

*   **`GetConnections`**:
    Returns a snapshot of active tracked connections (`std::vector<TrackedEntry>`), where each `TrackedEntry` contains the original outbound `ConnectionKey Key` and `std::string Mark` description (NAT translation keys are not reported).
    ```cpp
    [[nodiscard]] auto GetConnections() const -> std::vector<TrackedEntry>;
    ```

*   **`Clear`**:
    Clears both tracking tables (`_OutputTable` and `_InputTable`).
    ```cpp
    void Clear();
    ```

### 2. RoutingMode & VpnClient
`RoutingMode` (`RoutingModeTun` base for direct TUN selection, `RoutingModeAndroid` for Android `tunFd` endpoints, `RoutingModeWinDivert` for Windows WinDivert + SNAT mode, and `RoutingModeForTests` for unit tests) encapsulates all platform-specific endpoint creation (`CreateEndpoint`, `CreateUdpDynMux`, `CreateFilter`, `GetLocalEndpoints`), NAT configuration, and direction-aware packet selection (`SelectOutput` / `SelectInput`). `VpnClient` is a platform-agnostic multi-channel client engine that owns `ConnectionTracker`, a `PipelineGraph` data plane, and a `std::unique_ptr<RoutingMode>`, managing UDP tunnel sessions (`VpnClientSession`) and local service endpoints (`AttachLocalEndpoint` / `DetachLocalEndpoint`).

*   `VpnClient` persists registered `VpnClientSession` instances (`AddEndpoint` / `RemoveEndpoint`) across `Start(...)` / `Stop()` cycles, allowing endpoints to be added before `Start(...)`.
*   `MuxTransport` (`MuxTransport.hpp/.cpp`) unifies `UdpDynMux` (`UdpDynMuxMuxTransport`), `TcpPool` (`TcpPoolMuxTransport`), and `FakeTcp` (`FakeTcpMuxTransport`) behind a common lifecycle, 16..64-byte PSK channel factory, RTT query helper, and outer self-loop bypass predicate (`ShouldBypassConnection`).
*   `VpnClient::Start(routingMode, encryptionKey, vpnSplitRule)` and `VpnClient::StartWithOptions(routingMode, TunnelOptions, vpnSplitRule)` create the per-run TUN/WinDivert `Endpoint`, `MuxTransport` (`RoutingMode::CreateMuxTransport` or `TunnelOptions::Transport`), `Filter` (`TunnelOptions::CustomFilter` as `std::optional<std::shared_ptr<Filter>>`: `std::nullopt` calls `RoutingMode::CreateFilter`, engaged `nullptr` explicitly disables the inner filter), and optional per-session RS(256) `FecConfig` (`FecEncodeNode` + `FecDecodeNode`). Each session clones stateful filters via `Filter::Clone()` and re-runs `PipelineGraph::ResolveConstraints()` once `kRunning`. Start attaches the OS `EndpointNode` and `RoutingMode::GetLocalEndpoints()`, and emits `DataPlaneCallbacks::OnVpnStateChanged(...)`.
*   `VpnClient::AttachLocalEndpoint(endpoint)` / `DetachLocalEndpoint(endpoint)` attach or detach local `DnsPacketEndpoint` branches strictly on the control plane; the datapath never performs lazy creation.
*   `VpnClient` implements `SplitRule::Callback` and delegates `Resolve(ConnectionKey)` to `MuxTransport::ShouldBypassConnection(...)`, bypassing outer UDP tunnel ports as well as active `TcpPool` / `FakeTcp` local ephemeral ports and peer `(RemoteAddress, RemotePort)` flows to `ByPassRoute{}`.
*   Integrates with `ConnectionTracker` to trace incoming/outgoing packets, exposes `GetConnections()` and `GetPipelineGraph()` across platforms, and supports runtime TUN migration (`MigrateTun`).

### 3. VpnServer
`VpnServer` (Linux/POSIX) manages multi-peer VPN sessions over `EndpointTunSplitIp` and `MuxTransport` (`UdpDynMux`, `TcpPool`, or `FakeTcp`) using a shared `PipelineGraph` data plane.
*   Accepts an optional single `Filter` (cloned per peer via `Filter::Clone()` when establishing each session) and optional `FecConfig`.
*   `RegisterPeer(psk, ips)` / `UnregisterPeer(psk)` manage peer PSK (16..64 bytes) and allowed IP mappings safely while running or starting.
*   `GetPipelineGraph()` returns `std::optional<Interface::GraphSnapshot>` reflecting all active peer session workers and edges while running.

---

## Integration Guidelines

To use `ConnectionTracker` in your pipelines:
1. Create a `Selector` subclass that returns a default/desired `ConnectionMark` when an unknown connection is initiated.
2. Initialize `ConnectionTracker` with an executor and a reference to your `Selector`.
3. Call `Start()` to run background connection pruning tasks.
4. Pass packets to `LookupAndUpdate` inside read/write pipelines to associate them with the appropriate channels.
