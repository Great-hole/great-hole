# GreatHole Core Endpoints Module Internal Design (`great-hole-core-endpoints`)

This document describes the internal architecture, concurrency choices, and protocol implementation details of `great-hole-core-endpoints`.

---

## 1. Layering & Concurrency Model

`great-hole-core-endpoints` sits above `omni-base`, `omni-fiber`, and `omni-resolver`, with zero dependency on `great-hole-core-pipeline` or `great-hole-core-nodes`.

- **Fiber I/O**: Endpoints execute reads and writes cooperatively on `omni-fiber` coroutines over Boost.Asio primitives. Zero-copy transfer is preferred via `std::span<uint8_t>` and `Packet` front headroom (`EndpointOutput::GetRequiredHeadroom()` declares endpoint headroom demand such as `UdpMux::Channel` = `1` and `UdpDynMux::Channel` = `sizeof(uint16_t)`).
- **Shutdown Synchronization**: Every `Endpoint` inherits `EndpointMixin`, holding a `PipelineUsageCounter`. During `DoGracefulStop()`, endpoints await `_PipelineUsageCounter.WaitPipeline()` so active readers/writers finish before underlying handles/sockets are torn down.

---

## 2. Dynamic UDP Multiplexing (`EndpointUdpDynMux`)

`EndpointUdpDynMux` implements dynamic channel multiplexing on a single UDP port.

- State machines are managed via asynchronous keepalives, version negotiation, and re-keying/address migration.
- For detailed bitwise layouts, refer to [EndpointUdpDynMuxProtocol.md](EndpointUdpDynMuxProtocol.md).

### Renegotiation & State Transitions

- **`INVALID_CHANNEL` Reset**: If a running channel receives an `INVALID_CHANNEL` message from its peer, it resets its state to `State::kNegotiating` and clears its remote channel ID.
- **Write Verification**: When writing data packets to a channel, the channel verifies that its internal state is `State::kRunning`. Otherwise, it returns `kInvalidPacketSession`.
- **Explicit `INITIATE_REQ` / `INITIATE_ACK` Handshake (Deadlock & Premature `kRunning` Prevention)**:
  - **Unrepresentable Deadlock**: `DoWorkNegotiating()` only sends `INITIATE_REQ(_LocalRxId)`, which carries no `peerRxId` field at all. A peer unconditionally replies with `INITIATE_ACK(_LocalRxId, rxId)` upon receiving any valid `INITIATE_REQ`, preventing silent deadlocks caused by cached `_RemoteRxId`.
  - **No Ping-Pong & Backoff Preservation**: `INITIATE_ACK` never triggers a reply. Inside `DoWorkNegotiating()`, the backoff timer is not reset when an incoming control packet leaves the channel in `State::kNegotiating`, so no redundant `INITIATE_REQ` is emitted immediately after replying `INITIATE_ACK`.
  - **No Premature `kRunning`**: A channel only enters `State::kRunning` when receiving a valid `INITIATE_ACK` whose echoed `peerRxId == _LocalRxId` (with both IDs non-zero). Repeated `INITIATE_REQ` packets keep a `kNegotiating` channel in `State::kNegotiating`. When already `kRunning`, an `INITIATE_REQ` with matching `rxId` (retransmission or pure IP/port migration) keeps the channel in `State::kRunning` without `OnChannelClosed` oscillation, while a changed `rxId` (peer restart) transitions back to `State::kNegotiating` for mutual reconfirmation.

### Graceful Stop & Pipe Teardown Deadlock Prevention

- **The Issue**: Previously, during `DoGracefulStop()`, channels and endpoints called `co_await GetProducer().Close()`. However, `Close()` blocks if the pipe is full (cooperatively waiting for the consumer to read). Since the consumer loop has already exited, the pipe will never be read, causing an indefinite block. If `ReadLoop` was also blocked on `Put()`, a deadlock occurred and blocked all incoming UDP packets.
- **The Solution**: `Consumer::DiscardAndClose()` on the `Pipe` synchronously and immediately sets the pipe state to `Closed`, discards any buffered data, and wakes up all blocked readers/writers (who return `PipeClosed`). All channel/endpoint stop routines use `DiscardAndClose()` to prevent deadlocks and ensure non-blocking cleanup.

---

## 3. UDP Endpoint Startup Error Handling & Resource Cleanup

During `DoStart()` in `EndpointUdp`, `EndpointUdpMux`, and `EndpointUdpDynMux`:

- Sockets execute `_Socket.open()`, `_Socket.set_option()`, and `_Socket.bind(_Local)`.
- If `bind()` fails (for example on duplicate bind attempt with `WSAEADDRINUSE`), Boost.Asio throws `boost::system::system_error` (wrapped in `boost::wrapexcept`). Because `boost::system::system_error` inherits from `std::runtime_error` rather than `std::system_error`, catching `const std::system_error&` will fail to catch it.
- Sockets explicitly catch `boost::system::system_error`, extract the underlying error code, and ensure that if the socket was already opened prior to `bind()`, `_Socket.close()` is called to prevent descriptor or port handle leaks on failed startup.
