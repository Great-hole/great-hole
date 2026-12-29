# GreatHole FEC Node Module Internal Design (`great-hole-core-nodes-fec`)

This document describes the internal architecture of the FEC codec, adaptive overhead engine, and `PacketOperatorNode` integration in `great-hole-core-nodes-fec`.

---

## 1. Layering & Pipeline Isolation

- Pure FEC algorithms (`RS256`, `FecProtocol`, `AdaptiveOverhead`, `FecSession`, `RsEncoder`, `RsDecoder`) have no dependency on `PipelineGraph`, `OmniFiber`, or `Boost.Asio`.
- **`RsEncoder` & `RsDecoder`** (`RsEncoder.hpp`, `RsDecoder.hpp`) directly implement `PacketOperator` (`OnPacket(pkt, now)` / `OnTimer(now)` returning `Output { Packets, NextDeadline }`) and require a `gsl::not_null<std::shared_ptr<FecSession>>` (single `FecConfig` source of truth, zero unused encoder/decoder state on the opposite side).
- **`MakeFecEncodeNode` / `MakeFecDecodeNode`** (`FecNodes.hpp`) instantiate a standard `PacketOperatorNode` hosting `RsEncoder` or `RsDecoder`. `MakeFecEncodeNode` binds the encoder node via `FecSession::SetEncoderNode(node)` (stored as `std::weak_ptr<PacketOperatorNode>` to avoid a reference cycle) so cross-direction decoder events (`QueueFeedbackEcho`, `PublishLocalLoss(..., notifyPeer=true)`) wake the encoder worker immediately via `PacketOperatorNode::Wake()`.
- `PacketOperatorNode` handles `PipelineGraph` constraint negotiation (`TranslateForwardConstraint` -> default/unlimited headroom, `TranslateBackwardConstraint` -> `std::nullopt`, `OnResolvedOutputConstraint` -> output headroom enforcement), deadline-driven `steady_timer` scheduling (zero idle polling), and serialized downstream forwarding.

---

## 2. Codec & Session State

- **Encoder (`RsEncoder`)**:
  - Zero-latency systematic source emission on `OnPacket`, 1..8 lane block interleaving with startup stagger, timeout-based partial batch flushes, paced repair/small-packet queues, and `PING`/`FEEDBACK` control frames.
  - `ComputeNextDeadline(now)` returns the earliest active lane timeout, paced queue slot, pending echo/loss-notify trigger, `PingIntervalMs`, or `FeedbackTimeoutMs` (or `std::nullopt` when completely idle).
- **Decoder (`RsDecoder`)**:
  - 4096-slot source/repair rings with repair buffer pooling, 256-bit sliding raw wire loss & burst tracker (32-shard reorder grace), 512-entry small-packet dedup, bounded `ReorderHoldMs` holdback, and unilateral peer-restart resync.
  - Consumes `PING`/`FEEDBACK` control frames silently and forwards only direct/recovered inner L3 packets.
  - `ComputeNextDeadline(now)` returns `now + 2ms` only while repair slots, reorder gaps, or pending wire-loss evaluations are active (`std::nullopt` when idle).
- **`FecSession`**:
  - Couples co-located encoder and decoder instances on the same cooperative OS thread using plain fields (no atomics/locks) for metrics, RTT EWMA, and raw wire loss/burst feedback, plus an encoder wake callback for immediate echo/feedback turnaround.
