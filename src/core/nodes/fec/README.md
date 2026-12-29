# GreatHole FEC Node Module (`great-hole-core-nodes-fec`)

The `src/core/nodes/fec` module provides systematic Reed-Solomon GF(256) Forward Error Correction implementing `PacketOperator`, adaptive overhead controllers, a pipeline-composable loss simulator, and `PacketOperatorNode` factories for `PipelineGraph`.

## Components Overview

- **`RS256` (`RS256.hpp`)**: GF(256) (`0x11D`) Cauchy systematic Reed-Solomon encoder/decoder (strictly MDS for all `srcCount + repairCount <= 256`).
- **`FecProtocol` (`FecProtocol.hpp`)**: Versioned (`kFecProtocolVersion = 1`) big-endian wire framing built on `PacketBuilder.hpp` (`kSource`, `kRepair`, `kSmall`, `kPing`, `kFeedback`).
- **`AdaptiveOverhead` (`AdaptiveOverhead.hpp`)**: 8 pluggable redundancy controllers (`Static`, `EwmaStatic`, `EwmaDynamic`, `Pi`, `Mimd`, `Quantile`, `BurstAware`, `Gradient`) plus `ComputeFiniteBlockRepairs` exact Binomial-tail and Markov burst-variance repair sizing.
- **`FecSession` (`FecSession.hpp`, `FecConfig.hpp`)**: Cooperative single-thread shared session telemetry (`FecMetricsSnapshot`, RTT EWMA, raw wire loss/burst feedback, weak encoder node wakeup, and single `FecConfig` source of truth).
- **`RsEncoder` & `RsDecoder` (`RsEncoder.hpp`, `RsDecoder.hpp`)**: Separate stateful Cauchy RS encoder and decoder classes implementing `PacketOperator` directly (`OnPacket`, `OnTimer`, deadline-driven scheduling) with `gsl::not_null<std::shared_ptr<FecSession>>`, supporting 1..8 lane block interleaving, bounded `ReorderHoldMs`, 512-packet small-frame dedup, `LossDeadband`, and peer-restart sequence resync.
- **`MakeFecEncodeNode` / `MakeFecDecodeNode` (`FecNodes.hpp`)**: Factory helpers returning `PacketOperatorNode` instances backed by `RsEncoder` / `RsDecoder` + `FecSession` ready for `PipelineGraph::AttachWorker`.
- **`FilterLossSimulator` (`LossSimulator.hpp`)**: Pipeline-composable `Filter` supporting Bernoulli, Gilbert, Gilbert-Elliott, sinusoidal, step, and congestion-wave packet loss models.

## Threading & Execution Model

All components in this module (`FecSession`, `RsEncoder`, `RsDecoder`, and `FilterLossSimulator`) are **not thread-safe** and perform no atomic or mutex synchronization. Callers must ensure that a shared `FecSession` together with its paired `RsEncoder`/`RsDecoder` (and any `FilterLossSimulator` instance) are driven exclusively on the **same OS thread under cooperative, non-preemptive scheduling** (e.g. a single-threaded `boost::asio::io_context` / `Omni::Fiber` executor).

## CMake Integration

Link against `great-hole-core-nodes-fec` (or `great-hole-core-nodes-fec-asan` for ASAN builds). `great-hole-core-nodes-fec` links `PUBLIC great-hole-core-nodes`.
