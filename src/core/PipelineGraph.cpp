#include "PipelineGraph.hpp"

#include <cstddef>
#include <format>
#include <map>
#include <optional>
#include <queue>
#include <set>
#include <system_error>
#include <typeindex>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "GetCurrentOmniFiber.hpp"

namespace gh {

PipelineGraph::PipelineGraph(std::string name) : _Name(std::move(name)) {}

auto PipelineGraph::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  BOOST_LOG_TRIVIAL(info) << std::format("{} started", _Name);
  co_return ErrorCode{};
}

auto PipelineGraph::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  BOOST_LOG_TRIVIAL(info) << std::format("{} stopping ({} active workers)", _Name, _Workers.size());

  auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
  for (const auto& entry : _Workers) {
    entry.Stop->Trigger();
  }
  for (const auto& entry : _Workers) {
    if (entry.Fiber) {
      co_await current.Join(entry.Fiber);
    }
  }
  for (const auto& entry : _Workers) {
    if (auto epNode = std::dynamic_pointer_cast<EndpointNode>(entry.Worker); epNode) {
      epNode->SetReadTarget(nullptr);
      epNode->SetBatchReadTarget(nullptr);
    }
  }
  _Workers.clear();

  BOOST_LOG_TRIVIAL(info) << std::format("{} stopped", _Name);
  co_return ErrorCode{};
}

auto PipelineGraph::SpawnWorkerOnControlFiber(std::shared_ptr<GraphWorkerNode> worker)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!worker) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  if (_Workers.contains(worker)) {
    co_return ErrorCode{};
  }

  auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
  auto stopPtr = std::make_unique<Cancel>();
  auto* rawStop = stopPtr.get();
  auto fiber = current.Spawn(worker->GetWorkerName(), [worker, rawStop]() -> Omni::Fiber::Coroutine<void> {
    co_await worker->RunWorker(*rawStop);
  });
  _Workers.emplace(WorkerEntry{.Worker = std::move(worker), .Fiber = std::move(fiber), .Stop = std::move(stopPtr)});
  co_return ErrorCode{};
}

auto PipelineGraph::StopWorkerOnControlFiber(std::shared_ptr<GraphWorkerNode> worker)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  auto iter = _Workers.find(worker);
  if (iter == _Workers.end()) {
    co_return ErrorCode{};
  }

  auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
  auto node = _Workers.extract(iter);
  auto stop = std::move(node.value().Stop);
  auto fiber = std::move(node.value().Fiber);

  stop->Trigger();
  if (fiber) {
    co_await current.Join(fiber);
  }
  co_return ErrorCode{};
}

auto PipelineGraph::AttachWorker(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_State != State::kRunning) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  auto res = co_await RunInService([this, worker = std::move(worker)]() -> Omni::Fiber::Coroutine<ErrorCode> {
    co_return co_await SpawnWorkerOnControlFiber(worker);
  });
  if (!res.has_value()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return res.value();
}

auto PipelineGraph::HasWorker(const std::shared_ptr<GraphWorkerNode>& worker) const -> bool {
  return worker && _Workers.contains(worker);
}

auto PipelineGraph::DetachWorker(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_State != State::kRunning) {
    co_return ErrorCode{};
  }
  auto res = co_await RunInService([this, worker = std::move(worker)]() -> Omni::Fiber::Coroutine<ErrorCode> {
    co_return co_await StopWorkerOnControlFiber(worker);
  });
  if (!res.has_value()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return res.value();
}

auto PipelineGraph::AttachEndpoint(std::shared_ptr<EndpointNode> epNode,
                                   std::shared_ptr<PipelineSink<Packet>> readTarget)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!epNode) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  auto prevTarget = epNode->GetReadTarget();
  auto prevBatch = epNode->GetBatchReadTarget();
  auto restoreTargets = [&epNode, &prevTarget, &prevBatch]() {
    epNode->SetReadTarget(nullptr);
    epNode->SetBatchReadTarget(nullptr);
    if (prevTarget) {
      epNode->SetReadTarget(std::move(prevTarget));
    } else if (prevBatch) {
      epNode->SetBatchReadTarget(std::move(prevBatch));
    }
  };
  epNode->SetReadTarget(std::move(readTarget));

  if (auto errConstraint = ResolveConstraintsFor(*epNode); errConstraint) {
    restoreTargets();
    co_return errConstraint;
  }

  auto errAttach = co_await AttachWorker(epNode);
  if (errAttach) {
    restoreTargets();
    co_return errAttach;
  }
  co_return ErrorCode{};
}

auto PipelineGraph::AttachEndpoint(std::shared_ptr<EndpointNode> epNode,
                                   std::shared_ptr<PipelineSink<std::span<Packet>>> batchReadTarget)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!epNode) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  auto prevTarget = epNode->GetReadTarget();
  auto prevBatch = epNode->GetBatchReadTarget();
  auto restoreTargets = [&epNode, &prevTarget, &prevBatch]() {
    epNode->SetReadTarget(nullptr);
    epNode->SetBatchReadTarget(nullptr);
    if (prevBatch) {
      epNode->SetBatchReadTarget(std::move(prevBatch));
    } else if (prevTarget) {
      epNode->SetReadTarget(std::move(prevTarget));
    }
  };
  epNode->SetBatchReadTarget(std::move(batchReadTarget));

  if (auto errConstraint = ResolveConstraintsFor(*epNode); errConstraint) {
    restoreTargets();
    co_return errConstraint;
  }

  auto errAttach = co_await AttachWorker(epNode);
  if (errAttach) {
    restoreTargets();
    co_return errAttach;
  }
  co_return ErrorCode{};
}

auto PipelineGraph::DetachEndpoint(std::shared_ptr<EndpointNode> epNode) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!epNode) {
    co_return ErrorCode{};
  }
  auto err = co_await DetachWorker(epNode);
  epNode->SetReadTarget(nullptr);
  epNode->SetBatchReadTarget(nullptr);
  co_return err;
}

auto PipelineGraph::ReplaceEndpoint(std::shared_ptr<EndpointNode> epNode, std::shared_ptr<Endpoint> newEndpoint)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_State != State::kRunning) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  if (!epNode || !newEndpoint) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  auto res = co_await RunInService(
      [this, epNode = std::move(epNode), newEndpoint = std::move(newEndpoint)]() -> Omni::Fiber::Coroutine<ErrorCode> {
        const bool wasAttached = _Workers.contains(epNode);
        auto prevEndpoint = epNode->GetEndpoint();
        if (wasAttached) {
          co_await StopWorkerOnControlFiber(epNode);
        }
        epNode->SwapEndpoint(newEndpoint);
        if (auto errConstraint = ResolveConstraints(); errConstraint) {
          epNode->SwapEndpoint(prevEndpoint);
          if (wasAttached) {
            co_await SpawnWorkerOnControlFiber(epNode);
          }
          co_return errConstraint;
        }
        if (wasAttached) {
          co_return co_await SpawnWorkerOnControlFiber(epNode);
        }
        co_return ErrorCode{};
      });
  if (!res.has_value()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return res.value();
}

auto PipelineGraph::RunOnControlFiber(std::function<Omni::Fiber::Coroutine<ErrorCode>()> task)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_State != State::kRunning) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  if (!task) {
    co_return ErrorCode{};
  }
  auto res = co_await RunInService(
      [task = std::move(task)]() -> Omni::Fiber::Coroutine<ErrorCode> { co_return co_await task(); });
  if (!res.has_value()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return res.value();
}

auto PipelineGraph::ResolveConstraints() -> ErrorCode { return ResolveConstraintsFor(std::nullopt); }

auto PipelineGraph::ResolveConstraintsFor(const std::optional<std::reference_wrapper<EndpointNode>>& pendingRoot)
    -> ErrorCode {
  struct EdgeRecord {
    std::size_t Id = 0;
    std::shared_ptr<PipelineNodeBase> FromNode;
    std::optional<std::reference_wrapper<EndpointNode>> RootEndpoint;
    PipelineEdgeInfo Info;
  };

  std::vector<EdgeRecord> edges;
  std::vector<std::shared_ptr<PipelineNodeBase>> nodes;
  std::map<std::shared_ptr<PipelineNodeBase>, std::size_t> nodeIndex;
  std::map<std::size_t, std::vector<std::size_t>> incoming;
  std::map<std::size_t, std::vector<std::size_t>> outgoing;
  std::vector<std::pair<std::reference_wrapper<EndpointNode>, std::size_t>> rootEdges;

  auto registerNode = [&](const std::shared_ptr<PipelineNodeBase>& node) -> std::size_t {
    if (auto iter = nodeIndex.find(node); iter != nodeIndex.end()) {
      return iter->second;
    }
    auto idx = nodes.size();
    nodes.push_back(node);
    nodeIndex.emplace(node, idx);
    return idx;
  };

  std::set<EndpointNode*> seenRoots;
  auto visitRoot = [&](EndpointNode& epNode) {
    if (!seenRoots.insert(&epNode).second) {
      return;
    }
    std::optional<PipelineEdgeInfo> edgeOpt;
    if (auto batchTarget = epNode.GetBatchReadTarget(); batchTarget) {
      edgeOpt = MakePipelineEdge(batchTarget);
    } else if (auto readTarget = epNode.GetReadTarget(); readTarget) {
      edgeOpt = MakePipelineEdge(readTarget);
    }
    if (!edgeOpt.has_value()) {
      return;
    }
    auto toIdx = registerNode(edgeOpt->Target);
    auto edgeId = edges.size();
    edges.push_back(EdgeRecord{
        .Id = edgeId,
        .FromNode = nullptr,
        .RootEndpoint = std::ref(epNode),
        .Info = std::move(*edgeOpt),
    });
    incoming[toIdx].push_back(edgeId);
    rootEdges.emplace_back(std::ref(epNode), edgeId);
  };

  for (const auto& entry : _Workers) {
    if (auto epNode = std::dynamic_pointer_cast<EndpointNode>(entry.Worker); epNode) {
      visitRoot(*epNode);
    }
  }
  if (pendingRoot.has_value()) {
    visitRoot(pendingRoot->get());
  }

  // BFS over reachable PipelineNodeBase nodes.
  for (std::size_t idx = 0; idx < nodes.size(); ++idx) {
    const auto node = nodes[idx];
    for (auto& edgeInfo : node->GetDownstreamEdges()) {
      if (!edgeInfo.Target) {
        continue;
      }
      auto toIdx = registerNode(edgeInfo.Target);
      auto edgeId = edges.size();
      edges.push_back(EdgeRecord{
          .Id = edgeId,
          .FromNode = node,
          .RootEndpoint = std::nullopt,
          .Info = std::move(edgeInfo),
      });
      outgoing[idx].push_back(edgeId);
      incoming[toIdx].push_back(edgeId);
    }
  }

  if (edges.empty()) {
    return ErrorCode{};
  }

  // Kahn's topological sort to detect cycles and order constraint passes.
  std::vector<std::size_t> inDegree(nodes.size(), 0);
  for (std::size_t idx = 0; idx < nodes.size(); ++idx) {
    for (auto edgeId : incoming[idx]) {
      if (edges[edgeId].FromNode) {
        ++inDegree[idx];
      }
    }
  }

  std::queue<std::size_t> ready;
  for (std::size_t idx = 0; idx < nodes.size(); ++idx) {
    if (inDegree[idx] == 0) {
      ready.push(idx);
    }
  }

  std::vector<std::size_t> topoOrder;
  topoOrder.reserve(nodes.size());
  while (!ready.empty()) {
    auto cur = ready.front();
    ready.pop();
    topoOrder.push_back(cur);
    for (auto edgeId : outgoing[cur]) {
      auto toIdx = nodeIndex.at(edges[edgeId].Info.Target);
      if (--inDegree[toIdx] == 0) {
        ready.push(toIdx);
      }
    }
  }

  if (topoOrder.size() != nodes.size()) {
    BOOST_LOG_TRIVIAL(error) << std::format("{} constraint resolution failed: cycle detected in pipeline graph", _Name);
    return std::make_error_code(std::errc::invalid_argument);
  }

  std::vector<std::optional<ConstraintBox>> forwardConstraints(edges.size());
  std::vector<std::optional<ConstraintBox>> backwardConstraints(edges.size());

  // Seed root EndpointNode outgoing edges with their available headroom (and read batch cap for batch edges).
  for (const auto& [epRef, edgeId] : rootEdges) {
    if (edges[edgeId].Info.MessageType == std::type_index(typeid(std::span<Packet>))) {
      forwardConstraints[edgeId] = ConstraintBox::Make<std::span<Packet>>(PacketBatchConstraint{
          .PerPacket = PacketConstraint{.RequiredHeadroom = 0,
                                        .AvailableHeadroom = epRef.get().GetAvailableReadHeadroom()},
          .MaxBatchSize = epRef.get().GetReadBatchSize(),
      });
    } else {
      forwardConstraints[edgeId] = ConstraintBox::Make<Packet>(PacketConstraint{
          .RequiredHeadroom = 0,
          .AvailableHeadroom = epRef.get().GetAvailableReadHeadroom(),
      });
    }
  }

  // Forward pass (producer -> consumer).
  for (auto curIdx : topoOrder) {
    const auto& node = nodes[curIdx];
    std::map<std::type_index, ConstraintBox> mergedInputs;
    for (auto inEdgeId : incoming[curIdx]) {
      const auto& boxOpt = forwardConstraints[inEdgeId];
      if (!boxOpt.has_value()) {
        continue;
      }
      auto type = boxOpt->GetType();
      if (auto iter = mergedInputs.find(type); iter != mergedInputs.end()) {
        auto merged = iter->second.MergeForward(*boxOpt);
        if (!merged.has_value()) {
          return merged.error();
        }
        iter->second = std::move(*merged);
      } else {
        mergedInputs.emplace(type, *boxOpt);
      }
    }

    for (auto outEdgeId : outgoing[curIdx]) {
      const auto& outEdge = edges[outEdgeId].Info;
      std::optional<ConstraintBox> matchingInput;
      if (auto iter = mergedInputs.find(outEdge.MessageType); iter != mergedInputs.end()) {
        matchingInput = iter->second;
      } else if (mergedInputs.size() == 1) {
        matchingInput = mergedInputs.begin()->second;
      }
      auto translated = node->TranslateForwardConstraint(matchingInput, outEdge);
      if (!translated.has_value()) {
        return translated.error();
      }
      forwardConstraints[outEdgeId] = std::move(*translated);
    }
  }

  // Backward pass (consumer -> producer).
  for (auto iter = topoOrder.rbegin(); iter != topoOrder.rend(); ++iter) {
    auto curIdx = *iter;
    const auto& node = nodes[curIdx];
    for (auto inEdgeId : incoming[curIdx]) {
      auto inputType = edges[inEdgeId].Info.MessageType;
      std::optional<ConstraintBox> required = node->GetRequiredInputConstraint(inputType);

      for (auto outEdgeId : outgoing[curIdx]) {
        const auto& outBoxOpt = backwardConstraints[outEdgeId];
        if (!outBoxOpt.has_value()) {
          continue;
        }
        auto translated = node->TranslateBackwardConstraint(edges[outEdgeId].Info, *outBoxOpt, inputType);
        if (!translated.has_value()) {
          return translated.error();
        }
        if (!translated->has_value()) {
          continue;
        }
        if (required.has_value()) {
          auto merged = required->MergeBackward(**translated);
          if (!merged.has_value()) {
            return merged.error();
          }
          required = std::move(*merged);
        } else {
          required = std::move(**translated);
        }
      }

      if (required.has_value()) {
        if (backwardConstraints[inEdgeId].has_value()) {
          auto merged = backwardConstraints[inEdgeId]->MergeBackward(*required);
          if (!merged.has_value()) {
            return merged.error();
          }
          backwardConstraints[inEdgeId] = std::move(*merged);
        } else {
          backwardConstraints[inEdgeId] = std::move(*required);
        }
      }
    }
  }

  // Validate consensus on every edge before committing.
  std::vector<std::optional<ConstraintBox>> resolvedConstraints(edges.size());
  for (const auto& edge : edges) {
    std::optional<ConstraintBox> resolved = forwardConstraints[edge.Id];
    if (backwardConstraints[edge.Id].has_value()) {
      if (resolved.has_value()) {
        auto merged = resolved->MergeBackward(*backwardConstraints[edge.Id]);
        if (!merged.has_value()) {
          return merged.error();
        }
        resolved = std::move(*merged);
      } else {
        resolved = backwardConstraints[edge.Id];
      }
    }
    if (resolved.has_value()) {
      if (auto err = resolved->IsSatisfiable(); err) {
        BOOST_LOG_TRIVIAL(error) << std::format("{} constraint unsatisfiable on edge -> {}: {}", _Name,
                                                edge.Info.Target->GetName(), err.message());
        return err;
      }
    }
    resolvedConstraints[edge.Id] = std::move(resolved);
  }

  // Commit resolved constraints to nodes and root EndpointNodes (bump headroom only).
  for (const auto& edge : edges) {
    const auto& resolved = resolvedConstraints[edge.Id];
    if (!resolved.has_value()) {
      continue;
    }
    if (edge.FromNode) {
      if (auto err = edge.FromNode->OnResolvedOutputConstraint(edge.Info, *resolved); err) {
        return err;
      }
    }
    if (auto err = edge.Info.Target->OnResolvedInputConstraint(*resolved); err) {
      return err;
    }
  }

  for (const auto& [epRef, edgeId] : rootEdges) {
    const auto& resolved = resolvedConstraints[edgeId];
    if (!resolved.has_value()) {
      continue;
    }
    if (const auto* pktConstraint = resolved->TryGet<Packet>(); pktConstraint != nullptr) {
      epRef.get().BumpReadHeadroom(pktConstraint->RequiredHeadroom);
    } else if (const auto* batchConstraint = resolved->TryGet<std::span<Packet>>(); batchConstraint != nullptr) {
      epRef.get().BumpReadHeadroom(batchConstraint->PerPacket.RequiredHeadroom);
      if (batchConstraint->MaxBatchSize > 0) {
        epRef.get().SetEffectiveReadBatchSize(batchConstraint->MaxBatchSize);
      }
    }
  }

  return ErrorCode{};
}

auto PipelineGraph::GetSnapshot() const -> Interface::GraphSnapshot {
  Interface::GraphSnapshot snapshot;
  std::set<std::pair<std::string, std::string>> seenEdges;
  auto addEdge = [&](std::string from, std::string to) {
    if (seenEdges.emplace(from, to).second) {
      snapshot.Edges.push_back({.From = std::move(from), .To = std::move(to)});
    }
  };

  std::vector<std::shared_ptr<PipelineNodeBase>> queue;
  std::set<std::weak_ptr<PipelineNodeBase>, std::owner_less<std::weak_ptr<PipelineNodeBase>>> visited;

  snapshot.Workers.reserve(_Workers.size());
  for (const auto& entry : _Workers) {
    snapshot.Workers.push_back(entry.Worker->GetWorkerName());
    if (auto epNode = std::dynamic_pointer_cast<EndpointNode>(entry.Worker); epNode) {
      std::shared_ptr<PipelineNodeBase> targetBase;
      if (auto batchTarget = epNode->GetBatchReadTarget(); batchTarget) {
        targetBase = std::dynamic_pointer_cast<PipelineNodeBase>(batchTarget);
      } else if (auto readTarget = epNode->GetReadTarget(); readTarget) {
        targetBase = std::dynamic_pointer_cast<PipelineNodeBase>(readTarget);
      }
      if (targetBase) {
        addEdge(epNode->GetName(), targetBase->GetName());
        if (visited.insert(targetBase).second) {
          queue.push_back(std::move(targetBase));
        }
      }
    } else if (auto pipeNode = std::dynamic_pointer_cast<PipelineNodeBase>(entry.Worker); pipeNode) {
      if (visited.insert(pipeNode).second) {
        queue.push_back(std::move(pipeNode));
      }
    }
  }

  for (std::size_t idx = 0; idx < queue.size(); ++idx) {
    const auto& node = queue[idx];
    auto fromName = node->GetName();
    for (auto& nextEdge : node->GetDownstreamEdges()) {
      if (!nextEdge.Target) {
        continue;
      }
      addEdge(fromName, nextEdge.Target->GetName());
      if (visited.insert(nextEdge.Target).second) {
        queue.push_back(std::move(nextEdge.Target));
      }
    }
  }
  return snapshot;
}

} // namespace gh
