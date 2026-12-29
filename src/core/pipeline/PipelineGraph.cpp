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
    if (entry.Worker) {
      entry.Worker->OnDetached();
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
  if (!worker) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  auto res = co_await RunInService([this, worker = std::move(worker)]() -> Omni::Fiber::Coroutine<ErrorCode> {
    if (auto pipeNode = std::dynamic_pointer_cast<PipelineNodeBase>(worker); pipeNode) {
      if (auto errConstraint = ResolveConstraintsFor(pipeNode); errConstraint) {
        co_return errConstraint;
      }
    }
    co_return co_await SpawnWorkerOnControlFiber(worker);
  });
  if (!res.has_value()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return res.value();
}

auto PipelineGraph::DetachWorker(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!worker) {
    co_return ErrorCode{};
  }
  if (_State != State::kRunning) {
    worker->OnDetached();
    co_return ErrorCode{};
  }
  auto res = co_await RunInService([this, worker]() -> Omni::Fiber::Coroutine<ErrorCode> {
    auto err = co_await StopWorkerOnControlFiber(worker);
    worker->OnDetached();
    co_return err;
  });
  if (!res.has_value()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return res.value();
}

auto PipelineGraph::RestartWorker(std::shared_ptr<GraphWorkerNode> worker, std::function<void()> onStopped)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (_State != State::kRunning) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  if (!worker) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  auto res = co_await RunInService([this, worker = std::move(worker),
                                    onStopped = std::move(onStopped)]() -> Omni::Fiber::Coroutine<ErrorCode> {
    co_await StopWorkerOnControlFiber(worker);
    if (onStopped) {
      onStopped();
    }
    if (auto pipeNode = std::dynamic_pointer_cast<PipelineNodeBase>(worker); pipeNode) {
      if (auto errConstraint = ResolveConstraintsFor(pipeNode); errConstraint) {
        co_return errConstraint;
      }
    }
    co_return co_await SpawnWorkerOnControlFiber(worker);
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

auto PipelineGraph::ResolveConstraints() -> ErrorCode { return ResolveConstraintsFor(); }

auto PipelineGraph::ResolveConstraintsFor(const std::shared_ptr<PipelineNodeBase>& pendingWorkerNode) -> ErrorCode {
  struct EdgeRecord {
    std::size_t Id = 0;
    std::shared_ptr<PipelineNodeBase> FromNode;
    PipelineEdgeInfo Info;
  };

  std::vector<EdgeRecord> edges;
  std::vector<std::shared_ptr<PipelineNodeBase>> nodes;
  std::map<std::shared_ptr<PipelineNodeBase>, std::size_t> nodeIndex;
  std::map<std::size_t, std::vector<std::size_t>> incoming;
  std::map<std::size_t, std::vector<std::size_t>> outgoing;

  auto registerNode = [&](const std::shared_ptr<PipelineNodeBase>& node) -> std::size_t {
    if (auto iter = nodeIndex.find(node); iter != nodeIndex.end()) {
      return iter->second;
    }
    auto idx = nodes.size();
    nodes.push_back(node);
    nodeIndex.emplace(node, idx);
    return idx;
  };

  for (const auto& entry : _Workers) {
    if (auto pipeNode = std::dynamic_pointer_cast<PipelineNodeBase>(entry.Worker); pipeNode) {
      registerNode(pipeNode);
    }
  }
  if (pendingWorkerNode) {
    registerNode(pendingWorkerNode);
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
    inDegree[idx] = incoming[idx].size();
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

  // Commit resolved constraints to nodes.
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
    if (auto pipeNode = std::dynamic_pointer_cast<PipelineNodeBase>(entry.Worker); pipeNode) {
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
