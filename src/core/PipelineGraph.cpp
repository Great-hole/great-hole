#include "PipelineGraph.hpp"

#include <format>
#include <set>
#include <system_error>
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

auto PipelineGraph::AttachEndpoint(std::shared_ptr<EndpointNode> epNode, std::shared_ptr<PipelineNode> readTarget)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!epNode) {
    co_return std::make_error_code(std::errc::invalid_argument);
  }
  epNode->SetReadTarget(std::move(readTarget));
  co_return co_await AttachWorker(std::move(epNode));
}

auto PipelineGraph::DetachEndpoint(std::shared_ptr<EndpointNode> epNode) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (!epNode) {
    co_return ErrorCode{};
  }
  auto err = co_await DetachWorker(epNode);
  epNode->SetReadTarget(nullptr);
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
        co_await StopWorkerOnControlFiber(epNode);
        epNode->SwapEndpoint(newEndpoint);
        co_return co_await SpawnWorkerOnControlFiber(epNode);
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

auto PipelineGraph::GetSnapshot() const -> Interface::GraphSnapshot {
  Interface::GraphSnapshot snapshot;
  std::set<std::pair<std::string, std::string>> seenEdges;
  auto addEdge = [&](std::string from, std::string to) {
    if (seenEdges.emplace(from, to).second) {
      snapshot.Edges.push_back({.From = std::move(from), .To = std::move(to)});
    }
  };

  std::vector<std::shared_ptr<PipelineNode>> queue;
  std::set<std::weak_ptr<PipelineNode>, std::owner_less<std::weak_ptr<PipelineNode>>> visited;

  snapshot.Workers.reserve(_Workers.size());
  for (const auto& entry : _Workers) {
    snapshot.Workers.push_back(entry.Worker->GetWorkerName());
    if (auto epNode = std::dynamic_pointer_cast<EndpointNode>(entry.Worker); epNode) {
      if (auto readTarget = epNode->GetReadTarget(); readTarget) {
        addEdge(epNode->GetName(), readTarget->GetName());
        if (visited.insert(readTarget).second) {
          queue.push_back(std::move(readTarget));
        }
      }
    }
  }

  for (std::size_t idx = 0; idx < queue.size(); ++idx) {
    const auto& node = queue[idx];
    auto fromName = node->GetName();
    for (auto& next : node->GetDownstreamNodes()) {
      if (!next) {
        continue;
      }
      addEdge(fromName, next->GetName());
      if (visited.insert(next).second) {
        queue.push_back(std::move(next));
      }
    }
  }
  return snapshot;
}

} // namespace gh
