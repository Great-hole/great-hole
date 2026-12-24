#include "PipelineGraph.hpp"

#include <format>
#include <set>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/log/trivial.hpp>

#include "GetCurrentOmniFiber.hpp"

namespace gh {

namespace {

auto SameOwner(const std::weak_ptr<PipelineNode>& lhs, const std::weak_ptr<PipelineNode>& rhs) -> bool {
  return !lhs.owner_before(rhs) && !rhs.owner_before(lhs);
}

} // namespace

PipelineGraph::PipelineGraph(std::string name) : _Name(std::move(name)) {}

auto PipelineGraph::CanReach(const WeakNode& start, const WeakNode& target) const -> bool {
  if (start.expired() || target.expired()) {
    return false;
  }
  if (SameOwner(start, target)) {
    return true;
  }

  std::vector<WeakNode> stack;
  WeakNodeSet visited;
  stack.push_back(start);

  while (!stack.empty()) {
    auto current = std::move(stack.back());
    stack.pop_back();
    if (!visited.insert(current).second) {
      continue;
    }

    auto iter = _Edges.find(current);
    if (iter == _Edges.end()) {
      continue;
    }
    for (const auto& dst : iter->second) {
      if (dst.expired()) {
        continue;
      }
      if (SameOwner(dst, target)) {
        return true;
      }
      stack.push_back(dst);
    }
  }
  return false;
}

auto PipelineGraph::AddEdge(const std::shared_ptr<PipelineNode>& src, const std::shared_ptr<PipelineNode>& dst)
    -> ErrorCode {
  if (!src || !dst) {
    return std::make_error_code(std::errc::invalid_argument);
  }
  if (CanReach(dst, src)) {
    BOOST_LOG_TRIVIAL(error) << std::format("{}: Rejecting edge {} -> {} (would create cycle)", _Name, src->GetName(),
                                            dst->GetName());
    return std::make_error_code(std::errc::invalid_argument);
  }
  _Edges[src].insert(dst);
  return ErrorCode{};
}

void PipelineGraph::RemoveEdge(const std::shared_ptr<PipelineNode>& src, const std::shared_ptr<PipelineNode>& dst) {
  if (auto iter = _Edges.find(src); iter != _Edges.end()) {
    iter->second.erase(dst);
    if (iter->second.empty()) {
      _Edges.erase(iter);
    }
  }
}

auto PipelineGraph::DoStart() -> Omni::Fiber::Coroutine<ErrorCode> {
  BOOST_LOG_TRIVIAL(info) << std::format("{} started", _Name);
  co_return ErrorCode{};
}

auto PipelineGraph::DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> {
  BOOST_LOG_TRIVIAL(info) << std::format("{} stopping ({} active workers)", _Name, _Workers.size());

  auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
  for (auto& [worker, entry] : _Workers) {
    entry.Stop->Trigger();
  }
  for (auto& [worker, entry] : _Workers) {
    if (entry.Fiber) {
      co_await current.Join(entry.Fiber);
      entry.Fiber.reset();
    }
  }
  _Workers.clear();
  _Edges.clear();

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
  auto [iter, inserted] =
      _Workers.emplace(worker, WorkerEntry{.Worker = worker, .Fiber = nullptr, .Stop = std::move(stopPtr)});
  auto& entry = iter->second;

  entry.Fiber = current.Spawn(worker->GetWorkerName(), [worker, rawStop]() -> Omni::Fiber::Coroutine<void> {
    co_await worker->RunWorker(*rawStop);
  });
  co_return ErrorCode{};
}

auto PipelineGraph::StopWorkerOnControlFiber(std::shared_ptr<GraphWorkerNode> worker)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  auto iter = _Workers.find(worker);
  if (iter == _Workers.end()) {
    co_return ErrorCode{};
  }

  auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
  auto stop = std::move(iter->second.Stop);
  auto fiber = std::move(iter->second.Fiber);
  _Workers.erase(iter);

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
  auto res = co_await RunInService(
      [this, worker = std::move(worker)]() -> Omni::Fiber::Coroutine<ErrorCode> {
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
  auto res = co_await RunInService(
      [this, worker = std::move(worker)]() -> Omni::Fiber::Coroutine<ErrorCode> {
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
  auto res = co_await RunInService([task = std::move(task)]() -> Omni::Fiber::Coroutine<ErrorCode> {
    co_return co_await task();
  });
  if (!res.has_value()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }
  co_return res.value();
}

auto PipelineGraph::GetSnapshot() const -> GraphSnapshot {
  GraphSnapshot snapshot;
  snapshot.Workers.reserve(_Workers.size());
  for (const auto& [worker, entry] : _Workers) {
    snapshot.Workers.push_back(worker->GetWorkerName());
  }
  for (const auto& [srcWeak, dstSet] : _Edges) {
    auto src = srcWeak.lock();
    if (!src) {
      continue;
    }
    for (const auto& dstWeak : dstSet) {
      if (auto dst = dstWeak.lock()) {
        snapshot.Edges.push_back({.From = src->GetName(), .To = dst->GetName()});
      }
    }
  }
  return snapshot;
}

} // namespace gh
