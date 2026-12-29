#pragma once

#include <functional>
#include <memory>
#include <set>
#include <span>
#include <string>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointNode.hpp"
#include "ErrorCode.hpp"
#include "Fiber.hpp"
#include "InterfaceCommonTypes.hpp"
#include "PipelineNode.hpp"
#include "RpcServiceBase.hpp"

namespace gh {

// Control-plane owner for directed DAG pipeline topologies.
// All worker fibers are spawned and joined exclusively on PipelineGraph's own worker fiber,
// satisfying OmniFiber's strict structured-concurrency invariants.
class PipelineGraph final : public RpcServiceBase, public std::enable_shared_from_this<PipelineGraph> {
public:
  explicit PipelineGraph(std::string name = "PipelineGraph");
  ~PipelineGraph() override = default;

  PipelineGraph(const PipelineGraph&) = delete;
  auto operator=(const PipelineGraph&) -> PipelineGraph& = delete;
  PipelineGraph(PipelineGraph&&) = delete;
  auto operator=(PipelineGraph&&) -> PipelineGraph& = delete;

  [[nodiscard]] auto GetName() const -> std::string override { return _Name; }

  // Control-plane worker & endpoint lifecycle (safe to call from any fiber while running).
  auto AttachEndpoint(std::shared_ptr<EndpointNode> epNode, std::shared_ptr<PipelineSink<Packet>> readTarget)
      -> Omni::Fiber::Coroutine<ErrorCode>;
  auto AttachEndpoint(std::shared_ptr<EndpointNode> epNode,
                      std::shared_ptr<PipelineSink<std::span<Packet>>> batchReadTarget)
      -> Omni::Fiber::Coroutine<ErrorCode>;
  auto DetachEndpoint(std::shared_ptr<EndpointNode> epNode) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto ReplaceEndpoint(std::shared_ptr<EndpointNode> epNode, std::shared_ptr<Endpoint> newEndpoint)
      -> Omni::Fiber::Coroutine<ErrorCode>;

  // Executes a control-plane task on PipelineGraph's own worker fiber (useful for
  // starting/stopping ServiceBase-owned endpoints migrated from arbitrary caller fibers).
  auto RunOnControlFiber(std::function<Omni::Fiber::Coroutine<ErrorCode>()> task) -> Omni::Fiber::Coroutine<ErrorCode>;

  auto AttachWorker(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto DetachWorker(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode>;
  [[nodiscard]] auto HasWorker(const std::shared_ptr<GraphWorkerNode>& worker) const -> bool;

  // Runs forward + backward constraint propagation over the active DAG, checks
  // satisfiability, rejects cycles, and bumps EndpointNode read headroom as needed.
  auto ResolveConstraints() -> ErrorCode;

  [[nodiscard]] auto GetSnapshot() const -> Interface::GraphSnapshot;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  struct WorkerEntry {
    std::shared_ptr<GraphWorkerNode> Worker;
    std::shared_ptr<Omni::Fiber::Fiber> Fiber;
    std::unique_ptr<Cancel> Stop;
  };

  struct WorkerEntryLess {
    using is_transparent = void;

    auto operator()(const WorkerEntry& lhs, const WorkerEntry& rhs) const -> bool { return lhs.Worker < rhs.Worker; }
    auto operator()(const WorkerEntry& lhs, const std::shared_ptr<GraphWorkerNode>& rhs) const -> bool {
      return lhs.Worker < rhs;
    }
    auto operator()(const std::shared_ptr<GraphWorkerNode>& lhs, const WorkerEntry& rhs) const -> bool {
      return lhs < rhs.Worker;
    }
  };

  auto ResolveConstraintsFor(const std::optional<std::reference_wrapper<EndpointNode>>& pendingRoot) -> ErrorCode;
  auto SpawnWorkerOnControlFiber(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto StopWorkerOnControlFiber(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode>;

  std::string _Name;
  std::set<WorkerEntry, WorkerEntryLess> _Workers;
};

} // namespace gh
