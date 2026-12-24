#pragma once

#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "Endpoint.hpp"
#include "EndpointNode.hpp"
#include "ErrorCode.hpp"
#include "Fiber.hpp"
#include "PipelineNode.hpp"
#include "RpcServiceBase.hpp"

namespace gh {

struct GraphEdgeSnapshot {
  std::string From;
  std::string To;
};

struct GraphSnapshot {
  std::vector<std::string> Workers;
  std::vector<GraphEdgeSnapshot> Edges;
};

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

  // Topology edge management with O(V + E) DFS cycle detection.
  auto AddEdge(const std::shared_ptr<PipelineNode>& src, const std::shared_ptr<PipelineNode>& dst) -> ErrorCode;
  void RemoveEdge(const std::shared_ptr<PipelineNode>& src, const std::shared_ptr<PipelineNode>& dst);

  // Control-plane worker & endpoint lifecycle (safe to call from any fiber while running).
  auto AttachEndpoint(std::shared_ptr<EndpointNode> epNode, std::shared_ptr<PipelineNode> readTarget)
      -> Omni::Fiber::Coroutine<ErrorCode>;
  auto DetachEndpoint(std::shared_ptr<EndpointNode> epNode) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto ReplaceEndpoint(std::shared_ptr<EndpointNode> epNode, std::shared_ptr<Endpoint> newEndpoint)
      -> Omni::Fiber::Coroutine<ErrorCode>;

  // Executes a control-plane task on PipelineGraph's own worker fiber (useful for
  // starting/stopping ServiceBase-owned endpoints migrated from arbitrary caller fibers).
  auto RunOnControlFiber(std::function<Omni::Fiber::Coroutine<ErrorCode>()> task) -> Omni::Fiber::Coroutine<ErrorCode>;

  auto AttachWorker(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto DetachWorker(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode>;

  [[nodiscard]] auto GetSnapshot() const -> GraphSnapshot;

protected:
  auto DoStart() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto DoGracefulStop() -> Omni::Fiber::Coroutine<ErrorCode> override;

private:
  using WeakNode = std::weak_ptr<PipelineNode>;
  using WeakNodeSet = std::set<WeakNode, std::owner_less<WeakNode>>;

  struct WorkerEntry {
    std::shared_ptr<GraphWorkerNode> Worker;
    std::shared_ptr<Omni::Fiber::Fiber> Fiber;
    std::unique_ptr<Cancel> Stop;
  };

  [[nodiscard]] auto CanReach(const WeakNode& start, const WeakNode& target) const -> bool;
  auto SpawnWorkerOnControlFiber(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode>;
  auto StopWorkerOnControlFiber(std::shared_ptr<GraphWorkerNode> worker) -> Omni::Fiber::Coroutine<ErrorCode>;

  std::string _Name;
  std::map<std::shared_ptr<GraphWorkerNode>, WorkerEntry> _Workers;
  std::map<WeakNode, WeakNodeSet, std::owner_less<WeakNode>> _Edges;
};

} // namespace gh
