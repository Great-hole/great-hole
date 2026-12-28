#include "VpnRoutingNode.hpp"

#include <cassert>
#include <utility>
#include <variant>

#include <boost/log/trivial.hpp>

#include "Utils/Overload.hpp"
#include "VpnClient.hpp"

namespace gh {

VpnOutboundNode::VpnOutboundNode(std::string name, ConnectionTracker& tracker, RoutingMode& routingMode,
                                 const std::set<std::shared_ptr<VpnClientSession>, std::owner_less<>>& sessions)
    : _Name(std::move(name)), _ConnectionTracker(tracker), _RoutingMode(routingMode), _Sessions(sessions) {}

auto VpnOutboundNode::GetDownstreamEdges() const -> std::vector<PipelineEdgeInfo> {
  std::vector<PipelineEdgeInfo> result;
  result.reserve(_LocalBranches.size() + _Sessions.size());
  for (const auto& [weakEp, sink] : _LocalBranches) {
    if (auto edge = MakePipelineEdge(sink); edge.has_value()) {
      result.push_back(std::move(*edge));
    }
  }
  for (const auto& session : _Sessions) {
    if (session && session->State.IsState<VpnClientSession::State::kRunning>()) {
      if (auto sink = session->State.GetData<VpnClientSession::State::kRunning>().OutboundSink; sink) {
        if (auto edge = MakePipelineEdge(sink); edge.has_value()) {
          result.push_back(std::move(*edge));
        }
      }
    }
  }
  return result;
}

void VpnOutboundNode::RegisterLocalBranch(const std::weak_ptr<DnsPacketEndpoint>& endpoint,
                                          std::shared_ptr<PipelineSink<Packet>> sink) {
  _LocalBranches.insert_or_assign(endpoint, std::move(sink));
}

void VpnOutboundNode::UnregisterLocalBranch(const std::weak_ptr<DnsPacketEndpoint>& endpoint) {
  _LocalBranches.erase(endpoint);
}

void VpnOutboundNode::ClearLocalBranches() { _LocalBranches.clear(); }

auto VpnOutboundNode::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  if (packet.HasMark()) {
    co_return co_await RouteByMark(packet, cancel, nullptr);
  }

  RoutingMode::OutputSelector outputSelector(_RoutingMode);
  auto route = _ConnectionTracker.LookupAndUpdate<ConnectionTracker::ConnectionDirectionOutput>(packet, outputSelector);
  if (!route) {
    BOOST_LOG_TRIVIAL(debug) << _Name << ": LookupAndUpdate failed: " << route.error().message() << ", dropping packet";
    co_return ErrorCode{};
  }
  co_return co_await RouteByMark(packet, cancel, route.value());
}

auto VpnOutboundNode::RouteByMark(Packet& packet, Cancel& cancel, const std::shared_ptr<ConnectionMark>& resolvedMark)
    -> Omni::Fiber::Coroutine<ErrorCode> {
  VpnClient::Mark* mark = nullptr;
  std::shared_ptr<VpnClient::Mark> resolvedCast;
  if (resolvedMark) {
    resolvedCast = std::dynamic_pointer_cast<VpnClient::Mark>(resolvedMark);
    mark = resolvedCast.get();
  } else {
    mark = dynamic_cast<VpnClient::Mark*>(&packet.GetMark());
  }
  if (mark == nullptr) {
    co_return ErrorCode{};
  }
  std::shared_ptr<PipelineSink<Packet>> target;

  // Snapshot the target sink synchronously without holding State.Action across co_await.
  std::visit(Overload{
                 [&](VpnClient::Mark::ToBeSelected) {
                   assert(false && "should not reach here");
                   std::unreachable();
                 },
                 [&](VpnClient::Mark::Bypass) {
                   assert(false && "should not reach here");
                   std::unreachable();
                 },
                 [&](VpnClient::Mark::Discard) { BOOST_LOG_TRIVIAL(debug) << _Name << ": Packet marked Discard"; },
                 [&](const VpnClient::Mark::RouteVia& via) {
                   if (auto session = via.Endpoint.lock()) {
                     if (session->State.IsState<VpnClientSession::State::kRunning>()) {
                       target = session->State.GetData<VpnClientSession::State::kRunning>().OutboundSink;
                     } else {
                       BOOST_LOG_TRIVIAL(info) << _Name << ": Session is not running, dropping packet";
                     }
                   } else {
                     BOOST_LOG_TRIVIAL(info) << _Name << ": Session is expired, dropping packet";
                   }
                 },
                 [&](const VpnClient::Mark::DnsForward& dnsForward) {
                   if (auto iter = _LocalBranches.find(dnsForward.Listener); iter != _LocalBranches.end()) {
                     target = iter->second;
                   } else {
                     BOOST_LOG_TRIVIAL(debug) << _Name << ": DnsForward listener is not attached, dropping packet";
                   }
                 },
             },
             mark->GetValue());

  if (!target) {
    co_return ErrorCode{};
  }
  auto err = co_await target->Push(packet, cancel);
  if (err) {
    if (err == Error(AppErrorCategory::kOperationAborted) && cancel.IsTriggered()) {
      co_return err;
    }
    auto targetBase = std::dynamic_pointer_cast<PipelineNodeBase>(target);
    BOOST_LOG_TRIVIAL(debug) << _Name << ": Target branch " << (targetBase ? targetBase->GetName() : "unknown")
                             << " push failed (isolated): " << err.message();
  }
  co_return ErrorCode{};
}

VpnInboundNode::VpnInboundNode(std::string name, ConnectionTracker& tracker, RoutingMode& routingMode,
                               std::weak_ptr<VpnClientSession> session, std::shared_ptr<PipelineSink<Packet>> next)
    : _Name(std::move(name)), _ConnectionTracker(tracker), _RoutingMode(routingMode), _Session(std::move(session)),
      _Next(std::move(next)) {}

auto VpnInboundNode::Push(Packet& packet, Cancel& cancel) -> Omni::Fiber::Coroutine<ErrorCode> {
  if (cancel.IsTriggered()) {
    co_return Error(AppErrorCategory::kOperationAborted);
  }

  RoutingMode::InputSelector inputSelector(_RoutingMode, _Session);
  auto res = _ConnectionTracker.LookupAndUpdate<ConnectionTracker::ConnectionDirectionInput>(packet, inputSelector);
  if (!res) {
    if (res.error() == Error(AppMinorErrorCategory::kPacketDropped)) {
      BOOST_LOG_TRIVIAL(debug) << _Name << ": Dropping unmatched input packet";
    } else {
      BOOST_LOG_TRIVIAL(warning) << _Name << ": LookupAndUpdate on input path failed: " << res.error().message();
    }
    co_return ErrorCode{};
  }

  auto mark = std::dynamic_pointer_cast<VpnClient::Mark>(res.value());
  if (mark && std::holds_alternative<VpnClient::Mark::Discard>(mark->GetValue())) {
    BOOST_LOG_TRIVIAL(debug) << _Name << ": Dropping discarded input packet";
    co_return ErrorCode{};
  }

  if (!_Next) {
    co_return ErrorCode{};
  }
  co_return co_await _Next->Push(packet, cancel);
}

} // namespace gh
