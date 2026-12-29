#include "FecNodes.hpp"

#include <memory>
#include <string>
#include <utility>

#include "AdaptiveOverhead.hpp"
#include "RsDecoder.hpp"
#include "RsEncoder.hpp"

namespace gh {

auto MakeFecEncodeNode(std::string name, gsl::not_null<std::shared_ptr<FecSession>> session,
                       boost::asio::any_io_executor executor, std::shared_ptr<PipelineSink<Packet>> output)
    -> std::shared_ptr<PacketOperatorNode> {
  const auto& cfg = session->GetConfig();
  auto overheadCtrl =
      AdaptiveOverhead::Create(cfg.Algo, cfg.Overhead, cfg.MaxOverhead, cfg.SafetyMargin, cfg.LossAlpha);
  auto op = std::make_shared<RsEncoder>(session, std::move(overheadCtrl));
  auto node = std::make_shared<PacketOperatorNode>(std::move(name), std::move(op), std::move(executor),
                                                   std::move(output));
  session->SetEncoderNode(node);
  return node;
}

auto MakeFecDecodeNode(std::string name, gsl::not_null<std::shared_ptr<FecSession>> session,
                       boost::asio::any_io_executor executor, std::shared_ptr<PipelineSink<Packet>> output)
    -> std::shared_ptr<PacketOperatorNode> {
  auto op = std::make_shared<RsDecoder>(std::move(session));
  return std::make_shared<PacketOperatorNode>(std::move(name), std::move(op), std::move(executor), std::move(output));
}

} // namespace gh
