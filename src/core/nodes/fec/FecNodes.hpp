#pragma once

#include <memory>
#include <string>

#include <boost/asio/any_io_executor.hpp>
#include <gsl/pointers>

#include "FecSession.hpp"
#include "Packet.hpp"
#include "PacketOperatorNode.hpp"
#include "PipelineNode.hpp"

namespace gh {

// Factory helpers creating PacketOperatorNode instances backed directly by RsCodec.
// MakeFecEncodeNode wires FecSession's encoder wake callback so cross-direction
// decoder events (PING echo / loss notifications) wake the encoder worker immediately.
[[nodiscard]] auto MakeFecEncodeNode(std::string name, gsl::not_null<std::shared_ptr<FecSession>> session,
                                     boost::asio::any_io_executor executor,
                                     std::shared_ptr<PipelineSink<Packet>> output = nullptr)
    -> std::shared_ptr<PacketOperatorNode>;

[[nodiscard]] auto MakeFecDecodeNode(std::string name, gsl::not_null<std::shared_ptr<FecSession>> session,
                                     boost::asio::any_io_executor executor,
                                     std::shared_ptr<PipelineSink<Packet>> output = nullptr)
    -> std::shared_ptr<PacketOperatorNode>;

} // namespace gh
