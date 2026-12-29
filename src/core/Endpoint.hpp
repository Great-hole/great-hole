#pragma once

#include <cstddef>
#include <span>

#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "Packet.hpp"
#include "PipelineUsageCounter.hpp"
#include "ServiceBase.hpp"

namespace gh {

class EndpointMixin : public ServiceBase {
public:
  auto GetPipelineUsageCounter() -> PipelineUsageCounter& { return _PipelineUsageCounter; }

protected:
  PipelineUsageCounter _PipelineUsageCounter;
};

class EndpointInput {
public:
  virtual ~EndpointInput() = 0;
  virtual void SetReadHeadroom(std::size_t /*headroom*/) {}
  virtual auto Read(Packet&, Cancel&) -> Omni::Fiber::Coroutine<ErrorCode> = 0;
  virtual auto ReadBatch(std::span<Packet> packets, std::size_t& packetsRead, Cancel& cancel)
      -> Omni::Fiber::Coroutine<ErrorCode> {
    packetsRead = 0;
    if (packets.empty()) {
      co_return ErrorCode{};
    }
    auto err = co_await Read(packets[0], cancel);
    if (!err) {
      packetsRead = 1;
    }
    co_return err;
  }
};

class EndpointOutput {
public:
  virtual ~EndpointOutput() = 0;
  [[nodiscard]] virtual auto GetRequiredHeadroom() const -> std::size_t { return 0; }
  virtual auto Write(Packet&, Cancel&) -> Omni::Fiber::Coroutine<ErrorCode> = 0;
  virtual auto WriteBatch(std::span<Packet> packets, std::size_t& packetsWritten, Cancel& cancel)
      -> Omni::Fiber::Coroutine<ErrorCode> {
    packetsWritten = 0;
    for (auto& packet : packets) {
      auto err = co_await Write(packet, cancel);
      if (err) {
        co_return err;
      }
      ++packetsWritten;
    }
    co_return ErrorCode{};
  }
};

class Endpoint : public EndpointMixin, public EndpointInput, public EndpointOutput {
public:
  ~Endpoint() override = default;
};

} // namespace gh
