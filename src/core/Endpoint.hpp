#pragma once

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
};

class EndpointOutput {
public:
  virtual ~EndpointOutput() = 0;
  [[nodiscard]] virtual auto GetRequiredHeadroom() const -> std::size_t { return 0; }
  virtual auto Write(Packet&, Cancel&) -> Omni::Fiber::Coroutine<ErrorCode> = 0;
};

class Endpoint : public EndpointMixin, public EndpointInput, public EndpointOutput {
public:
  ~Endpoint() override = default;
};

} // namespace gh
