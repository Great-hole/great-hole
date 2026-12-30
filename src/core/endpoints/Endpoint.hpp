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
  // Minimum front headroom inherently guaranteed on every Packet returned by Read()
  // even with zero extra buffer reservation (e.g., bytes freed by stripping a mux header).
  [[nodiscard]] virtual auto GetProvidedHeadroom() const -> std::size_t { return 0; }
  // Request that every Packet returned by Read() has at least `headroom` bytes of FrontSpace().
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
