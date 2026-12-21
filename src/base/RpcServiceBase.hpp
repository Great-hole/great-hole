#pragma once

#include <expected>
#include <optional>
#include <type_traits>
#include <utility>

#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "RemoteCall.hpp"
#include "ServiceBase.hpp"

namespace gh {

class RpcServiceBase : public ServiceBase {
public:
  explicit RpcServiceBase() = default;
  ~RpcServiceBase() override;

  RpcServiceBase(const RpcServiceBase&) = delete;
  auto operator=(const RpcServiceBase&) -> RpcServiceBase& = delete;
  RpcServiceBase(RpcServiceBase&&) = delete;
  auto operator=(RpcServiceBase&&) -> RpcServiceBase& = delete;

  auto Start() -> Omni::Fiber::Coroutine<ErrorCode> override;
  auto Stop() -> Omni::Fiber::Coroutine<ErrorCode> override;

protected:
  auto DoWork() -> Omni::Fiber::Coroutine<void> override;

  template <typename Func>
  auto RunInService(Func&& func)
      -> Omni::Fiber::Coroutine<std::expected<typename std::invoke_result_t<Func>::CoroutineReturnType,
                                              Omni::Fiber::RemoteCall::CallFailed>> {
    if (!_Rpc.has_value()) {
      co_return std::unexpected{Omni::Fiber::RemoteCall::CallFailed{}};
    }
    co_return co_await _Rpc->Call(std::forward<Func>(func));
  }

  auto GetRpcAwaitor() -> decltype(auto) { return _Rpc.value().GetServiceAwaitor(); }

  void CloseRpc();

private:
  std::optional<Omni::Fiber::RemoteCall> _Rpc;
};

} // namespace gh
