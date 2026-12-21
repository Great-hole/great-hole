#include "RpcServiceBase.hpp"

#include <cassert>

#include "Coroutine.hpp"
#include "ErrorCode.hpp"
#include "RemoteCall.hpp"
#include "Select.hpp"
#include "SelectPair.hpp"
#include "ServiceBase.hpp"

namespace gh {

RpcServiceBase::~RpcServiceBase() { assert(!_Rpc.has_value() && "RpcServiceBase destroyed while still running"); }

auto RpcServiceBase::Start() -> Omni::Fiber::Coroutine<ErrorCode> {
  assert(!_Rpc.has_value());
  _Rpc.emplace();
  auto err = co_await ServiceBase::Start();
  if (err) {
    CloseRpc();
    _Rpc.reset();
  }
  co_return err;
}

auto RpcServiceBase::Stop() -> Omni::Fiber::Coroutine<ErrorCode> {
  CloseRpc();
  auto err = co_await ServiceBase::Stop();
  _Rpc.reset();
  co_return err;
}

auto RpcServiceBase::DoWork() -> Omni::Fiber::Coroutine<void> {
  bool stopped = false;
  while (!stopped) {
    auto [stopResult, rpcResult] = co_await Omni::Fiber::Select(
        Omni::Fiber::SelectPair(_Service.value()._Stop.GetFiberCancelEvent(), [] -> void {}),
        Omni::Fiber::SelectPair(_Rpc.value().GetServiceAwaitor(), Omni::Fiber::RemoteCall::HandleRequest));
    if (stopResult.has_value() || (rpcResult.has_value() && !rpcResult.value())) {
      stopped = true;
    }
  }
}

void RpcServiceBase::CloseRpc() {
  if (_Rpc.has_value()) {
    _Rpc->DiscardAndClose();
  }
}

} // namespace gh
