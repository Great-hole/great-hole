#include <csignal>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <system_error>
#include <thread>

#include <boost/asio.hpp>
#include <boost/log/core/core.hpp>
#include <boost/program_options.hpp>
#include <lua.hpp>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "GetCurrentOmniFiber.hpp"
#include "LuaEngine.hpp"
#include "MultiQueueWorker.hpp"
#include "StackTrace.hpp"

namespace po = boost::program_options;
namespace fs = std::filesystem;

using namespace gh;

auto main(int ac, char** av) -> int {
  uint32_t requestedWorkers = 1;
  po::options_description desc("Options");
  desc.add_options()("help", "print this message")(
      "workers,w", po::value<uint32_t>(&requestedWorkers)->default_value(1U),
      "number of share-nothing multi-queue worker threads (0 = hardware_concurrency)")(
      "startlua", po::value<std::string>(), "the lua script run at start");

  po::positional_options_description pd;
  pd.add("startlua", 1);

  po::variables_map vm;
  try {
    po::store(po::command_line_parser(ac, av).options(desc).positional(pd).run(), vm);
    po::notify(vm);
  } catch (const po::error& ex) {
    std::cout << ex.what() << std::endl;
    return 1;
  }

  if (vm.count("help") != 0U || vm.count("startlua") == 0U) {
    std::cout << "Usage: " << av[0] << " [--workers N] startlua" << std::endl;
    std::cout << std::endl;
    std::cout << desc << std::endl;
    return 1;
  }

  const auto start = vm["startlua"].as<std::string>();
  try {
    if (!fs::exists(start) || !fs::is_regular_file(start)) {
      std::cout << "can't load startlua: " << start << std::endl;
      return 1;
    }
  } catch (const fs::filesystem_error& ex) {
    std::cout << ex.what() << std::endl;
    return 1;
  }

  const uint32_t workerCount = ResolveMultiQueueWorkerCount(requestedWorkers);
  if (workerCount == 1U) {
    boost::asio::io_context io;
    Omni::Fiber::AsioExecutor executor(io.get_executor());
    Omni::Fiber::Manager manager(executor);

    (void)manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
      Cancel stopApplication;
      Cancel stopSignals;

      auto& current = co_await Omni::Fiber::GetCurrentOmniFiber();
      auto fiberLua = current.Spawn("LuaEngine", [&io, &stopApplication, &start]() -> Omni::Fiber::Coroutine<void> {
        {
          LuaEngine engine(io.get_executor(), stopApplication, 1U, 1U);
          co_await engine.DoFile(start);
        }
        auto& fiber = co_await Omni::Fiber::GetCurrentOmniFiber();
        co_await fiber.WaitAll();
      });

      auto fiberSignal = current.Spawn("signals", [&]() -> Omni::Fiber::Coroutine<void> {
        boost::asio::signal_set signals(io.get_executor(), SIGINT, SIGTERM, SIGUSR2);
        while (!stopSignals.IsTriggered()) {
          auto [err, signalNumber] = co_await signals.async_wait(stopSignals.AsioSlot()());
          if (!err) {
            switch (signalNumber) {
            case SIGINT:
            case SIGTERM:
              stopApplication.Trigger();
              break;
#ifndef NDEBUG
            case SIGUSR2:
              co_await Omni::Fiber::StackTraceAllFibers();
              break;
#endif
            default:
              break;
            }
          } else if (err == boost::asio::error::operation_aborted) {
            continue;
          } else {
            throw std::system_error(err, "error on waiting signal");
          }
        }
        signals.clear();
      });

      co_await current.Join(fiberLua);
      stopSignals.Trigger();
      co_await current.Join(fiberSignal);
      co_return;
    });

    io.run();
    boost::log::core::get()->remove_all_sinks();
    return 0;
  }

  MultiQueueRunner runner(workerCount);
  boost::asio::io_context signalIo(1);
  boost::asio::signal_set signals(signalIo, SIGINT, SIGTERM);
  signals.async_wait([&runner](const boost::system::error_code& errCode, int /*sig*/) {
    if (!errCode) {
      runner.RequestStopAll();
    }
  });
  std::thread signalThread([&signalIo]() { signalIo.run(); });

  int exitCode = 0;
  try {
    runner.Run([&start](MultiQueueWorkerContext ctx) -> Omni::Fiber::Coroutine<void> {
      {
        LuaEngine engine(ctx.Executor, ctx.StopApplication, ctx.WorkerId, ctx.WorkerCount);
        co_await engine.DoFile(start);
      }
      auto& fiber = co_await Omni::Fiber::GetCurrentOmniFiber();
      co_await fiber.WaitAll();
    });
  } catch (const std::exception& ex) {
    std::cerr << "MultiQueue worker error: " << ex.what() << std::endl;
    exitCode = 1;
  }

  boost::system::error_code ignoreEc;
  signals.cancel(ignoreEc);
  signalIo.stop();
  if (signalThread.joinable()) {
    signalThread.join();
  }
  boost::log::core::get()->remove_all_sinks();
  return exitCode;
}
