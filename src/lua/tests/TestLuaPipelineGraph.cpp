#include <string_view>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include "Asio.hpp"
#include "Cancel.hpp"
#include "Coroutine.hpp"
#include "LuaEngine.hpp"
#include "Manager.hpp"

using namespace gh;

namespace {

void RunLuaTestScript(std::string_view script) {
  boost::asio::io_context io;
  Omni::Fiber::AsioExecutor executor(io.get_executor());
  Omni::Fiber::Manager manager(executor);

  bool finished = false;
  manager.SpawnRoot("root", [&]() -> Omni::Fiber::Coroutine<void> {
    Cancel stopApp;
    LuaEngine engine(io.get_executor(), stopApp);
    co_await engine.DoString(script, "test-script");
    finished = true;
    co_return;
  });

  io.restart();
  io.run();
  EXPECT_TRUE(finished);
}

} // namespace

TEST(LuaPipelineGraphTest, PcallCatchesAsyncAttachErrorAndConnectRollsBack) {
  RunLuaTestScript(R"lua(
    local u1 = hole.udp(0)
    local u2 = hole.udp(0)
    u1:start()
    u2:start()

    local c1 = u1:create_channel("127.0.0.1", 19001)
    local c2 = u2:create_channel("127.0.0.1", 19002)

    -- 1. Unstarted graph: pcall must catch async C++ exception from graph:attach
    local g_unstarted = hole.graph("unstarted")
    local n1 = hole.endpoint_node(c1, "n1")
    local ok, err = pcall(g_unstarted.attach, g_unstarted, n1, nil)
    assert(not ok, "expected attach on unstarted graph to fail")
    assert(type(err) == "string" and err:find("graph attach error", 1, true) ~= nil,
           "unexpected error message: " .. tostring(err))

    -- 2. graph:connect rollback when second attach fails asynchronously
    local g = hole.graph("rollback-test")
    g:start()
    local real_attach = g.attach
    local calls = 0
    local wrapper = {
      attach = function(self, node, target)
        calls = calls + 1
        if calls == 2 then
          -- Trigger an async failure on the second attach via unstarted graph
          return real_attach(g_unstarted, node, target)
        end
        return real_attach(g, node, target)
      end,
      detach = function(self, node)
        return g:detach(node)
      end,
    }
    local ok2, err2 = pcall(g.connect, wrapper, c1, c2, { name_a = "a", name_b = "b" })
    assert(not ok2, "expected connect to fail when second attach fails")
    assert(type(err2) == "string" and err2:find("graph attach error", 1, true) ~= nil,
           "unexpected rollback error: " .. tostring(err2))

    -- First attached worker ("a") must have been detached by rollback
    local snap = g:snapshot()
    assert(#snap.workers == 0, "expected 0 workers after connect rollback, got " .. tostring(#snap.workers))

    g:stop()
    u2:stop()
    u1:stop()
  )lua");
}

TEST(LuaPipelineGraphTest, ConnectConnectOneWaySnapshotAndStats) {
  RunLuaTestScript(R"lua(
    local u1 = hole.udp(0)
    local u2 = hole.udp(0)
    u1:start()
    u2:start()

    local c1 = u1:create_channel("127.0.0.1", 19003)
    local c2 = u2:create_channel("127.0.0.1", 19004)
    local xor_filter = hole.filter_xor("0123456789abcdef0123456789abcdef")

    assert(hole.is_endpoint(c1) == true)
    assert(hole.is_endpoint_node(c1) == false)

    local g = hole.graph("bridge")
    assert(g:name() == "bridge")
    g:start()

    local link = g:connect(c1, c2, {
      filter = xor_filter,
      name_a = "c1",
      name_b = "c2",
    })
    assert(hole.is_endpoint_node(link.a) == true)
    assert(hole.is_endpoint(link.a) == false)
    assert(link.a:name() == "c1")
    assert(link.b:name() == "c2")

    local snap = g:snapshot()
    assert(#snap.workers == 2, "expected 2 workers")
    assert(#snap.edges == 4, "expected 4 edges, got " .. tostring(#snap.edges))

    local stats = link.a:stats()
    assert(stats.forward_bytes == 0)
    assert(stats.backward_bytes == 0)
    assert(stats.forward_packets == 0)
    assert(stats.backward_packets == 0)

    link.detach()
    assert(#g:snapshot().workers == 0, "expected 0 workers after detach")

    -- connect_one_way with raw endpoint as dst
    local src_node = g:connect_one_way(c1, c2, {
      filter = xor_filter,
      name = "src",
      dst_name = "dst",
      filter_name = "f_out",
    })
    assert(src_node:name() == "src")
    local snap2 = g:snapshot()
    assert(#snap2.workers == 1)
    assert(#snap2.edges == 2)
    g:detach(src_node)

    -- connect_one_way with FanInNode as dst + FanOutNode with nil default arg
    local ep2 = hole.endpoint_node(c2, "ep2")
    local fan_in = hole.fan_in("fi", ep2)
    assert(fan_in:name() == "fi")
    fan_in:drain()

    local tee_nil = hole.fan_out("tee-nil", nil)
    assert(tee_nil:name() == "tee-nil")
    local port_id = tee_nil:add_target(fan_in, true)
    assert(type(port_id) == "number")
    tee_nil:remove_target(port_id)

    local src2 = g:connect_one_way(c1, fan_in, { name = "src2" })
    assert(#g:snapshot().workers == 1)
    g:detach(src2)

    g:stop()
    u2:stop()
    u1:stop()
  )lua");
}

TEST(LuaPipelineGraphTest, BadArgumentsRaiseLuaErrorsCleanly) {
  RunLuaTestScript(R"lua(
    local u = hole.udp(0)
    u:start()
    local c = u:create_channel("127.0.0.1", 19005)
    local ep = hole.endpoint_node(c, "ep")
    local g = hole.graph("err-test")
    local tee = hole.fan_out("tee")

    local cases = {
      function() hole.graph({}) end,
      function() hole.endpoint_node({}) end,
      function() hole.endpoint_node(c, {}) end,
      function() hole.filter_node("f", {}, ep) end,
      function() hole.filter_node("f", "bad", ep) end,
      function() hole.filter_node({}, nil, ep) end,
      function() hole.fan_in({}) end,
      function() hole.fan_out({}) end,
      function() tee:remove_target("not_an_int") end,
      function() hole.filter_xor("too-short") end,
      function() g:attach({}, nil) end,
    }

    for idx, fn in ipairs(cases) do
      local ok, err = pcall(fn)
      assert(not ok, "expected case #" .. tostring(idx) .. " to fail")
      assert(type(err) == "string" and #err > 0, "expected non-empty error string for case #" .. tostring(idx))
    end

    u:stop()
  )lua");
}

TEST(LuaPipelineGraphTest, TransportCipherValidationNilOptionalsAndConnectOneWayReverse) {
  RunLuaTestScript(R"lua(
    -- R1-9: non-string cipher must raise clean Lua error (no longjmp across C++ objects).
    local ok1, err1 = pcall(hole.fake_tcp, { local_ip = "2001:db8::1234:5678:9abc:def0", cipher = true })
    assert(not ok1 and type(err1) == "string", "expected fake_tcp cipher error")
    local ok2, err2 = pcall(hole.tcp_pool, { cipher = {} })
    assert(not ok2 and type(err2) == "string", "expected tcp_pool cipher error")

    -- H-10 & H-11: nil port and nil endpoint with ch_opts table.
    local pool = hole.tcp_pool(nil, { cipher = "none" })
    pool:start()
    local ch_psk = string.rep("A", 32)
    local pch = pool:create_channel(ch_psk, nil, { conns = 1 })
    assert(pch ~= nil)
    local ok3 = pcall(function() pool:create_channel(ch_psk, nil, "bad_opts") end)
    assert(not ok3, "expected invalid ch_opts to fail")
    pool:stop()

    local ftcp = hole.fake_tcp(nil, { local_ip = "198.51.100.1", local_port = 8455, cipher = "none" })
    ftcp:start()
    local fch = ftcp:create_channel(ch_psk, nil, { conns = 1 })
    assert(fch ~= nil)
    local ok4 = pcall(function() ftcp:create_channel(ch_psk, nil, 123, { conns = 1 }) end)
    assert(not ok4, "expected non-nil port with nil host to fail")
    ftcp:stop()

    -- H-9: connect_one_way forwards opts.reverse = true for asymmetric AEAD decrypt.
    local u1 = hole.udp(0)
    local u2 = hole.udp(0)
    u1:start()
    u2:start()
    local c1 = u1:create_channel("127.0.0.1", 19010)
    local c2 = u2:create_channel("127.0.0.1", 19011)
    local aead = hole.filter_chacha20_poly1305(string.rep("K", 32))
    local g = hole.graph("one-way-rev")
    g:start()
    g:connect_one_way(c1, c2, { filter = aead, reverse = true })
    local snap = g:snapshot()
    assert(#snap.edges >= 1)
    g:stop()
    u1:stop()
    u2:stop()
  )lua");
}
