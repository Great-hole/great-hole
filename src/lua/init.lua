-- Internal lua scripts run before any user scripts

local function ensure_endpoint_node(ep_or_node, name)
  if hole.is_endpoint_node(ep_or_node) then
    return ep_or_node
  end
  return hole.endpoint_node(ep_or_node, name)
end

function hole.chain(filter, target, opts)
  opts = opts or {}
  if filter == nil then
    if hole.is_endpoint_node(target) then
      return target:sink()
    end
    return target
  end
  local name = opts.name or "filter"
  return hole.filter_node(name, filter, target, opts.reverse == true)
end

local graph_methods = hole._graph_methods
hole._graph_methods = nil

if graph_methods then
  function graph_methods:connect_one_way(src, dst, opts)
    opts = opts or {}
    local src_node = ensure_endpoint_node(src, opts.name)
    local dst_target = dst
    if hole.is_endpoint(dst) then
      dst_target = hole.endpoint_node(dst, opts.dst_name)
    end
    local target = hole.chain(opts.filter, dst_target, {
      name = opts.filter_name or (src_node:name() .. "->filter"),
      reverse = opts.reverse,
    })
    self:attach(src_node, target)
    return src_node
  end

  function graph_methods:connect(a, b, opts)
    opts = opts or {}
    local node_a = ensure_endpoint_node(a, opts.name_a)
    local node_b = ensure_endpoint_node(b, opts.name_b)

    local target_ab = hole.chain(opts.filter, node_b, {
      name = opts.filter_name_ab or (node_a:name() .. "->" .. node_b:name()),
    })
    local target_ba = hole.chain(opts.filter, node_a, {
      name = opts.filter_name_ba or (node_b:name() .. "->" .. node_a:name()),
      reverse = true,
    })

    self:attach(node_a, target_ab)
    local ok, err = pcall(self.attach, self, node_b, target_ba)
    if not ok then
      pcall(self.detach, self, node_a)
      error(err, 0)
    end

    local graph = self
    return {
      a = node_a,
      b = node_b,
      detach = function()
        graph:detach(node_a)
        graph:detach(node_b)
      end,
    }
  end

  function graph_methods:connect_fec(inner, outer, session_or_cfg, opts)
    opts = opts or {}
    local session = session_or_cfg
    if not hole.is_fec_session(session) then
      session = hole.fec_session(session_or_cfg)
    end

    local inner_node = ensure_endpoint_node(inner, opts.name_inner)
    local outer_node = ensure_endpoint_node(outer, opts.name_outer)

    local enc_out = outer_node
    if opts.filter ~= nil then
      enc_out = hole.batch_filter(
        opts.filter_name_out or (inner_node:name() .. "->fec-out-filter"),
        opts.filter,
        outer_node,
        false
      )
    end
    local enc_collector = hole.batch_collector(enc_out, inner_node:name() .. "->fec-enc-collect")
    local fec_enc = hole.fec_encode_node(
      opts.encode_name or (inner_node:name() .. "->fec-enc"),
      session,
      enc_collector
    )
    local enc_adapter = hole.batch_adapter(
      inner_node:name() .. "->fec-enc-batch",
      fec_enc,
      enc_collector
    )

    local dec_collector = hole.batch_collector(inner_node, outer_node:name() .. "->fec-dec-collect")
    local fec_dec = hole.fec_decode_node(
      opts.decode_name or (outer_node:name() .. "->fec-dec"),
      session,
      dec_collector
    )
    local dec_adapter = hole.batch_adapter(
      outer_node:name() .. "->fec-dec-batch",
      fec_dec,
      dec_collector
    )
    local dec_entry = dec_adapter
    if opts.filter ~= nil then
      dec_entry = hole.batch_filter(
        opts.filter_name_in or (outer_node:name() .. "->fec-in-filter"),
        opts.filter,
        dec_adapter,
        true
      )
    end

    local attached_workers = {}
    local attached_eps = {}
    local function rollback()
      for i = #attached_eps, 1, -1 do
        pcall(self.detach, self, attached_eps[i])
      end
      for i = #attached_workers, 1, -1 do
        pcall(self.detach_worker, self, attached_workers[i])
      end
    end

    local stats_worker = opts.stats
    local attach_stats_here = (stats_worker ~= nil and opts.attach_stats ~= false and not self:has_worker(stats_worker))

    local ok, err = pcall(function()
      self:attach_worker(fec_enc)
      attached_workers[#attached_workers + 1] = fec_enc
      self:attach_worker(fec_dec)
      attached_workers[#attached_workers + 1] = fec_dec
      if attach_stats_here then
        self:attach_worker(stats_worker)
        attached_workers[#attached_workers + 1] = stats_worker
      end
      self:attach_batch(inner_node, enc_adapter)
      attached_eps[#attached_eps + 1] = inner_node
      self:attach_batch(outer_node, dec_entry)
      attached_eps[#attached_eps + 1] = outer_node
    end)
    if not ok then
      rollback()
      error(err, 0)
    end

    if stats_worker ~= nil then
      stats_worker:watch(session)
      stats_worker:watch(inner_node)
      if not hole.is_endpoint_node(outer) then
        pcall(stats_worker.watch, stats_worker, outer)
      end
    end

    local graph = self
    return {
      inner = inner_node,
      outer = outer_node,
      encode = fec_enc,
      decode = fec_dec,
      session = session,
      stats = function()
        return session:stats()
      end,
      detach = function()
        graph:detach(inner_node)
        graph:detach(outer_node)
        graph:detach_worker(fec_enc)
        graph:detach_worker(fec_dec)
      end,
    }
  end
end
