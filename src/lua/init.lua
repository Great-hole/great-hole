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
  return hole.filter_node(name, filter, target)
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

    local enc_target = hole.chain(opts.filter_out or opts.filter, outer_node, {
      name = opts.filter_name_out or (inner_node:name() .. "->fec-out-filter"),
    })
    local fec_enc = hole.fec_encode_node(
      opts.encode_name or (inner_node:name() .. "->fec-enc"),
      session,
      enc_target
    )

    local fec_dec = hole.fec_decode_node(
      opts.decode_name or (outer_node:name() .. "->fec-dec"),
      session,
      inner_node
    )
    local dec_entry = hole.chain(opts.filter_in or opts.filter, fec_dec, {
      name = opts.filter_name_in or (outer_node:name() .. "->fec-in-filter"),
    })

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

    local ok, err = pcall(function()
      self:attach_worker(fec_enc)
      attached_workers[#attached_workers + 1] = fec_enc
      self:attach_worker(fec_dec)
      attached_workers[#attached_workers + 1] = fec_dec
      self:attach(inner_node, fec_enc)
      attached_eps[#attached_eps + 1] = inner_node
      self:attach(outer_node, dec_entry)
      attached_eps[#attached_eps + 1] = outer_node
    end)
    if not ok then
      rollback()
      error(err, 0)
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
        local first_err = nil
        local function try_step(fn, ...)
          local step_ok, step_err = pcall(fn, ...)
          if not step_ok and first_err == nil then
            first_err = step_err
          end
        end
        try_step(graph.detach, graph, inner_node)
        try_step(graph.detach, graph, outer_node)
        try_step(graph.detach_worker, graph, fec_enc)
        try_step(graph.detach_worker, graph, fec_dec)
        if first_err ~= nil then
          error(first_err, 0)
        end
      end,
    }
  end
end
