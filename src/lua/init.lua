-- Internal lua scripts run before any user scripts

local function ensure_endpoint_node(ep_or_node, name)
  if hole.is_endpoint_node(ep_or_node) then
    return ep_or_node
  end
  return hole.endpoint_node(ep_or_node, name)
end

local function has_filters(filters)
  if filters == nil then
    return false
  end
  if type(filters) == "table" then
    return #filters > 0
  end
  return true
end

function hole.chain(filters, target, opts)
  opts = opts or {}
  if not has_filters(filters) then
    if hole.is_endpoint_node(target) then
      return target:sink()
    end
    return target
  end
  local name = opts.name or (opts.reverse and "filter-rev" or "filter")
  return hole.filter_node(name, filters, target, opts.reverse or false)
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
    local target = hole.chain(opts.filters, dst_target, {
      name = opts.filter_name or (src_node:name() .. "->filter"),
      reverse = opts.reverse or false,
    })
    self:attach(src_node, target)
    return src_node
  end

  function graph_methods:connect(a, b, opts)
    opts = opts or {}
    local node_a = ensure_endpoint_node(a, opts.name_a)
    local node_b = ensure_endpoint_node(b, opts.name_b)

    local target_ab = hole.chain(opts.filters, node_b, {
      name = opts.filter_name_ab or (node_a:name() .. "->" .. node_b:name()),
      reverse = false,
    })
    local target_ba = hole.chain(opts.filters, node_a, {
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
end
