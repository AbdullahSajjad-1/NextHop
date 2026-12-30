// What the page works out from the routers' reports. No drawing in this file.
//
// net.topo     what never changes: routers, links with costs, prefixes, endpoints
// net.routers  the last known state of each router: {connected, mode, up, routes}

export const net = {topo: null, routers: {}};

export const linkId = (a, b) => [a, b].sort().join('-');
export const hopsOf = path => path.slice(1).map((router, i) => [path[i], router]);

export function linkCost(a, b) {
  const link = net.topo.links.find(([x, y]) => linkId(x, y) === linkId(a, b));
  return link ? link[2] : 0;
}

// 'up' only if both ends hear each other, 'unknown' if one of them does not report.
export function linkState(a, b) {
  const A = net.routers[a], B = net.routers[b];
  if (!A?.connected || !B?.connected) return 'unknown';
  return A.up.includes(b) && B.up.includes(a) ? 'up' : 'down';
}

// The route a packet really takes: ask each router in turn for its own next hop.
export function follow(from, to) {
  const path = [from], prefix = net.topo.prefixes[to];
  while (path.at(-1) !== to) {
    const router = net.routers[path.at(-1)];
    const next = router?.connected && router.routes[prefix]?.[0];
    if (!net.topo.routers.includes(next)) return {status: 'none', path};
    path.push(next);
    if (path.indexOf(next) < path.length - 1) return {status: 'loop', path};
  }
  return {status: 'ok', path, cost: pathCost(path)};
}

export const pathCost = path => hopsOf(path).reduce((sum, [a, b]) => sum + linkCost(a, b), 0);

// Links used by the best routes from one router to all others: its shortest-path tree.
export function tree(from) {
  const used = new Set();
  for (const to of net.topo.routers) {
    const route = follow(from, to);
    if (route.status === 'ok') hopsOf(route.path).forEach(([a, b]) => used.add(linkId(a, b)));
  }
  return used;
}

// Every route without a repeated router, cheapest first, broken ones included. This is only for
// the comparison on the page. The routers do not do this: they use Dijkstra or Bellman-Ford.
export function allRoutes(from, to) {
  const found = [];
  if (net.topo.routers.length > 12) return found;  // the number of routes explodes with size
  (function walk(path) {
    const at = path.at(-1);
    if (at === to) {
      const broken = hopsOf(path).filter(([a, b]) => linkState(a, b) !== 'up');
      found.push({path, cost: pathCost(path), broken});
      return;
    }
    for (const [a, b] of net.topo.links) {
      const next = a === at ? b : b === at ? a : null;
      if (next && !path.includes(next)) walk([...path, next]);
    }
  })([from]);
  return found.sort((x, y) => x.cost - y.cost || x.path.length - y.path.length);
}

// "R1" for a router's address, "sender" for an endpoint's, otherwise the address itself.
export function nameOf(vip) {
  const {vips, endpoints} = net.topo;
  return Object.keys(vips).find(r => vips[r] === vip)
    ?? Object.keys(endpoints).find(e => endpoints[e].vip === vip) ?? vip;
}

// The router where a packet from this address enters the network.
export function entryRouter(vip) {
  const name = nameOf(vip);
  return net.topo.endpoints[name]?.router ?? (net.topo.routers.includes(name) ? name : null);
}
