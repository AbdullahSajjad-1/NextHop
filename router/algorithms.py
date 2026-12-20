"""Pure routing algorithms (no sockets), so they can be unit-tested directly."""
from __future__ import annotations

import heapq
from typing import Dict, Mapping, Optional, Tuple

LOCAL = "LOCAL"


def dijkstra(graph: Mapping[str, Mapping[str, int]], source: str
             ) -> Tuple[Dict[str, int], Dict[str, str]]:
    """Shortest paths from source.

    graph: {node: {neighbor: cost}} (directed; pass both directions for an undirected link).
    Returns (dist, first_hop): dist[n] is the path cost and first_hop[n] is the
    neighbor of source that the path to n starts with. Ties break on node id,
    so results are deterministic.
    """
    dist: Dict[str, int] = {source: 0}
    first_hop: Dict[str, str] = {}
    done = set()
    heap = [(0, source, source)]  # (cost, node, first hop)
    while heap:
        d, node, hop = heapq.heappop(heap)
        if node in done:
            continue
        done.add(node)
        if node != source:
            first_hop[node] = hop
        for nbr, cost in sorted(graph.get(node, {}).items()):
            nd = d + cost
            if nbr not in done and nd < dist.get(nbr, float("inf")):
                dist[nbr] = nd
                heapq.heappush(heap, (nd, nbr, nbr if node == source else hop))
    return {n: dist[n] for n in done}, first_hop


def path_to(graph: Mapping[str, Mapping[str, int]], source: str, dest: str) -> Optional[list]:
    """Full hop list source..dest using dijkstra first hops (for tests and logs)."""
    path = [source]
    node = source
    while node != dest:
        _, first_hop = dijkstra(graph, node)
        if dest not in first_hop:
            return None
        node = first_hop[dest]
        path.append(node)
        if len(path) > len(graph) + 1:
            return None
    return path


def bellman_ford(own_prefixes, link_costs: Mapping[str, int],
                 neighbor_vectors: Mapping[str, Mapping[str, int]],
                 infinity: int) -> Dict[str, Tuple[int, str]]:
    """One distance-vector recomputation: D_x(y) = min_v c(x,v) + D_v(y).

    own_prefixes: prefixes this router originates (cost 0, next hop LOCAL).
    link_costs: {neighbor: cost} for neighbors whose link is currently up.
    neighbor_vectors: {neighbor: {prefix: advertised cost}}.
    Returns {prefix: (cost, next_hop)} with every cost < infinity. Ties break on neighbor id.
    """
    table: Dict[str, Tuple[int, str]] = {p: (0, LOCAL) for p in own_prefixes}
    candidates: Dict[str, Tuple[int, str]] = {}
    for nbr in sorted(link_costs):
        for prefix, adv in neighbor_vectors.get(nbr, {}).items():
            if prefix in table:
                continue
            cost = min(link_costs[nbr] + int(adv), infinity)
            if cost < candidates.get(prefix, (infinity, ""))[0]:
                candidates[prefix] = (cost, nbr)
    table.update(candidates)
    return table
