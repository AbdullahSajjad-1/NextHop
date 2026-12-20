#!/usr/bin/env python3
"""Generate topologies of any size, and the correct answer to check the routers against.

    python3 experiments/topogen.py --routers 16 --seed 1 --out config/topology.16.json
    python3 experiments/topogen.py --routers 16 --host 10.1.7.2 --host 10.1.7.66 --out ...

A generated network is a ring plus n/2 random chords, costs 1 to 5. That keeps
the lab topology's density (8 routers, 12 links: 1.5 links per router) at every
size, and the ring guarantees that cutting any one link never splits the network.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path
from typing import Dict, Iterable, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BASE_CONFIG = ROOT / "config" / "topology.json"
DV_INFINITY = 64  # 16 is smaller than some real path costs in a 64-router network


def generate(n: int, seed: int, hosts: Sequence[str] = ("127.0.0.1",), base_port: int = 20000) -> dict:
    """A topology.json dictionary for n routers. The same n and seed always give the same network."""
    if not 4 <= n <= 250:
        raise ValueError("routers must be between 4 and 250 (one 10.200.i.0/24 prefix each)")
    rng = random.Random(f"{n}-{seed}")
    pairs = [(i, i % n + 1) for i in range(1, n + 1)]
    used = {frozenset(p) for p in pairs}
    while len(pairs) < n + n // 2:
        pair = tuple(rng.sample(range(1, n + 1), 2))
        if frozenset(pair) not in used:
            used.add(frozenset(pair))
            pairs.append(pair)

    base = json.loads(BASE_CONFIG.read_text())  # same key and timers as the lab
    machine = lambda i: f"host-{(i - 1) * len(hosts) // n + 1}"  # contiguous blocks of routers
    return {
        "name": f"generated: {n} routers, {len(pairs)} links, seed {seed}",
        "security": base["security"],
        "timers": base["timers"],
        "protocol": {**base["protocol"], "dv_infinity": DV_INFINITY, "default_ttl": 64},
        "machines": {f"host-{k}": {"ip": ip} for k, ip in enumerate(hosts, 1)},
        "routers": {f"R{i}": {"machine": machine(i), "port": base_port + i,
                              "vip": f"10.200.{i}.1", "prefix": f"10.200.{i}.0/24"}
                    for i in range(1, n + 1)},
        "links": [{"a": f"R{a}", "b": f"R{b}", "cost": rng.randint(1, 5)} for a, b in pairs],
        "endpoints": {
            "sender": {"machine": machine(1), "port": base_port + 901, "vip": "10.200.1.10", "router": "R1"},
            "receiver": {"machine": machine(n), "port": base_port + 902, "vip": f"10.200.{n}.10", "router": f"R{n}"},
        },
    }


def all_pairs(topo, cut: Iterable[Tuple[str, str]] = ()) -> Dict[str, Dict[str, int]]:
    """Every shortest-path cost by Floyd-Warshall.

    Deliberately not the routers' own Dijkstra or Bellman-Ford: this is the
    reference they are judged by, so it must not share their code.
    """
    inf = float("inf")
    gone = {frozenset(l) for l in cut}
    d = {a: {b: 0 if a == b else inf for b in topo.routers} for a in topo.routers}
    for l in topo.links:
        if frozenset((l.a, l.b)) not in gone:
            d[l.a][l.b] = d[l.b][l.a] = l.cost
    for k in d:
        for a in d:
            for b in d:
                d[a][b] = min(d[a][b], d[a][k] + d[k][b])
    return {a: {b: c for b, c in row.items() if c < inf} for a, row in d.items()}


def busiest_link(topo) -> Tuple[str, str]:
    """The link whose loss changes the most shortest-path costs: the failure worth measuring."""
    before = all_pairs(topo)

    def damage(l):
        after = all_pairs(topo, [(l.a, l.b)])
        return sum(after[a].get(b) != c for a, row in before.items() for b, c in row.items())

    # Only links that are themselves a shortest path can matter; skipping the rest saves time.
    worst = max((l for l in topo.links if before[l.a][l.b] == l.cost), key=damage)
    return worst.a, worst.b


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate a NextHop topology")
    ap.add_argument("--routers", type=int, required=True)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--host", action="append", help="IP of a machine to spread the routers over (repeatable)")
    ap.add_argument("--base-port", type=int, default=20000)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    raw = generate(args.routers, args.seed, args.host or ("127.0.0.1",), args.base_port)
    Path(args.out).write_text(json.dumps(raw, indent=2) + "\n")
    print(f"{args.out}: {raw['name']}")


if __name__ == "__main__":
    main()
