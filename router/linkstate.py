"""Link-state routing: flood LSAs, keep the LSDB, run Dijkstra when it changes."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Optional

from common.protocol import MsgType
from router.algorithms import dijkstra
from router.tables import Route, network
from router.timers import Periodic


@dataclass
class LsdbEntry:
    lsa: dict
    received: float  # monotonic time, for aging


class LinkState:
    msg_type = MsgType.LSA

    def __init__(self, router):
        self.r = router
        self.lsdb: Dict[str, LsdbEntry] = {}
        self.my_seq = 0
        self.trigger = router.trigger  # the event that gave my current LSA its content
        self.max_age = router.t["lsa_max_age"]
        self.refresh = Periodic(router.t["lsa_refresh"], first_in=router.t["lsa_refresh"])

    # ---------------------------------------------------- called by the router
    def start(self):
        self.originate("boot", self.trigger)

    def neighbor_up(self, nbr: str, trigger: dict):
        for entry in list(self.lsdb.values()):  # database sync for the new adjacency
            self.r.send_to_nbr(nbr, MsgType.LSA, entry.lsa, triggered=True)
        self.originate(f"neighbor {nbr} up", trigger)

    def neighbor_down(self, nbr: str, trigger: dict):
        self.originate(f"neighbor {nbr} down", trigger)

    def receive(self, body: dict, nbr: str):
        self.install(self.parse(body), nbr)

    def tick(self, now: float):
        if self.refresh.due(now):
            self.originate("refresh")
        self.age(now)

    # -------------------------------------------------------------- LSAs
    def originate(self, reason: str, trigger: Optional[dict] = None):
        """Describe my live links in a new LSA and flood it. No trigger means a plain refresh."""
        if trigger:
            self.trigger = trigger
        # A millisecond clock, so a restarted router outranks its own old LSAs.
        self.my_seq = max(self.my_seq + 1, int(time.time() * 1000))
        lsa = {
            "origin": self.r.id, "seq": self.my_seq,
            "links": {n: self.r.nbr_cost[n] for n in sorted(self.r.up)},
            "prefixes": [self.r.cfg.prefix],
            "trigger": self.trigger,
        }
        if trigger:
            self.r.log(f"LSA originate seq={self.my_seq} ({reason}) links={lsa['links']}")
        self.install(lsa, None)

    def parse(self, lsa: dict) -> dict:
        """Validate an LSA before it can reach the LSDB (and later Dijkstra)."""
        routers = self.r.topo.routers
        origin, seq = lsa.get("origin"), lsa.get("seq")
        links, prefixes = lsa.get("links"), lsa.get("prefixes")
        if origin not in routers:
            raise ValueError(f"unknown origin {origin!r}")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            raise ValueError("seq must be a non-negative integer")
        if not isinstance(links, dict) or not all(
                n in routers and isinstance(c, int) and not isinstance(c, bool) and c > 0
                for n, c in links.items()):
            raise ValueError("links must map router ids to positive integer costs")
        if not isinstance(prefixes, list) or not prefixes:
            raise ValueError("prefixes must be a non-empty list")
        for prefix in prefixes:
            network(prefix)  # raises ValueError if malformed
        trigger = lsa.get("trigger")
        if not (isinstance(trigger, dict) and isinstance(trigger.get("ts"), (int, float))):
            lsa["trigger"] = {"id": f"{origin}-unknown", "ts": time.time()}
        return lsa

    def install(self, lsa: dict, from_nbr: Optional[str]):
        """Keep the LSA if it is newer than ours, flood it on, and rerun SPF if it changed anything."""
        origin, seq = lsa["origin"], lsa["seq"]
        if origin == self.r.id and from_nbr and seq > self.my_seq:
            # Only I may describe my links. Outrank whatever is circulating (RFC 2328, 13.4).
            self.my_seq = seq
            self.originate("outranking a stale copy of my LSA", self.trigger)
            return
        cur = self.lsdb.get(origin)
        if cur is not None and seq <= cur.lsa["seq"]:
            if seq < cur.lsa["seq"] and from_nbr:  # the neighbor is behind: help it catch up
                self.r.send_to_nbr(from_nbr, MsgType.LSA, cur.lsa, triggered=True)
            return
        changed = (cur is None or cur.lsa["links"] != lsa["links"]
                   or cur.lsa["prefixes"] != lsa["prefixes"])
        self.lsdb[origin] = LsdbEntry(lsa, time.monotonic())
        for nbr in sorted(self.r.up):
            if nbr != from_nbr:
                self.r.send_to_nbr(nbr, MsgType.LSA, lsa, triggered=changed)
        if changed:
            self.run_spf(lsa["trigger"], f"LSA {origin} seq={seq}")

    def age(self, now: float):
        stale = [o for o, e in self.lsdb.items()
                 if o != self.r.id and now - e.received > self.max_age]
        for origin in stale:
            del self.lsdb[origin]
            self.r.log(f"LSA {origin} aged out")
        if stale:
            self.run_spf({"id": f"{self.r.id}-age", "ts": time.time()}, "LSA aged out")

    # --------------------------------------------------------------- SPF
    def run_spf(self, trigger: dict, cause: str):
        t0 = time.perf_counter()
        links = {o: e.lsa["links"] for o, e in self.lsdb.items()}
        # two-way check: use u->v only if v also reports v->u
        graph = {u: {v: c for v, c in nbrs.items() if u in links.get(v, {})}
                 for u, nbrs in links.items()}
        dist, first_hop = dijkstra(graph, self.r.id)
        routes = {prefix: Route(first_hop[origin], dist[origin])
                  for origin, entry in self.lsdb.items()
                  if origin != self.r.id and origin in dist
                  for prefix in entry.lsa["prefixes"]}
        spf_ms = (time.perf_counter() - t0) * 1000
        self.r.install_routes(routes, trigger, f"{cause}; dijkstra {spf_ms:.3f} ms")
