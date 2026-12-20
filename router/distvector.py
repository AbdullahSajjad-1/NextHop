"""Distance-vector routing: exchange vectors with neighbors, run Bellman-Ford on every change."""
from __future__ import annotations

import time
from typing import Dict, Optional

from common.protocol import FLAG_POISONED_REVERSE, MsgType
from router.algorithms import LOCAL, bellman_ford
from router.tables import HOST, Route, network
from router.timers import Periodic


class DistanceVector:
    msg_type = MsgType.DV

    def __init__(self, router, poisoned_reverse: bool):
        self.r = router
        self.poisoned_reverse = poisoned_reverse
        self.inf = router.topo.dv_infinity
        self.vectors: Dict[str, Dict[str, int]] = {}  # last vector heard from each neighbor
        self.periodic = Periodic(router.t["dv_interval"], first_in=router.t["dv_interval"])

    # ---------------------------------------------------- called by the router
    def start(self):
        self.recompute("boot", self.r.trigger)

    def neighbor_up(self, nbr: str, trigger: dict):
        if not self.recompute(f"neighbor {nbr} up", trigger):
            self.advertise(triggered=True, trigger=trigger)  # the new neighbor needs my vector anyway

    def neighbor_down(self, nbr: str, trigger: dict):
        self.vectors.pop(nbr, None)
        self.recompute(f"neighbor {nbr} down", trigger)

    def receive(self, body: dict, nbr: str):
        vector = self.parse(body)
        if self.vectors.get(nbr) == vector:
            return
        self.vectors[nbr] = vector
        if nbr in self.r.up:
            self.recompute(f"DV from {nbr}", body.get("trigger"))

    def tick(self, now: float):
        if self.periodic.due(now):
            self.advertise(triggered=False)

    # ------------------------------------------------------------ vectors
    def parse(self, body: dict) -> Dict[str, int]:
        """Validate a vector before it can reach Bellman-Ford."""
        raw = body.get("vector")
        if not isinstance(raw, dict):
            raise ValueError("vector must be an object")
        vector = {}
        for prefix, cost in raw.items():
            network(prefix)  # raises ValueError if malformed
            if not isinstance(cost, int) or isinstance(cost, bool) or cost < 0:
                raise ValueError(f"bad cost {cost!r} for {prefix}")
            vector[prefix] = min(cost, self.inf)
        trigger = body.get("trigger")
        if not (isinstance(trigger, dict) and isinstance(trigger.get("ts"), (int, float))):
            body["trigger"] = None
        return vector

    def recompute(self, cause: str, trigger: Optional[dict]) -> bool:
        """Rerun Bellman-Ford; if any route changed, tell the neighbors at once (triggered update)."""
        t0 = time.perf_counter()
        costs = {n: self.r.nbr_cost[n] for n in self.r.up}
        table = bellman_ford([self.r.cfg.prefix], costs, self.vectors, self.inf)
        routes = {p: Route(nh, c) for p, (c, nh) in table.items() if nh != LOCAL}
        bf_ms = (time.perf_counter() - t0) * 1000
        changed = self.r.install_routes(routes, trigger or self.r.trigger,
                                        f"{cause}; bellman-ford {bf_ms:.3f} ms")
        if changed:
            self.advertise(triggered=True)
        return changed

    def advertise(self, triggered: bool, trigger: Optional[dict] = None):
        """Send my vector to every live neighbor, naming the event that gave it its content."""
        trigger = trigger or self.r.trigger
        flags = FLAG_POISONED_REVERSE if self.poisoned_reverse else 0
        for nbr in sorted(self.r.up):
            vector = {self.r.cfg.prefix: 0}
            for prefix, route in self.r.routes.items():
                if route.next_hop in (LOCAL, HOST):
                    continue
                poisoned = self.poisoned_reverse and route.next_hop == nbr
                vector[prefix] = self.inf if poisoned else route.cost
            self.r.send_to_nbr(nbr, MsgType.DV,
                               {"origin": self.r.id, "vector": vector, "trigger": trigger},
                               flags=flags, triggered=triggered)
