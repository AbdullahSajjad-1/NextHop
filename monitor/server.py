#!/usr/bin/env python3
"""Monitor: one TCP thread per router, keeps the current state of the network."""
import argparse
import math
import socket
import sys
import threading
from collections import deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import load_topology  # noqa: E402
from common.telemetry import SILENCE_LIMIT, frame, unframe  # noqa: E402
from monitor.web import web_server  # noqa: E402


def require(ok, what):
    if not ok:
        raise ValueError(f"bad {what}")


def check_routes(routes, withdrawn_ok=False):
    """{prefix: [next hop, cost]}; an update may also hold null for a withdrawn prefix."""
    require(isinstance(routes, dict), "routes")
    for route in routes.values():
        if not (withdrawn_ok and route is None):
            require(isinstance(route, list) and len(route) == 2 and isinstance(route[0], str)
                    and type(route[1]) is int, "route")


class Monitor:
    def __init__(self, topo, addr=None, verbose=True):
        self.topo, self.verbose = topo, verbose
        self.lock = threading.Lock()
        self.changed = threading.Condition(self.lock)  # wakes the browser streams
        self.version = 0  # grows by one with every change; browsers ask for "what is new since"
        self.packets = deque(maxlen=200)  # (version, forward event)
        self.events = deque(maxlen=500)  # (version, the router's timestamp), to measure the delay
        self.routers = {}  # id -> {conn, connected, up, routes}
        self.server = socket.create_server(addr or topo.monitor)

    def serve(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        buffer, rid = b"", None
        conn.settimeout(SILENCE_LIMIT)
        with conn:
            try:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    messages, buffer = unframe(buffer + data)
                    for message in messages:
                        rid = self.apply(message, conn, rid)
                        if message["kind"] == "alive":
                            conn.sendall(frame({"kind": "alive"}))
            except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
                self.log(f"dropped connection from {rid or 'unknown'}: {type(e).__name__}: {e}")
        with self.lock:
            # Not if the router has already connected again on a newer connection.
            if rid and self.routers[rid]["conn"] is conn:
                self.routers[rid]["connected"] = False
                self.version += 1
                self.changed.notify_all()
        self.log(f"{rid or 'unknown'} disconnected")

    def apply(self, m, conn, known_as=None):
        """Check a message completely before it changes anything: the state is shown to every
        browser, so one bad value must not get in. Returns the router's id."""
        rid, kind, t = m["router"], m["kind"], m["t"]
        require(rid in self.topo.routers and known_as in (None, rid), "router")
        require(isinstance(t, float) and math.isfinite(t), "timestamp")
        neighbors = self.topo.neighbors(rid)
        if kind == "state":
            require(isinstance(m["up"], list) and all(n in neighbors for n in m["up"]), "neighbor list")
            check_routes(m["routes"])
        elif kind == "neighbor":
            require(m["nbr"] in neighbors and m["state"] in ("up", "down"), "neighbor")
        elif kind == "route_update":
            check_routes(m["changes"], withdrawn_ok=True)
        elif kind == "forward":
            require(isinstance(m["to"], str), "next hop")
        else:
            require(kind == "alive", "kind")

        with self.lock:
            if kind == "state":
                self.routers[rid] = {"conn": conn, "connected": True, "up": set(m["up"]),
                                     "routes": dict(m["routes"])}
            r = self.routers.get(rid)
            require(r and r["conn"] is conn, "order: a connection must start with its state")
            if kind == "alive":
                return rid
            if kind == "neighbor":
                (r["up"].add if m["state"] == "up" else r["up"].discard)(m["nbr"])
            elif kind == "route_update":
                for prefix, route in m["changes"].items():
                    if route is None:
                        r["routes"].pop(prefix, None)
                    else:
                        r["routes"][prefix] = route
            self.version += 1
            if kind == "forward":
                self.packets.append((self.version, {"router": rid, "to": m["to"], "t": t}))
            if kind != "state":
                self.events.append((self.version, t))
            self.changed.notify_all()
        if kind != "forward":
            detail = {k: v for k, v in m.items() if k not in ("router", "kind", "t", "routes", "changes")}
            self.log(f"{rid} {kind} {detail}")
        return rid

    def view(self, since):
        """What the browser draws. The caller holds the lock."""
        return {"routers": {rid: {"connected": r["connected"], "up": sorted(r["up"]), "routes": dict(r["routes"])}
                            for rid, r in self.routers.items()},
                "packets": [p for version, p in self.packets if version > since],
                "events": [t for version, t in self.events if version > since]}

    def topology(self):
        return {"routers": list(self.topo.routers),
                "links": [[l.a, l.b, l.cost] for l in self.topo.links],
                "prefixes": {rid: r.prefix for rid, r in self.topo.routers.items()}}

    def log(self, text):
        if self.verbose:
            print(text, flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=None)
    ap.add_argument("--web-host", default=None, help="override the dashboard address")
    args = ap.parse_args()
    topo = load_topology(args.config)
    if not topo.monitor:
        sys.exit("config has no 'monitor' entry")
    monitor = Monitor(topo)
    web = topo.raw.get("dashboard")
    if web:
        http = web_server(monitor, (args.web_host or web["ip"], int(web["port"])))
        threading.Thread(target=http.serve_forever, daemon=True).start()
        print(f"dashboard on http port {web['port']}", flush=True)
    print(f"monitor listening on {topo.monitor[0]}:{topo.monitor[1]}", flush=True)
    try:
        monitor.serve()
    except KeyboardInterrupt:
        pass
