#!/usr/bin/env python3
"""Monitor: one TCP thread per router, keeps the current state of the network."""
import argparse
import socket
import sys
import threading
from collections import deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import load_topology  # noqa: E402
from common.telemetry import unframe  # noqa: E402
from monitor.web import web_server  # noqa: E402


class Monitor:
    def __init__(self, topo, addr=None, verbose=True):
        self.topo, self.verbose = topo, verbose
        self.lock = threading.Lock()
        self.changed = threading.Condition(self.lock)  # wakes the browser streams
        self.version, self.sequence = 0, 0
        self.packets = deque(maxlen=200)  # (sequence, forward event)
        self.last_change = None  # router's timestamp of the newest event
        self.routers = {}  # id -> {connected, up, routes}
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
        with conn:
            try:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    messages, buffer = unframe(buffer + data)
                    for message in messages:
                        rid = self.apply(message)
            except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
                self.log(f"dropped connection from {rid or 'unknown'}: {type(e).__name__}: {e}")
        with self.lock:
            if rid in self.routers:
                self.routers[rid]["connected"] = False
                self.last_change = None
                self.version += 1
                self.changed.notify_all()
        self.log(f"{rid or 'unknown'} disconnected")

    def apply(self, m):
        rid, kind = m["router"], m["kind"]
        if rid not in self.topo.routers:
            raise ValueError("unknown router")
        with self.lock:
            r = self.routers.setdefault(rid, {"connected": True, "up": set(), "routes": {}})
            r["connected"] = True
            if kind == "state":
                r["up"], r["routes"] = set(m["up"]), dict(m["routes"])
            elif kind == "neighbor":
                (r["up"].add if m["state"] == "up" else r["up"].discard)(m["nbr"])
            elif kind == "route_update":
                for prefix, route in m["changes"].items():
                    if route is None:
                        r["routes"].pop(prefix, None)
                    else:
                        r["routes"][prefix] = route
            elif kind == "forward":
                self.sequence += 1
                self.packets.append((self.sequence, {"router": rid, "to": str(m["to"]), "t": float(m["t"])}))
            self.last_change = None if kind == "state" else float(m["t"])
            self.version += 1
            self.changed.notify_all()
        detail = {k: v for k, v in m.items() if k not in ("router", "kind", "t", "routes", "changes")}
        if kind != "forward":
            self.log(f"{rid} {kind} {detail}")
        return rid

    def view(self, since):
        """What the browser draws. The caller holds the lock."""
        return {"routers": {rid: {"connected": r["connected"], "up": sorted(r["up"]), "routes": dict(r["routes"])}
                            for rid, r in self.routers.items()},
                "packets": [p for seq, p in self.packets if seq > since],
                "changed": self.last_change}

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
