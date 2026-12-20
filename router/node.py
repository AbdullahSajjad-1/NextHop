#!/usr/bin/env python3
"""P6 overlay router: one UDP socket, HELLO keepalives, LS (Dijkstra) or DV (Bellman-Ford).

    python3 router/node.py --node R1 --config config/topology.json --mode ls
    python3 router/node.py --node R1 --config config/topology.json --mode dv --poisoned-reverse
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import signal
import socket
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import Topology, load_topology  # noqa: E402
from common.protocol import (  # noqa: E402
    FLAG_POISONED_REVERSE, BadHMAC, MsgType, Packet, ProtocolError, describe,
    longest_prefix_match, pack_packet, repack, unpack_packet,
)
from router.algorithms import LOCAL, bellman_ford, dijkstra  # noqa: E402

HOST = "HOST"  # route kind: deliver to an attached endpoint


def json_object(pkt: Packet) -> dict:
    """Decode a control payload that must be a JSON object (raises ValueError otherwise)."""
    body = pkt.json()
    if not isinstance(body, dict):
        raise ValueError("payload is not a JSON object")
    return body


@dataclass(frozen=True)
class Route:
    next_hop: str  # neighbor router id, LOCAL or HOST
    cost: int

    def __str__(self):
        return f"{self.next_hop:<5} cost {self.cost}"


@dataclass
class LsdbEntry:
    lsa: dict
    received: float


class Router:
    def __init__(self, topo: Topology, rid: str, mode: str, poisoned_reverse: bool,
                 state_dir: Optional[Path] = None):
        if rid not in topo.routers:
            raise SystemExit(f"unknown router {rid}; config has {', '.join(topo.routers)}")
        self.topo = topo
        self.id = rid
        self.cfg = topo.routers[rid]
        self.mode = mode
        self.poisoned_reverse = poisoned_reverse
        self.state_dir = state_dir
        self.key = topo.hmac_key
        self.t = topo.timers
        self.inf = topo.dv_infinity

        self.nbr_cost: Dict[str, int] = topo.neighbors(rid)
        self.nbr_addr = {n: topo.routers[n].addr for n in self.nbr_cost}
        self.addr_to_router = topo.router_by_addr()
        self.local_hosts = {vip: ep.addr for vip, ep in topo.endpoints_on(rid).items()}

        self.lock = threading.RLock()
        self.running = True
        self.last_hello: Dict[str, float] = {}
        self.up: set = set()
        self.admin_down: set = set()
        self.routes: Dict[str, Route] = {}
        self.trigger = {"id": f"{rid}-boot", "ts": time.time()}

        # link state
        self.lsdb: Dict[str, LsdbEntry] = {}
        self.my_seq = 0
        # distance vector
        self.dv_vectors: Dict[str, Dict[str, int]] = {}

        self.stats = {"tx": {}, "rx": {}, "dropped": 0, "forwarded": 0}

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(self.cfg.addr)
        self.sock.settimeout(0.5)

    # ------------------------------------------------------------------ utils
    def log(self, msg: str):
        now = time.time()
        stamp = time.strftime("%H:%M:%S", time.localtime(now)) + f".{int(now * 1000) % 1000:03d}"
        print(f"{stamp} [{self.id}] {msg}", flush=True)

    def _count(self, direction: str, msg_type: int, nbytes: int):
        name = MsgType(msg_type).name
        c = self.stats[direction].setdefault(name, [0, 0])
        c[0] += 1
        c[1] += nbytes

    def send_raw(self, frame: bytes, addr: Tuple[str, int], msg_type: int):
        try:
            self.sock.sendto(frame, addr)
            self._count("tx", msg_type, len(frame))
        except OSError as e:
            self.log(f"WARN sendto {addr} failed: {e}")

    def send(self, msg_type: int, dst_vip: str, payload, addr, ttl: int = 1, flags: int = 0):
        frame = pack_packet(msg_type, self.cfg.vip, dst_vip, payload, self.key, ttl=ttl,
                            flags=flags, max_payload=self.topo.max_payload)
        self.send_raw(frame, addr, msg_type)

    def send_to_nbr(self, nbr: str, msg_type: int, payload, flags: int = 0):
        self.send(msg_type, self.topo.routers[nbr].vip, payload, self.nbr_addr[nbr], flags=flags)

    # ------------------------------------------------------------- lifecycle
    def run(self):
        self.log(f"starting mode={self.mode}"
                 f"{' poisoned-reverse' if self.poisoned_reverse else ''} "
                 f"bind={self.cfg.ip}:{self.cfg.port} vip={self.cfg.vip} prefix={self.cfg.prefix} "
                 f"neighbors={','.join(f'{n}({c})' for n, c in sorted(self.nbr_cost.items()))}")
        with self.lock:
            if self.mode == "ls":
                self.originate_lsa("boot")
            else:
                self.dv_recompute("boot")
        threading.Thread(target=self.timer_loop, name="timers", daemon=True).start()
        while self.running:
            try:
                frame, src = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as e:
                if not self.running:
                    break
                self.log(f"WARN recvfrom failed: {e}")  # e.g. ICMP port unreachable on some OSes
                continue
            try:
                self.handle_frame(frame, src)
            except Exception as e:  # last line of defence: log, keep routing
                self.log(f"ERROR handling frame from {src}: {type(e).__name__}: {e}")

    def stop(self, *_):
        if not self.running:
            return
        self.running = False
        self.log_stats("final")
        self.log("stopped")
        try:
            self.sock.close()
        except OSError:
            pass

    def timer_loop(self):
        now = time.monotonic()
        next_hello = now
        next_refresh = now + self.t["lsa_refresh"]
        next_dv = now + self.t["dv_interval"]
        next_stats = now + self.t["stats_interval"]
        while self.running:
            try:
                next_hello, next_refresh, next_dv, next_stats = self.timer_tick(
                    next_hello, next_refresh, next_dv, next_stats)
            except Exception as e:  # never let the keepalive thread die
                self.log(f"ERROR in timer thread: {type(e).__name__}: {e}")
            time.sleep(0.05)

    def timer_tick(self, next_hello, next_refresh, next_dv, next_stats):
        """One pass of the timer thread: HELLOs, dead-neighbor checks, LSA refresh/aging or DV updates."""
        now = time.monotonic()
        with self.lock:
            if now >= next_hello:
                next_hello += self.t["hello_interval"]
                for nbr in sorted(self.nbr_cost):
                    if nbr not in self.admin_down:
                        self.send_to_nbr(nbr, MsgType.HELLO,
                                         {"router": self.id, "heard": sorted(self.up)})
            wall = time.time()
            for nbr in sorted(self.up):
                if wall - self.last_hello.get(nbr, 0) > self.t["dead_interval"]:
                    self.neighbor_down(nbr, f"no HELLO for {self.t['dead_interval']:.1f}s",
                                       {"id": f"{self.id}-timeout-{nbr}", "ts": wall})
            if self.mode == "ls":
                if now >= next_refresh:
                    next_refresh += self.t["lsa_refresh"]
                    self.originate_lsa("refresh", quiet=True)
                self.age_lsdb()
            elif now >= next_dv:
                next_dv += self.t["dv_interval"]
                self.dv_advertise()
            if now >= next_stats:
                next_stats += self.t["stats_interval"]
                self.log_stats("periodic")
        return next_hello, next_refresh, next_dv, next_stats

    def log_stats(self, label: str):
        tx = " ".join(f"{k}={v[0]}/{v[1]}B" for k, v in sorted(self.stats["tx"].items()))
        rx = " ".join(f"{k}={v[0]}/{v[1]}B" for k, v in sorted(self.stats["rx"].items()))
        self.log(f"STATS {label} tx[{tx}] rx[{rx}] forwarded={self.stats['forwarded']} "
                 f"dropped={self.stats['dropped']}")

    # -------------------------------------------------------------- receive
    def handle_frame(self, frame: bytes, src: Tuple[str, int]):
        try:
            pkt = unpack_packet(frame, self.key, self.topo.max_payload)
        except BadHMAC as e:
            h = e.header
            self.stats["dropped"] += 1
            self.log(f"SECURITY WARNING: dropped frame from {src[0]}:{src[1]}: {e.reason} "
                     f"(claims type=0x{h.get('msg_type', 0):02x} {h.get('src_vip')}->{h.get('dst_vip')})")
            return
        except ProtocolError as e:
            self.stats["dropped"] += 1
            self.log(f"DROP malformed frame from {src[0]}:{src[1]}: {e.reason}: {e}")
            return
        self._count("rx", pkt.msg_type, len(frame))
        from_router = self.addr_to_router.get(src)
        with self.lock:
            if from_router in self.admin_down:
                return  # the link is administratively down: behave as if the wire is cut
            try:
                self.dispatch(pkt, src, from_router)
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                # Authenticated but nonsensical payload: drop it, never crash.
                self.stats["dropped"] += 1
                self.log(f"DROP bad {pkt.type_name} payload from {src[0]}:{src[1]}: "
                         f"{type(e).__name__}: {e}")

    def dispatch(self, pkt: Packet, src, from_router: Optional[str]):
        t = pkt.msg_type
        if t == MsgType.HELLO:
            self.on_hello(pkt, from_router, src)
        elif t == MsgType.LSA:
            if self.mode == "ls" and from_router in self.nbr_cost:
                self.install_lsa(self.parse_lsa(json_object(pkt)), from_router)
        elif t == MsgType.DV:
            if self.mode == "dv" and from_router in self.nbr_cost:
                self.on_dv(json_object(pkt), from_router)
        elif t == MsgType.CTRL_LINK_STATE:
            self.on_ctrl(pkt, src)
        elif t in (MsgType.DATA, MsgType.ACK, MsgType.TRACE_TTL_EXCEEDED):
            self.on_routed(pkt, src, from_router)

    def parse_lsa(self, lsa: dict) -> dict:
        """Validate an LSA before it can reach the LSDB (and later Dijkstra)."""
        origin, seq = lsa.get("origin"), lsa.get("seq")
        links, prefixes = lsa.get("links"), lsa.get("prefixes")
        if origin not in self.topo.routers:
            raise ValueError(f"unknown origin {origin!r}")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            raise ValueError("seq must be a non-negative integer")
        if not isinstance(links, dict) or not all(
                n in self.topo.routers and isinstance(c, int) and not isinstance(c, bool) and c > 0
                for n, c in links.items()):
            raise ValueError("links must map router ids to positive integer costs")
        if not isinstance(prefixes, list) or not prefixes:
            raise ValueError("prefixes must be a non-empty list")
        for prefix in prefixes:
            ipaddress.IPv4Network(prefix)  # raises ValueError if malformed
        trigger = lsa.get("trigger")
        if not (isinstance(trigger, dict) and isinstance(trigger.get("ts"), (int, float))):
            lsa["trigger"] = {"id": f"{origin}-unknown", "ts": time.time()}
        return lsa

    def on_hello(self, pkt: Packet, from_router: Optional[str], src):
        body = json_object(pkt)
        claimed = body.get("router")
        if claimed != from_router or claimed not in self.nbr_cost:
            self.log(f"WARN ignoring HELLO claiming {claimed!r} from {src[0]}:{src[1]}")
            return
        self.last_hello[claimed] = time.time()
        if claimed not in self.up:
            self.neighbor_up(claimed)

    # ----------------------------------------------------- neighbor changes
    def neighbor_up(self, nbr: str):
        self.up.add(nbr)
        self.log(f"NEIGHBOR {nbr} UP (cost {self.nbr_cost[nbr]})")
        self.send_to_nbr(nbr, MsgType.HELLO, {"router": self.id, "heard": sorted(self.up)})
        trigger = {"id": f"{self.id}-up-{nbr}", "ts": time.time()}
        if self.mode == "ls":
            for entry in list(self.lsdb.values()):  # database sync for the new adjacency
                self.send_to_nbr(nbr, MsgType.LSA, entry.lsa)
            self.originate_lsa(f"neighbor {nbr} up", trigger=trigger)
        else:
            self.dv_recompute(f"neighbor {nbr} up", trigger=trigger, force_advertise=True)

    def neighbor_down(self, nbr: str, reason: str, trigger: dict):
        if nbr not in self.up:
            return
        self.up.discard(nbr)
        self.log(f"NEIGHBOR {nbr} DOWN ({reason}) event={trigger['id']}")
        if self.mode == "ls":
            self.originate_lsa(f"neighbor {nbr} down", trigger=trigger)
        else:
            self.dv_vectors.pop(nbr, None)
            self.dv_recompute(f"neighbor {nbr} down", trigger=trigger)

    def on_ctrl(self, pkt: Packet, src):
        body = json_object(pkt)
        a, b, state = body.get("a"), body.get("b"), body.get("state")
        event = {"id": body.get("event_id", "ctrl"), "ts": float(body.get("t0", time.time()))}
        applied = False
        if self.id in (a, b) and state in ("down", "up"):
            other = b if self.id == a else a
            if other not in self.nbr_cost:
                self.log(f"WARN CTRL_LINK_STATE for {a}-{b}: {other} is not my neighbor")
            elif state == "down":
                self.log(f"CTRL link {a}<->{b} set DOWN by {pkt.src_vip} event={event['id']}")
                self.admin_down.add(other)
                self.neighbor_down(other, "CTRL_LINK_STATE down", event)
                applied = True
            else:
                self.log(f"CTRL link {a}<->{b} set UP by {pkt.src_vip} event={event['id']}")
                self.admin_down.discard(other)
                self.last_hello.pop(other, None)
                applied = True
        reply = {"ctrl_ack": body.get("event_id"), "router": self.id, "applied": applied}
        self.send(MsgType.ACK, pkt.src_vip, reply, src)

    # ------------------------------------------------------------ link state
    def originate_lsa(self, reason: str, trigger: Optional[dict] = None, quiet: bool = False):
        self.my_seq = max(self.my_seq + 1, int(time.time() * 1000))
        lsa = {
            "origin": self.id, "seq": self.my_seq,
            "links": {n: self.nbr_cost[n] for n in sorted(self.up)},
            "prefixes": [self.cfg.prefix],
            "trigger": trigger or self.trigger,
        }
        if not quiet:
            self.log(f"LSA originate seq={self.my_seq} ({reason}) links={lsa['links']}")
        self.install_lsa(lsa, None)

    def install_lsa(self, lsa: dict, from_nbr: Optional[str]):
        origin, seq = lsa["origin"], int(lsa["seq"])
        cur = self.lsdb.get(origin)
        if cur is not None and seq <= int(cur.lsa["seq"]):
            if seq < int(cur.lsa["seq"]) and from_nbr:
                self.send_to_nbr(from_nbr, MsgType.LSA, cur.lsa)  # neighbor is behind
            return
        changed = (cur is None or cur.lsa["links"] != lsa["links"]
                   or cur.lsa["prefixes"] != lsa["prefixes"])
        self.lsdb[origin] = LsdbEntry(lsa, time.time())
        for nbr in sorted(self.up):
            if nbr != from_nbr:
                self.send_to_nbr(nbr, MsgType.LSA, lsa)
        if changed:
            self.run_spf(lsa.get("trigger") or self.trigger, f"LSA {origin} seq={seq}")

    def age_lsdb(self):
        now = time.time()
        stale = [o for o, e in self.lsdb.items()
                 if o != self.id and now - e.received > self.t["lsa_max_age"]]
        for origin in stale:
            del self.lsdb[origin]
            self.log(f"LSA {origin} aged out")
        if stale:
            self.run_spf({"id": f"{self.id}-age", "ts": now}, "LSA aged out")

    def run_spf(self, trigger: dict, cause: str):
        t0 = time.perf_counter()
        links = {o: e.lsa["links"] for o, e in self.lsdb.items()}
        # two-way check: use u->v only if v also reports v->u
        graph = {u: {v: int(c) for v, c in nbrs.items() if u in links.get(v, {})}
                 for u, nbrs in links.items()}
        dist, first_hop = dijkstra(graph, self.id)
        routes: Dict[str, Route] = {}
        for origin, entry in self.lsdb.items():
            if origin != self.id and origin in dist:
                for prefix in entry.lsa["prefixes"]:
                    routes[prefix] = Route(first_hop[origin], dist[origin])
        spf_ms = (time.perf_counter() - t0) * 1000
        self.install_routes(routes, trigger, f"{cause}; dijkstra {spf_ms:.3f} ms")

    # ------------------------------------------------------- distance vector
    def on_dv(self, body: dict, nbr: str):
        raw = body.get("vector")
        if not isinstance(raw, dict):
            raise ValueError("vector must be an object")
        vector = {}
        for prefix, cost in raw.items():
            ipaddress.IPv4Network(prefix)
            if not isinstance(cost, int) or isinstance(cost, bool) or cost < 0:
                raise ValueError(f"bad cost {cost!r} for {prefix}")
            vector[prefix] = min(cost, self.inf)
        trigger = body.get("trigger")
        if not (isinstance(trigger, dict) and isinstance(trigger.get("ts"), (int, float))):
            body["trigger"] = None
        if self.dv_vectors.get(nbr) == vector:
            return
        self.dv_vectors[nbr] = vector
        if nbr in self.up:
            self.dv_recompute(f"DV from {nbr}", trigger=body.get("trigger"))

    def dv_recompute(self, cause: str, trigger: Optional[dict] = None,
                     force_advertise: bool = False):
        t0 = time.perf_counter()
        costs = {n: self.nbr_cost[n] for n in self.up}
        vectors = {n: v for n, v in self.dv_vectors.items() if n in self.up}
        table = bellman_ford([self.cfg.prefix], costs, vectors, self.inf)
        routes = {p: Route(nh, c) for p, (c, nh) in table.items() if nh != LOCAL}
        bf_ms = (time.perf_counter() - t0) * 1000
        changed = self.install_routes(routes, trigger or self.trigger,
                                      f"{cause}; bellman-ford {bf_ms:.3f} ms")
        if changed or force_advertise:
            self.dv_advertise()

    def dv_advertise(self):
        for nbr in sorted(self.up):
            vector = {self.cfg.prefix: 0}
            for prefix, route in self.routes.items():
                if route.next_hop in (LOCAL, HOST):
                    continue
                poisoned = self.poisoned_reverse and route.next_hop == nbr
                vector[prefix] = self.inf if poisoned else route.cost
            flags = FLAG_POISONED_REVERSE if self.poisoned_reverse else 0
            self.send_to_nbr(nbr, MsgType.DV,
                             {"origin": self.id, "vector": vector, "trigger": self.trigger},
                             flags=flags)

    # --------------------------------------------------------- route table
    def install_routes(self, routes: Dict[str, Route], trigger: dict, cause: str) -> bool:
        routes = dict(routes)
        routes[self.cfg.prefix] = Route(LOCAL, 0)
        for vip in self.local_hosts:
            routes[f"{vip}/32"] = Route(HOST, 0)
        if routes == self.routes:
            return False
        old = self.routes
        self.routes = routes
        self.trigger = trigger
        conv_ms = (time.time() - float(trigger["ts"])) * 1000
        changes = []
        for prefix in sorted(set(old) | set(routes)):
            a, b = old.get(prefix), routes.get(prefix)
            if a != b:
                fmt = lambda r: "-" if r is None else f"{r.next_hop}/{r.cost}"
                changes.append(f"{prefix}:{fmt(a)}->{fmt(b)}")
        self.log(f"ROUTE_UPDATE event={trigger['id']} convergence_ms={conv_ms:.1f} "
                 f"cause=[{cause}] changes={len(changes)}")
        for c in changes:
            self.log(f"    {c}")
        self.write_routes()
        return True

    def write_routes(self):
        if not self.state_dir:
            return
        lines = [f"# {self.id} ({self.mode}) routing table @ {time.strftime('%H:%M:%S')}"]
        lines += [f"{p:<18} via {r}" for p, r in sorted(self.routes.items())]
        path = self.state_dir / f"{self.id}.routes.txt"
        tmp = path.with_suffix(".tmp")
        try:
            tmp.write_text("\n".join(lines) + "\n")
            os.replace(tmp, path)
        except OSError as e:
            self.log(f"WARN cannot write {path}: {e}")

    # ---------------------------------------------------------- data plane
    def on_routed(self, pkt: Packet, src, from_router: Optional[str]):
        body = pkt.try_json()
        traced = isinstance(body, dict) and isinstance(body.get("trace"), list) \
            and pkt.msg_type in (MsgType.DATA, MsgType.ACK)
        if traced:
            body["trace"].append(self.id)
        ttl = pkt.ttl - 1
        if ttl <= 0:
            self.stats["dropped"] += 1
            self.log(f"TTL expired: {describe(pkt)} from {from_router or src}")
            if pkt.msg_type == MsgType.DATA:  # never answer an ACK/TRACE with a TRACE
                reply = {"router": self.id, "router_vip": self.cfg.vip,
                         "probe": (body or {}).get("probe") if isinstance(body, dict) else None,
                         "trace": [self.id]}
                self.originate(MsgType.TRACE_TTL_EXCEEDED, pkt.src_vip, reply)
            return
        frame = repack(pkt, self.key, ttl=ttl, payload=body if traced else None)
        self.forward(pkt, frame, ttl)

    def originate(self, msg_type: int, dst_vip: str, payload):
        frame = pack_packet(msg_type, self.cfg.vip, dst_vip, payload, self.key,
                            ttl=self.topo.default_ttl, max_payload=self.topo.max_payload)
        self.forward(unpack_packet(frame, self.key), frame, self.topo.default_ttl)

    def forward(self, pkt: Packet, frame: bytes, out_ttl: int):
        match = longest_prefix_match(pkt.dst_vip, self.routes)
        if match is None:
            self.stats["dropped"] += 1
            self.log(f"NO ROUTE to {pkt.dst_vip}: dropped {describe(pkt)}")
            return
        net, route = match
        if route.next_hop == HOST:
            addr, where = self.local_hosts[pkt.dst_vip], f"host {pkt.dst_vip}"
        elif route.next_hop == LOCAL:
            self.stats["dropped"] += 1
            if pkt.dst_vip != self.cfg.vip:
                self.log(f"HOST UNREACHABLE {pkt.dst_vip} in {net}: dropped {describe(pkt)}")
            return
        else:
            addr, where = self.nbr_addr[route.next_hop], route.next_hop
        self.stats["forwarded"] += 1
        self.log(f"FWD {pkt.type_name} {pkt.src_vip}->{pkt.dst_vip} ttl={out_ttl} "
                 f"match {net} -> {where}")
        self.send_raw(frame, addr, pkt.msg_type)


def main(argv=None):
    ap = argparse.ArgumentParser(description="P6 Mini Internet overlay router")
    ap.add_argument("--node", required=True, help="router id, e.g. R1")
    ap.add_argument("--config", default=None, help="path to topology.json")
    ap.add_argument("--mode", choices=["ls", "dv"], default="ls")
    ap.add_argument("--poisoned-reverse", action="store_true", help="DV: advertise infinity back to the next hop")
    ap.add_argument("--state-dir", default=None, help="write <node>.routes.txt here on every change")
    args = ap.parse_args(argv)

    topo = load_topology(args.config)
    state_dir = Path(args.state_dir) if args.state_dir else None
    if state_dir:
        state_dir.mkdir(parents=True, exist_ok=True)
    router = Router(topo, args.node, args.mode, args.poisoned_reverse, state_dir)

    def _term(*_):
        router.stop()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)
    router.run()


if __name__ == "__main__":
    main()
