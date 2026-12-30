#!/usr/bin/env python3
"""P6 overlay router: one UDP socket, HELLO keepalives, routing and hop-by-hop forwarding.

    python3 router/node.py --node R1 --config config/topology.json --mode ls
    python3 router/node.py --node R1 --config config/topology.json --mode dv --poisoned-reverse

This file is the router itself: socket, neighbors, forwarding. The two routing
algorithms plug in through the same five calls (start, neighbor_up,
neighbor_down, receive, tick): see linkstate.py and distvector.py.
"""
from __future__ import annotations

import argparse
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Dict, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import Topology, load_topology  # noqa: E402
from common.protocol import (  # noqa: E402
    BadHMAC, MsgType, Packet, ProtocolError, Unreachable, describe, pack_packet, repack,
    unpack_packet,
)
from common.telemetry import TelemetryClient  # noqa: E402
from router.distvector import DistanceVector  # noqa: E402
from router.events import EventLog, LineWriter  # noqa: E402
from router.linkstate import LinkState  # noqa: E402
from router.ratelimit import RateLimiter  # noqa: E402
from router.tables import HOST, LOCAL, ForwardingTable, Route  # noqa: E402
from router.timers import Periodic  # noqa: E402

TICK = 0.05  # seconds between passes of the timer thread


def json_object(pkt: Packet) -> dict:
    """Decode a control payload that must be a JSON object (raises ValueError otherwise)."""
    body = pkt.json()
    if not isinstance(body, dict):
        raise ValueError("payload is not a JSON object")
    return body


def packet_id(body) -> str:
    """The name the sender gave this packet. Its ACK or error reply carries the same one."""
    if not isinstance(body, dict):
        return ""
    if body.get("probe") is not None:
        return f"probe-{body['probe']}"[:40]
    return str(body.get("seq") or body.get("ack_for") or "")[:40]


class Router:
    def __init__(self, topo: Topology, rid: str, mode: str, poisoned_reverse: bool = False,
                 state_dir: Optional[Path] = None, sock=None, telemetry: bool = False):
        if rid not in topo.routers:
            raise SystemExit(f"unknown router {rid}; config has {', '.join(topo.routers)}")
        self.topo = topo
        self.id = rid
        self.cfg = topo.routers[rid]
        self.mode = mode
        self.state_dir = state_dir
        self.key = topo.hmac_key
        self.t = topo.timers

        self.nbr_cost: Dict[str, int] = topo.neighbors(rid)
        self.nbr_addr = {n: topo.routers[n].addr for n in self.nbr_cost}
        self.addr_to_router = topo.router_by_addr()
        self.local_hosts = {vip: ep.addr for vip, ep in topo.endpoints_on(rid).items()}

        self.lock = threading.RLock()  # receive thread and timer thread share all state below
        self.running = True
        self.last_hello: Dict[str, float] = {}  # monotonic time of the last HELLO per neighbor
        self.up: set = set()
        self.admin_down: set = set()
        self.pending_up: Dict[str, dict] = {}  # restore events waiting for the first HELLO
        self.routes: Dict[str, Route] = {}
        self.fib = ForwardingTable({})
        self.trigger = {"id": f"{rid}-boot", "ts": time.time()}  # event behind the current table

        # {type: [messages, bytes]}; "triggered" is the part of tx caused by a change,
        # so tx minus triggered is the cost of keeping a quiet network alive.
        self.stats = {"tx": {}, "rx": {}, "triggered": {}, "dropped": 0, "forwarded": 0,
                      "rate_limited": 0}
        self.snapshot_due = False
        self.routes_unsaved = False
        self.flush_lock = threading.Lock()
        self.text_log = LineWriter(sys.stdout)
        self.events = EventLog(rid, state_dir / f"{rid}.events.jsonl" if state_dir else None)

        self.hello_timer = Periodic(self.t["hello_interval"])
        self.stats_timer = Periodic(self.t["stats_interval"], first_in=self.t["stats_interval"])
        self.routing = LinkState(self) if mode == "ls" else DistanceVector(self, poisoned_reverse)

        self.limiter = RateLimiter([*self.addr_to_router, *(e.addr for e in topo.endpoints.values())],
                                   topo.rate_limit, topo.stranger_limit)
        self.limit_logged = 0.0

        self.sock = sock or self.open_socket()

        self.telemetry = None
        if telemetry:
            if not topo.monitor:
                raise SystemExit("--telemetry needs a 'monitor' entry in the config")
            self.telemetry = TelemetryClient(topo.monitor, self.lock, self.telemetry_state)
            self.events.sink = self.telemetry.send

    def telemetry_state(self) -> dict:
        return {"t": time.time(), "router": self.id, "kind": "state", "mode": self.mode, "up": sorted(self.up),
                "routes": {p: [r.next_hop, r.cost] for p, r in self.routes.items()}}

    def tell(self, kind: str, src: str, dst: str, **fields):
        """Report what happened to one packet, for the dashboard only. Not written to the event
        file, so experiments are unaffected. Skipped when the queue is half full: a busy data
        plane must not push routing events out of it."""
        if self.telemetry and len(self.telemetry.queue) < 500:
            self.telemetry.send({"t": time.time(), "router": self.id, "kind": kind,
                                 "src": src, "dst": dst, **fields})

    def tell_drop(self, pkt: Packet, reason: str, body=None):
        self.tell("drop", pkt.src_vip, pkt.dst_vip, reason=reason, type=pkt.type_name,
                  id=packet_id(body), ttl=pkt.ttl)

    def open_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(self.cfg.addr)
        sock.settimeout(0.5)
        return sock

    # ------------------------------------------------------------------ utils
    def log(self, msg: str):
        """Stamp the line now; flush() writes it within one tick."""
        now = time.time()
        stamp = time.strftime("%H:%M:%S", time.localtime(now)) + f".{int(now * 1000) % 1000:03d}"
        self.text_log.add(f"{stamp} [{self.id}] {msg}")

    def flush(self):
        """Write queued output. Never called with the state lock held, so it cannot delay routing."""
        with self.flush_lock:
            self.text_log.flush()
            self.events.flush()
            if self.routes_unsaved:
                self.routes_unsaved = False
                self.write_routes()

    def _count(self, counter: str, msg_type: int, nbytes: int):
        c = self.stats[counter].setdefault(MsgType(msg_type).name, [0, 0])
        c[0] += 1
        c[1] += nbytes

    def send_raw(self, frame: bytes, addr: Tuple[str, int], msg_type: int, triggered: bool = False):
        try:
            self.sock.sendto(frame, addr)
        except OSError as e:
            self.log(f"WARN sendto {addr} failed: {e}")
            return
        self._count("tx", msg_type, len(frame))
        if triggered:
            self._count("triggered", msg_type, len(frame))

    def send_to_nbr(self, nbr: str, msg_type: int, payload, flags: int = 0, triggered: bool = False):
        """One control message over one link (TTL 1: control messages never travel further)."""
        frame = pack_packet(msg_type, self.cfg.vip, self.topo.routers[nbr].vip, payload, self.key,
                            ttl=1, flags=flags, max_payload=self.topo.max_payload)
        self.send_raw(frame, self.nbr_addr[nbr], msg_type, triggered)

    # ------------------------------------------------------------- lifecycle
    def run(self):
        self.log(f"starting mode={self.mode}"
                 f"{' poisoned-reverse' if getattr(self.routing, 'poisoned_reverse', False) else ''} "
                 f"bind={self.cfg.ip}:{self.cfg.port} vip={self.cfg.vip} prefix={self.cfg.prefix} "
                 f"neighbors={','.join(f'{n}({c})' for n, c in sorted(self.nbr_cost.items()))}")
        with self.lock:
            self.routing.start()
        if self.telemetry:
            self.telemetry.start()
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
            if not self.limiter.allow(src):
                self.on_rate_limited(src)
                continue
            try:
                self.handle_frame(frame, src)
            except Exception as e:  # last line of defence: log, keep routing
                self.log(f"ERROR handling frame from {src}: {type(e).__name__}: {e}")

    def on_rate_limited(self, src):
        """Count every dropped frame, but log once a second: the log must not become the flood."""
        self.stats["rate_limited"] += 1
        now = time.monotonic()
        if now - self.limit_logged >= 1:
            self.limit_logged = now
            self.log(f"SECURITY WARNING: rate limit reached by {src[0]}:{src[1]}, "
                     f"{self.stats['rate_limited']} frames dropped so far")

    def stop(self, *_):
        if not self.running:
            return
        self.running = False
        if self.telemetry:
            self.telemetry.stop()
        self.log_stats("final")
        self.log("stopped")
        self.flush()
        try:
            self.sock.close()
        except OSError:
            pass

    def timer_loop(self):
        while self.running:
            try:
                with self.lock:
                    self.tick(time.monotonic())
                self.flush()
            except Exception as e:  # never let the keepalive thread die
                self.log(f"ERROR in timer thread: {type(e).__name__}: {e}")
            time.sleep(TICK)

    def tick(self, now: float):
        """One pass of the timer thread: HELLOs, dead neighbors, routing timers, counters."""
        if self.hello_timer.due(now):
            self.send_hellos()
        for nbr in sorted(self.up):
            if now - self.last_hello[nbr] > self.t["dead_interval"]:
                self.neighbor_down(nbr, f"no HELLO for {self.t['dead_interval']:.1f}s",
                                   {"id": f"{self.id}-timeout-{nbr}", "ts": time.time()})
        self.routing.tick(now)
        if self.stats_timer.due(now):
            self.log_stats("periodic")
        if self.snapshot_due:
            self.snapshot_due = False
            self.events.emit("snapshot", cpu_s=time.process_time(), **self.stats)

    def send_hellos(self):
        for nbr in sorted(self.nbr_cost):
            if nbr not in self.admin_down:
                self.send_hello(nbr)

    def send_hello(self, nbr: str):
        self.send_to_nbr(nbr, MsgType.HELLO, {"router": self.id, "heard": sorted(self.up)})

    def log_stats(self, label: str):
        tx = " ".join(f"{k}={v[0]}/{v[1]}B" for k, v in sorted(self.stats["tx"].items()))
        rx = " ".join(f"{k}={v[0]}/{v[1]}B" for k, v in sorted(self.stats["rx"].items()))
        self.log(f"STATS {label} tx[{tx}] rx[{rx}] forwarded={self.stats['forwarded']} "
                 f"dropped={self.stats['dropped']} rate_limited={self.stats['rate_limited']}")

    # -------------------------------------------------------------- receive
    def handle_frame(self, frame: bytes, src: Tuple[str, int]):
        try:
            pkt = unpack_packet(frame, self.key, self.topo.max_payload)
        except BadHMAC as e:
            h = e.header
            self.stats["dropped"] += 1
            self.log(f"SECURITY WARNING: dropped frame from {src[0]}:{src[1]}: {e.reason} "
                     f"(claims type=0x{h.get('msg_type', 0):02x} {h.get('src_vip')}->{h.get('dst_vip')})")
            self.tell("drop", h["src_vip"], h["dst_vip"], reason="forged")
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
        elif t in (MsgType.LSA, MsgType.DV):
            # Ignore the other algorithm's messages and anyone who is not a neighbor.
            if t == self.routing.msg_type and from_router in self.nbr_cost:
                self.routing.receive(json_object(pkt), from_router)
        elif t == MsgType.CTRL_LINK_STATE:
            self.on_ctrl(pkt, src)
        else:  # DATA, ACK, TRACE_TTL_EXCEEDED, DEST_UNREACHABLE travel hop by hop
            self.on_routed(pkt, src, from_router)

    # ------------------------------------------------------------ neighbors
    def on_hello(self, pkt: Packet, from_router: Optional[str], src):
        claimed = json_object(pkt).get("router")
        if claimed != from_router or claimed not in self.nbr_cost:
            self.log(f"WARN ignoring HELLO claiming {claimed!r} from {src[0]}:{src[1]}")
            return
        self.last_hello[claimed] = time.monotonic()
        if claimed not in self.up:
            self.neighbor_up(claimed)

    def neighbor_up(self, nbr: str):
        # After a restore command the event is that command, not this HELLO, so the
        # measured recovery time includes the wait for the neighbor to be heard.
        trigger = self.pending_up.pop(nbr, None) or {"id": f"{self.id}-up-{nbr}", "ts": time.time()}
        self.up.add(nbr)
        self.log(f"NEIGHBOR {nbr} UP (cost {self.nbr_cost[nbr]}) event={trigger['id']}")
        self.events.emit("neighbor", nbr=nbr, state="up", reason="hello", event=trigger["id"])
        self.send_hello(nbr)
        self.routing.neighbor_up(nbr, trigger)

    def neighbor_down(self, nbr: str, reason: str, trigger: dict):
        if nbr not in self.up:
            return
        self.up.discard(nbr)
        self.log(f"NEIGHBOR {nbr} DOWN ({reason}) event={trigger['id']}")
        self.events.emit("neighbor", nbr=nbr, state="down", reason=reason, event=trigger["id"])
        self.routing.neighbor_down(nbr, trigger)

    def on_ctrl(self, pkt: Packet, src):
        """Cut or restore one of my links on command, then confirm to the controller."""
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
                self.pending_up.pop(other, None)
                self.neighbor_down(other, "CTRL_LINK_STATE down", event)
                applied = True
            else:
                self.log(f"CTRL link {a}<->{b} set UP by {pkt.src_vip} event={event['id']}")
                self.admin_down.discard(other)
                if other not in self.up:
                    self.pending_up[other] = event
                applied = True
        reply = {"ctrl_ack": body.get("event_id"), "router": self.id, "applied": applied}
        frame = pack_packet(MsgType.ACK, self.cfg.vip, pkt.src_vip, reply, self.key, ttl=1,
                            max_payload=self.topo.max_payload)
        self.send_raw(frame, src, MsgType.ACK)

    # --------------------------------------------------------- route table
    def install_routes(self, routes: Dict[str, Route], trigger: dict, cause: str) -> bool:
        """Replace the routing table; log, time and record the change. False if nothing changed."""
        routes = dict(routes)
        routes[self.cfg.prefix] = Route(LOCAL, 0)
        for vip in self.local_hosts:
            routes[f"{vip}/32"] = Route(HOST, 0)
        if routes == self.routes:
            return False
        old, self.routes = self.routes, routes
        self.fib = ForwardingTable(routes)
        self.trigger = trigger
        conv_ms = (time.time() - float(trigger["ts"])) * 1000
        changed = [p for p in sorted(set(old) | set(routes)) if old.get(p) != routes.get(p)]
        self.log(f"ROUTE_UPDATE event={trigger['id']} convergence_ms={conv_ms:.1f} "
                 f"cause=[{cause}] changes={len(changed)}")
        for p in changed:
            before, after = ("-" if r is None else f"{r.next_hop}/{r.cost}"
                             for r in (old.get(p), routes.get(p)))
            self.log(f"    {p}:{before}->{after}")
        self.events.emit("route_update", event=trigger["id"], convergence_ms=round(conv_ms, 3),
                         changes={p: [routes[p].next_hop, routes[p].cost] if p in routes else None
                                  for p in changed})
        self.routes_unsaved = True
        return True

    def write_routes(self):
        if not self.state_dir:
            return
        routes = self.routes  # replaced as a whole on every change, never edited in place
        lines = [f"# {self.id} ({self.mode}) routing table @ {time.strftime('%H:%M:%S')}"]
        lines += [f"{p:<18} via {r}" for p, r in sorted(routes.items())]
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
            self.tell_drop(pkt, "ttl", body)
            self.reply_error(pkt, MsgType.TRACE_TTL_EXCEEDED)
            return
        self.forward(pkt, repack(pkt, self.key, ttl=ttl, payload=body if traced else None), ttl, body)

    def forward(self, pkt: Packet, frame: bytes, out_ttl: int, body=None):
        match = self.fib.lookup(pkt.dst_vip)
        if match is None:
            self.stats["dropped"] += 1
            self.log(f"NO ROUTE to {pkt.dst_vip}: dropped {describe(pkt)}")
            self.tell_drop(pkt, "no_route", body)
            self.reply_error(pkt, MsgType.DEST_UNREACHABLE, Unreachable.NO_ROUTE)
            return
        net, route = match
        if route.next_hop == LOCAL:
            self.stats["dropped"] += 1
            if pkt.dst_vip != self.cfg.vip:
                self.log(f"HOST UNREACHABLE {pkt.dst_vip} in {net}: dropped {describe(pkt)}")
                self.tell_drop(pkt, "no_host", body)
                self.reply_error(pkt, MsgType.DEST_UNREACHABLE, Unreachable.NO_SUCH_HOST)
            return
        if route.next_hop == HOST:
            addr, where = self.local_hosts[pkt.dst_vip], f"host {pkt.dst_vip}"
        else:
            addr, where = self.nbr_addr[route.next_hop], route.next_hop
        self.stats["forwarded"] += 1
        self.log(f"FWD {pkt.type_name} {pkt.src_vip}->{pkt.dst_vip} ttl={out_ttl} "
                 f"match {net} -> {where}")
        self.send_raw(frame, addr, pkt.msg_type)
        if self.telemetry:  # without a dashboard, do not even prepare the report
            self.tell("forward", pkt.src_vip, pkt.dst_vip, type=pkt.type_name, id=packet_id(body),
                      match=str(net), ttl=out_ttl,
                      to=route.next_hop if route.next_hop != HOST else pkt.dst_vip)

    def reply_error(self, pkt: Packet, msg_type: int, code: Optional[Unreachable] = None):
        """Tell the source why its packet died. Only DATA earns an error, so errors cannot
        cause more errors (the same rule ICMP has)."""
        if pkt.msg_type != MsgType.DATA:
            return
        body = pkt.try_json()
        body = body if isinstance(body, dict) else {}
        reply = {"router": self.id, "router_vip": self.cfg.vip, "dst": pkt.dst_vip,
                 "ack_for": body.get("seq"), "probe": body.get("probe"), "trace": [self.id]}
        if code is not None:
            reply.update(code=int(code), reason=code.text)
        frame = pack_packet(msg_type, self.cfg.vip, pkt.src_vip, reply, self.key,
                            ttl=self.topo.default_ttl, max_payload=self.topo.max_payload)
        self.forward(unpack_packet(frame, self.key), frame, self.topo.default_ttl, reply)


def main(argv=None):
    ap = argparse.ArgumentParser(description="P6 Mini Internet overlay router")
    ap.add_argument("--node", required=True, help="router id, e.g. R1")
    ap.add_argument("--config", default=None, help="path to topology.json")
    ap.add_argument("--mode", choices=["ls", "dv"], default="ls")
    ap.add_argument("--poisoned-reverse", action="store_true", help="DV: advertise infinity back to the next hop")
    ap.add_argument("--state-dir", default=None,
                    help="write <node>.routes.txt and <node>.events.jsonl here")
    ap.add_argument("--telemetry", action="store_true", help="stream events to the monitor")
    args = ap.parse_args(argv)

    topo = load_topology(args.config)
    state_dir = Path(args.state_dir) if args.state_dir else None
    if state_dir:
        state_dir.mkdir(parents=True, exist_ok=True)
    router = Router(topo, args.node, args.mode, args.poisoned_reverse, state_dir,
                    telemetry=args.telemetry)

    def _term(*_):
        router.stop()
        sys.exit(0)

    def _snapshot(*_):  # only set a flag here; the timer thread does the work under the lock
        router.snapshot_due = True

    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)
    if hasattr(signal, "SIGUSR1"):  # not on Windows
        signal.signal(signal.SIGUSR1, _snapshot)
    router.run()


if __name__ == "__main__":
    main()
