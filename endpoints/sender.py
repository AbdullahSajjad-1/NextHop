#!/usr/bin/env python3
"""P6 sender ("emitter").

    python3 endpoints/sender.py --send "Hello Mini Internet"       # DATA + wait for ACK
    python3 endpoints/sender.py --send "x" --count 50 --interval 0.1   # simple loss/RTT run
    python3 endpoints/sender.py --traceroute                        # TTL = 1, 2, ... probes
    python3 endpoints/sender.py --send-file photo.jpg               # chunks, ACKs, SHA-256
    python3 endpoints/sender.py --break-link R3 R6                  # CTRL_LINK_STATE down
    python3 endpoints/sender.py --restore-link R3 R6                # CTRL_LINK_STATE up
    python3 endpoints/sender.py --send-tampered "evil"              # frame with a forged HMAC
"""
from __future__ import annotations

import argparse
import csv
import errno
import socket
import statistics
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import load_topology  # noqa: E402
from endpoints.filetransfer import send_file  # noqa: E402
from common.protocol import (  # noqa: E402
    FLAG_REQUIRES_ACK, MsgType, ProtocolError, pack_packet, unpack_packet,
)


class Sender:
    def __init__(self, topo, name: str, dst_vip: str, control: bool = False):
        self.topo = topo
        self.me = topo.endpoints[name]
        self.gateway_id = self.me.router
        self.gateway = topo.routers[self.me.router].addr
        self.dst = dst_vip
        self.key = topo.hmac_key
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # No SO_REUSEADDR: on Linux a second sender could then share the port and take the ACKs.
        try:
            self.sock.bind(self.me.addr)
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise SystemExit(f"cannot use {self.me.ip}: {e.strerror}")
            if not control:
                raise SystemExit(f"{self.me.ip}:{self.me.port} is in use: is another sender still running?")
            # Routers answer a control command directly, so it works from any port. This lets
            # you cut a link in one terminal while a file transfer runs in another.
            self.sock.bind((self.me.ip, 0))

    def frame(self, msg_type, payload, ttl=None, flags=0, key=None, dst=None):
        return pack_packet(msg_type, self.me.vip, dst or self.dst, payload, key or self.key,
                           ttl=self.topo.default_ttl if ttl is None else ttl, flags=flags,
                           max_payload=self.topo.max_payload)

    def recv(self, timeout: float, want):
        """Wait up to timeout for a verified packet where want(pkt, body) is true."""
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                return None
            self.sock.settimeout(left)
            try:
                frame, _ = self.sock.recvfrom(65535)
            except socket.timeout:
                return None
            try:
                pkt = unpack_packet(frame, self.key, self.topo.max_payload)
            except ProtocolError as e:
                print(f"  (dropped bad frame: {e.reason})")
                continue
            body = pkt.try_json()
            if isinstance(body, dict) and want(pkt, body):
                return pkt, body

    # ------------------------------------------------------------------ send
    def send(self, text: str, count: int, interval: float, timeout: float, retries: int,
             csv_path=None) -> int:
        run = uuid.uuid4().hex[:6]
        rtts, acked, rows = [], 0, []
        for i in range(1, count + 1):
            seq = f"{run}-{i}"
            got = None
            for attempt in range(retries + 1):
                payload = {"msg": text, "seq": seq, "sent_ts": time.time(), "trace": []}
                t0 = time.perf_counter()
                self.sock.sendto(self.frame(MsgType.DATA, payload, flags=FLAG_REQUIRES_ACK),
                                 self.gateway)
                got = self.recv(timeout, lambda p, b: p.msg_type in
                                (MsgType.ACK, MsgType.DEST_UNREACHABLE, MsgType.TRACE_TTL_EXCEEDED)
                                and b.get("ack_for") == seq)
                rtt = (time.perf_counter() - t0) * 1000
                if got:
                    break
                print(f"  seq {seq}: no ACK within {timeout}s (attempt {attempt + 1})")
            status = got[0].type_name if got else "TIMEOUT"
            path = got[1].get("fwd_path", []) if got else []
            rows.append([i, status, attempt + 1, f"{rtt:.3f}" if got else "", "-".join(path)])
            if got and got[0].msg_type != MsgType.ACK:  # a router reported an error
                body = got[1]
                print(f"{status} for {seq} from {body.get('router')} ({got[0].src_vip})"
                      + (f": code {body['code']} ({body.get('reason')})" if "code" in body else ""))
            elif got:
                pkt, body = got
                rtts.append(rtt)
                acked += 1
                if count == 1 or i <= 3:
                    print(f"ACK for {seq} from {pkt.src_vip}: rtt={rtt:.2f} ms "
                          f"one-way={body.get('one_way_ms') or 0:.2f} ms rx_ttl={body.get('rx_ttl')}")
                    print(f"PATH: {' -> '.join(body.get('fwd_path', []))}")
                    print(f"ACK_PATH: {' -> '.join(body.get('trace', []))}")
            if i < count:
                time.sleep(interval)
        if csv_path:
            with open(csv_path, "w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["seq", "status", "attempts", "rtt_ms", "path"])
                w.writerows(rows)
        if count > 1:
            loss = 100.0 * (count - acked) / count
            avg = statistics.mean(rtts) if rtts else float("nan")
            print(f"SUMMARY sent={count} acked={acked} loss={loss:.1f}% "
                  f"rtt_avg={avg:.2f} ms rtt_min={min(rtts, default=0):.2f} "
                  f"rtt_max={max(rtts, default=0):.2f}")
        return 0 if acked == count else 1

    # ------------------------------------------------------------ traceroute
    def traceroute(self, max_hops: int, timeout: float) -> int:
        print(f"traceroute to {self.dst} via {self.gateway_id}, max {max_hops} hops")
        for ttl in range(1, max_hops + 1):
            payload = {"msg": "traceroute", "probe": ttl, "sent_ts": time.time(), "trace": []}
            t0 = time.perf_counter()
            self.sock.sendto(self.frame(MsgType.DATA, payload, ttl=ttl), self.gateway)
            got = self.recv(timeout, lambda p, b: b.get("probe") == ttl and p.msg_type in
                            (MsgType.TRACE_TTL_EXCEEDED, MsgType.DEST_UNREACHABLE, MsgType.ACK))
            rtt = (time.perf_counter() - t0) * 1000
            if not got:
                print(f"HOP {ttl:2d}  *")
                continue
            pkt, body = got
            if pkt.msg_type == MsgType.TRACE_TTL_EXCEEDED:
                print(f"HOP {ttl:2d}  {body.get('router')} ({pkt.src_vip})  {rtt:.2f} ms")
            elif pkt.msg_type == MsgType.DEST_UNREACHABLE:
                print(f"HOP {ttl:2d}  {body.get('router')} ({pkt.src_vip})  {rtt:.2f} ms  "
                      f"!{body.get('reason')}")
                return 1
            else:
                print(f"HOP {ttl:2d}  {pkt.src_vip} (destination)  {rtt:.2f} ms")
                return 0
        return 1

    # ---------------------------------------------------------- link control
    def link_state(self, a: str, b: str, state: str, timeout: float, retries: int) -> int:
        for r in (a, b):
            if r not in self.topo.routers:
                raise SystemExit(f"unknown router {r}")
        if b not in self.topo.neighbors(a):
            raise SystemExit(f"{a} and {b} are not linked in the topology")
        event_id = f"link-{state}-{a}-{b}-{uuid.uuid4().hex[:6]}"
        t0 = time.time()
        payload = {"a": a, "b": b, "state": state, "event_id": event_id, "t0": t0}
        print(f"CTRL_LINK_STATE {a}<->{b} {state.upper()} event={event_id} t0={t0:.6f}")
        pending = {a, b}
        for attempt in range(retries + 1):
            for r in sorted(pending):
                cfg = self.topo.routers[r]
                self.sock.sendto(self.frame(MsgType.CTRL_LINK_STATE, payload, ttl=1, dst=cfg.vip),
                                 cfg.addr)
            deadline = time.time() + timeout
            while pending and time.time() < deadline:
                got = self.recv(deadline - time.time(), lambda p, b: p.msg_type == MsgType.ACK
                                and b.get("ctrl_ack") == event_id)
                if got:
                    r = got[1].get("router")
                    pending.discard(r)
                    print(f"  {r} confirmed (applied={got[1].get('applied')})")
            if not pending:
                return 0
        print(f"  no confirmation from {', '.join(sorted(pending))}")
        return 1

    def send_tampered(self, text: str, wait: float) -> int:
        payload = {"msg": text, "seq": "tampered", "sent_ts": time.time(), "trace": []}
        # Valid checksum, HMAC from the wrong key: only the HMAC check can catch it.
        frame = self.frame(MsgType.DATA, payload, flags=FLAG_REQUIRES_ACK, key=b"not-the-shared-key")
        self.sock.sendto(frame, self.gateway)
        print(f"sent tampered DATA ({len(frame)} B, forged HMAC) to {self.gateway_id}")
        got = self.recv(wait, lambda p, b: p.msg_type == MsgType.ACK and b.get("ack_for") == "tampered")
        if got:
            print("TAMPER_RESULT: delivered (BAD)")
            return 1
        print(f"TAMPER_RESULT: dropped (no ACK within {wait}s)")
        return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="P6 Mini Internet sender")
    ap.add_argument("--config", default=None)
    ap.add_argument("--name", default="sender", help="endpoint name in topology.json")
    ap.add_argument("--dst", default=None, help="destination VIP (default: the 'receiver' endpoint)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--send", metavar="TEXT")
    g.add_argument("--traceroute", action="store_true")
    g.add_argument("--send-file", metavar="PATH")
    g.add_argument("--break-link", nargs=2, metavar=("A", "B"))
    g.add_argument("--restore-link", nargs=2, metavar=("A", "B"))
    g.add_argument("--send-tampered", metavar="TEXT")
    ap.add_argument("--window", type=int, default=8, help="--send-file: chunks in flight")
    ap.add_argument("--count", type=int, default=1)
    ap.add_argument("--interval", type=float, default=None,
                    help="seconds between packets (default: 0.2 for --send, none for --send-file)")
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--csv", default=None, help="--send: one row per packet; --send-file: one row of totals")
    ap.add_argument("--max-hops", type=int, default=None)
    args = ap.parse_args(argv)

    topo = load_topology(args.config)
    dst = args.dst or topo.endpoints["receiver"].vip
    s = Sender(topo, args.name, dst, control=bool(args.break_link or args.restore_link))
    if args.send is not None:
        return s.send(args.send, args.count, 0.2 if args.interval is None else args.interval,
                      args.timeout, args.retries, args.csv)
    if args.send_file:
        stats = send_file(s, args.send_file, window=max(1, args.window), timeout=args.timeout,
                          interval=args.interval or 0.0)
        if args.csv:
            with open(args.csv, "w", newline="") as f:
                w = csv.DictWriter(f, list(stats))
                w.writeheader()
                w.writerow(stats)
        return 0 if stats["sha_ok"] else 1
    if args.traceroute:
        return s.traceroute(args.max_hops or topo.default_ttl, min(args.timeout, 1.0))
    if args.break_link:
        return s.link_state(*args.break_link, "down", 1.0, args.retries)
    if args.restore_link:
        return s.link_state(*args.restore_link, "up", 1.0, args.retries)
    return s.send_tampered(args.send_tampered, 1.5)


if __name__ == "__main__":
    sys.exit(main())
