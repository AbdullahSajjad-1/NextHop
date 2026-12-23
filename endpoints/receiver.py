#!/usr/bin/env python3
"""P6 receiver: accepts DATA from its gateway router, prints it and ACKs the sender.

    python3 endpoints/receiver.py --config config/topology.json [--name receiver]
"""
from __future__ import annotations

import argparse
import signal
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import load_topology  # noqa: E402
from common.protocol import (  # noqa: E402
    BadHMAC, MsgType, ProtocolError, pack_packet, unpack_packet,
)
from endpoints.filetransfer import FileReceiver  # noqa: E402


def log(name: str, msg: str):
    now = time.time()
    stamp = time.strftime("%H:%M:%S", time.localtime(now)) + f".{int(now * 1000) % 1000:03d}"
    print(f"{stamp} [{name}] {msg}", flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description="P6 Mini Internet receiver")
    ap.add_argument("--config", default=None)
    ap.add_argument("--name", default="receiver", help="endpoint name in topology.json")
    ap.add_argument("--out", default="received", help="folder for received files")
    args = ap.parse_args(argv)
    files = FileReceiver(args.out)

    topo = load_topology(args.config)
    me = topo.endpoints[args.name]
    gateway = topo.routers[me.router].addr
    key = topo.hmac_key

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(me.addr)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    log(args.name, f"listening on {me.ip}:{me.port} vip={me.vip} gateway={me.router}")

    received = 0

    def reply(pkt, ack: dict):
        sock.sendto(pack_packet(MsgType.ACK, me.vip, pkt.src_vip, ack, key,
                                ttl=topo.default_ttl, max_payload=topo.max_payload), gateway)

    def answer(pkt):
        """ACK one DATA packet. Raises on a payload that makes no sense."""
        nonlocal received
        body = pkt.try_json()
        if not isinstance(body, dict):
            body = {"msg": pkt.payload.decode("utf-8", "replace"), "trace": []}
        if "file" in body:
            result = files.handle(pkt.src_vip, body["file"])
            reply(pkt, {"ack_for": body.get("seq"), "trace": [], **result})
            return
        trace = [str(hop) for hop in body.get("trace", [])]
        sent_ts = body.get("sent_ts")
        latency_ms = (time.time() - float(sent_ts)) * 1000 if sent_ts else None
        received += 1
        reply(pkt, {"ack_for": body.get("seq"), "probe": body.get("probe"), "msg": body.get("msg"),
                    "fwd_path": trace, "rx_ttl": pkt.ttl, "one_way_ms": latency_ms,
                    "sent_ts": sent_ts, "trace": []})
        # Log after answering: writing the line must not count as network latency.
        lat = f"{latency_ms:.2f} ms" if latency_ms is not None else "n/a"
        kind = f"probe ttl={body['probe']}" if body.get("probe") is not None else "DATA"
        log(args.name, f"RECV {kind} #{received} from {pkt.src_vip}: msg={body.get('msg')!r} "
                       f"path={' -> '.join(trace) or '?'} ttl_remaining={pkt.ttl} latency={lat}")

    while True:
        frame, src = sock.recvfrom(65535)
        try:
            pkt = unpack_packet(frame, key, topo.max_payload)
        except BadHMAC as e:
            log(args.name, f"SECURITY WARNING: dropped frame from {src[0]}:{src[1]}: {e.reason}")
            continue
        except ProtocolError as e:
            log(args.name, f"DROP malformed frame from {src[0]}:{src[1]}: {e}")
            continue
        if pkt.msg_type != MsgType.DATA or pkt.dst_vip != me.vip:
            log(args.name, f"ignoring {pkt.type_name} for {pkt.dst_vip}")
            continue
        try:
            answer(pkt)
        except Exception as e:  # signed but nonsensical, or the network is gone: log, keep serving
            log(args.name, f"DROP bad DATA from {pkt.src_vip}: {type(e).__name__}: {e}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
