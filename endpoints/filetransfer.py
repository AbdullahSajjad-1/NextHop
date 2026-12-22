"""File transfer over the overlay: DATA chunks, one ACK each, resend on timeout, SHA-256 at the end.

body["file"] is either a start message {id, n, size, sha256, name}
or a chunk {id, i, data (base64)}.
"""
import base64
import hashlib
import time
import uuid
from pathlib import Path

from common.protocol import FLAG_REQUIRES_ACK, MsgType

CHUNK = 900  # file bytes per packet; base64 and headers still fit in 1500
MAX_FILE = 20 * 1024 * 1024
MAX_TRANSFERS = 8


class FileReceiver:
    def __init__(self, out_dir):
        self.out_dir = Path(out_dir)
        self.transfers = {}

    def handle(self, src, msg):
        """Return the fields to put in the ACK. Raises ValueError on bad input."""
        key = (src, str(msg["id"]))
        if "n" in msg:
            if key not in self.transfers:
                n, size = int(msg["n"]), int(msg["size"])
                if not (0 <= size <= MAX_FILE and 0 <= n <= size and (n > 0 or size == 0)):
                    raise ValueError("bad file size or chunk count")
                if len(self.transfers) >= MAX_TRANSFERS:
                    del self.transfers[next(iter(self.transfers))]  # forget the oldest
                self.transfers[key] = {"n": n, "size": size, "sha": str(msg["sha256"]), "got": 0,
                                       "name": Path(str(msg["name"])).name[:100], "chunks": {}, "ok": None}
                if n == 0:
                    self.finish(self.transfers[key])
        else:
            t, i = self.transfers[key], int(msg["i"])
            if not 0 <= i < t["n"]:
                raise ValueError("chunk number out of range")
            if t["ok"] is None and i not in t["chunks"]:  # a repeat is only ACKed again
                data = base64.b64decode(msg["data"], validate=True)
                if t["got"] + len(data) > t["size"]:
                    raise ValueError("more data than announced")
                t["chunks"][i] = data
                t["got"] += len(data)
                if len(t["chunks"]) == t["n"]:
                    self.finish(t)
        ok = self.transfers[key]["ok"]
        return {} if ok is None else {"complete": True, "sha_ok": ok}

    def finish(self, t):
        data = b"".join(t["chunks"][i] for i in range(t["n"]))
        t["ok"] = hashlib.sha256(data).hexdigest() == t["sha"]
        t["chunks"] = {}
        if t["ok"]:
            self.out_dir.mkdir(parents=True, exist_ok=True)
            (self.out_dir / (t["name"] or "file")).write_bytes(data)


def send_file(sender, path, window=8, timeout=1.0, retries=30, interval=0.0):
    """Send up to `window` chunks before waiting. Each has its own timer (selective repeat)."""
    data = Path(path).read_bytes()
    if len(data) > MAX_FILE:
        raise SystemExit("file is larger than 20 MB")
    tid = uuid.uuid4().hex[:6]
    chunks = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)]
    digest = hashlib.sha256(data).hexdigest()
    sent, result = 0, {}

    def transmit(seq, msg):
        nonlocal sent
        payload = {"file": msg, "seq": seq, "sent_ts": time.time(), "trace": []}
        sender.sock.sendto(sender.frame(MsgType.DATA, payload, flags=FLAG_REQUIRES_ACK), sender.gateway)
        sent += 1

    def run(messages, size):
        queue, flight = list(messages), {}  # flight: seq -> [msg, deadline, tries]
        queue.reverse()
        while queue or flight:
            while queue and len(flight) < size:
                seq, msg = queue.pop()
                transmit(seq, msg)
                flight[seq] = [msg, time.time() + timeout, 1]
                if interval:
                    time.sleep(interval)
            wait = max(0.001, min(f[1] for f in flight.values()) - time.time())
            got = sender.recv(wait, lambda p, b: p.msg_type == MsgType.ACK and b.get("ack_for") in flight)
            if got:
                body = got[1]
                flight.pop(body["ack_for"])
                if body.get("complete"):
                    result.update(body)
            for seq, f in flight.items():
                if time.time() >= f[1]:
                    if f[2] > retries:
                        raise SystemExit(f"FILE failed: no ACK for {seq}")
                    print(f"resend {seq}")
                    transmit(seq, f[0])
                    f[1], f[2] = time.time() + timeout, f[2] + 1

    t0 = time.perf_counter()
    run([(f"{tid}-s", {"id": tid, "n": len(chunks), "size": len(data), "sha256": digest,
                       "name": Path(path).name})], 1)
    run([(f"{tid}-{i}", {"id": tid, "i": i, "data": base64.b64encode(c).decode()})
         for i, c in enumerate(chunks)], window)
    seconds = time.perf_counter() - t0
    messages = len(chunks) + 1
    stats = {"bytes": len(data), "seconds": seconds, "goodput_kBps": len(data) / seconds / 1000,
             "sent": sent, "resent": sent - messages, "delivery_ratio": messages / sent,
             "sha_ok": bool(result.get("sha_ok"))}
    print(f"FILE {stats['bytes']} B in {seconds:.2f} s, goodput {stats['goodput_kBps']:.1f} kB/s, "
          f"resent {stats['resent']}, delivery ratio {stats['delivery_ratio']:.3f}, "
          f"SHA-256 {'OK' if stats['sha_ok'] else 'FAILED'} {digest}")
    return stats
