"""Robustness: no frame from the network, however malformed, may crash a router (R7)."""
from __future__ import annotations

import json
import random
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common import protocol as p  # noqa: E402
from common.config import load_topology  # noqa: E402
from router.node import Router  # noqa: E402
from router.ratelimit import RateLimiter  # noqa: E402

T = p.MsgType


def make_router(mode: str) -> Router:
    """R1 from the localhost topology, bound to an ephemeral port so tests never collide."""
    raw = json.loads((ROOT / "config" / "topology.local.json").read_text())
    raw["routers"]["R1"]["port"] = 0
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(raw, tmp)
    tmp.close()
    router = Router(load_topology(tmp.name), "R1", mode, poisoned_reverse=False)
    router.log = lambda msg: None  # keep test output quiet
    Path(tmp.name).unlink()
    return router


class TestRouterNeverCrashes(unittest.TestCase):
    def setUp(self):
        self.routers = [make_router("ls"), make_router("dv")]

    def tearDown(self):
        for r in self.routers:
            r.sock.close()

    def frames(self, r: Router):
        key = r.key
        r2 = r.topo.routers["R2"].vip
        bad_payloads = {
            T.HELLO: [b"", b"not json", b"[1,2]", b'"R2"', {"router": 5}, {"router": ["R2"]}],
            T.LSA: [b"{", {"origin": "R2"}, {"origin": "R9", "seq": 1, "links": {}, "prefixes": ["10.200.2.0/24"]},
                    {"origin": "R2", "seq": "1", "links": {}, "prefixes": ["10.200.2.0/24"]},
                    {"origin": "R2", "seq": 2, "links": ["R1"], "prefixes": ["10.200.2.0/24"]},
                    {"origin": "R2", "seq": 3, "links": {"R1": -4}, "prefixes": ["10.200.2.0/24"]},
                    {"origin": "R2", "seq": 4, "links": {"R1": 1}, "prefixes": ["300.1.1.0/24"]},
                    {"origin": "R2", "seq": 5, "links": {"R1": 1}, "prefixes": "10.200.2.0/24"},
                    {"origin": "R2", "seq": 6, "links": {"R1": 1}, "prefixes": [5]}],
            T.DV: [b"\xff\xfe", {"vector": []}, {"vector": {"10.200.2.0/24": "zero"}},
                   {"vector": {"bogus": 1}}, {"vector": {"10.200.2.0/24": -1}}, {"vector": {"10.200.2.0/24": True}}],
            T.CTRL_LINK_STATE: [b"[]", {"a": "R1", "b": "R2", "state": "down", "t0": "yesterday"},
                                {"a": ["R1"], "b": None, "state": 7}],
            T.DATA: [b"", b"raw bytes", {"trace": "R1"}, {"trace": [], "probe": {"x": 1}}],
            T.ACK: [b"\x00" * 50, {"trace": None}],
            T.TRACE_TTL_EXCEEDED: [b"?", {"router": None}],
            T.DEST_UNREACHABLE: [b"", {"code": "zero"}, {"code": None, "trace": 3}],
        }
        for msg_type, payloads in bad_payloads.items():
            for payload in payloads:
                for ttl in (0, 1, 16):
                    yield p.pack_packet(msg_type, r2, r.cfg.vip, payload, key, ttl=ttl)

    def test_signed_but_malformed_payloads(self):
        for r in self.routers:
            neighbor = r.topo.routers["R2"].addr
            stranger = ("127.0.0.1", 65000)
            for frame in self.frames(r):
                for src in (neighbor, stranger):
                    r.handle_frame(frame, src)  # must not raise
            # nothing malformed reached the routing state
            learned = r.routing.lsdb if r.mode == "ls" else r.routing.vectors
            self.assertNotIn("R2", learned)
            self.assertGreater(r.stats["dropped"], 0)

    def test_random_garbage_and_mutations(self):
        rng = random.Random(332)
        r = self.routers[0]
        valid = p.pack_packet(T.DATA, "10.200.1.10", "10.200.8.10", {"trace": []}, r.key)
        for _ in range(2000):
            choice = rng.random()
            if choice < 0.4:
                frame = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 120)))
            elif choice < 0.7:
                frame = b"P6\x01" + bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 80)))
            else:
                frame = bytearray(valid)
                for _ in range(rng.randint(1, 4)):
                    frame[rng.randrange(len(frame))] = rng.getrandbits(8)
                frame = bytes(frame)
            r.handle_frame(frame, ("127.0.0.1", 6001))  # must not raise

    def test_valid_lsa_still_accepted_after_garbage(self):
        r = self.routers[0]
        for frame in self.frames(r):
            r.handle_frame(frame, r.topo.routers["R2"].addr)
        lsa = {"origin": "R2", "seq": 10, "links": {"R1": 1}, "prefixes": ["10.200.2.0/24"],
               "trigger": {"id": "t", "ts": 0.0}}
        r.handle_frame(p.pack_packet(T.LSA, "10.200.2.1", r.cfg.vip, lsa, r.key), r.topo.routers["R2"].addr)
        self.assertIn("R2", r.routing.lsdb)


class TestReceiverNeverCrashes(unittest.TestCase):
    """The real receiver process, fed by a socket that plays its gateway router R8."""

    def setUp(self):
        raw = json.loads((ROOT / "config" / "topology.local.json").read_text())
        self.r8, free = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
        for s in (self.r8, free):
            s.bind(("127.0.0.1", 0))
            self.addCleanup(s.close)
        raw["routers"]["R8"]["port"] = self.r8.getsockname()[1]
        self.port = raw["endpoints"]["receiver"]["port"] = free.getsockname()[1]
        free.close()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = Path(tmp.name, "topology.json")
        config.write_text(json.dumps(raw))
        self.topo = load_topology(config)
        self.proc = subprocess.Popen(
            [sys.executable, "-u", str(ROOT / "endpoints/receiver.py"), "--config", str(config), "--out", tmp.name],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(self.proc.stdout.close)
        self.addCleanup(self.proc.wait)
        self.addCleanup(self.proc.terminate)
        self.assertIn("listening", self.proc.stdout.readline())

    def test_signed_but_malformed_payloads(self):
        inf = float("inf")
        payloads = [b"", b"raw", b"[1]", {"sent_ts": "yesterday"}, {"sent_ts": [1]}, {"trace": 5}, {"trace": None},
                    {"trace": [1, None]}, {"file": None}, {"file": []}, {"file": "x"}, {"file": {"id": "a"}},
                    {"file": {"id": "a", "n": inf, "size": 1, "name": "f", "sha256": ""}},
                    {"file": {"id": "a", "n": 1, "size": 1, "name": {}, "sha256": 5}},
                    {"file": {"id": "a", "i": inf, "data": ""}}, {"file": {"id": "a", "i": 0, "data": 7}}]
        sender, me = self.topo.endpoints["sender"].vip, self.topo.endpoints["receiver"].vip
        for payload in [*payloads, {"msg": "still there?", "seq": "last"}]:
            self.r8.sendto(p.pack_packet(T.DATA, sender, me, payload, self.topo.hmac_key), ("127.0.0.1", self.port))
        self.r8.settimeout(5)
        while True:  # a crash shows up here as a timeout
            ack = p.unpack_packet(self.r8.recv(65535), self.topo.hmac_key).try_json()
            if ack.get("ack_for") == "last":
                break
        self.assertIsNone(self.proc.poll())


class TestRateLimiter(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.limiter = RateLimiter(["R2", "R3"], rate=10, stranger_rate=2, clock=lambda: self.now)

    def passed(self, frames, *senders):
        return sum(self.limiter.allow(senders[i % len(senders)]) for i in range(frames))

    def test_burst_then_steady_rate(self):
        self.assertEqual(self.passed(50, "R2"), 10)
        self.now = 0.5
        self.assertEqual(self.passed(50, "R2"), 5)
        self.now = 100  # a long silence earns one second's worth, not a hundred
        self.assertEqual(self.passed(50, "R2"), 10)

    def test_a_flood_does_not_cost_others_their_share(self):
        self.passed(1000, "R2")
        self.passed(1000, *(("6.6.6.6", port) for port in range(1000)))
        self.assertEqual(self.passed(10, "R3"), 10)

    def test_all_strangers_share_one_bucket(self):
        self.assertEqual(self.passed(1000, *(("6.6.6.6", port) for port in range(1000))), 2)

    def test_zero_turns_it_off(self):
        self.limiter = RateLimiter(["R2"], rate=0, stranger_rate=0)
        self.assertEqual(self.passed(1000, "R2", "stranger"), 1000)


if __name__ == "__main__":
    unittest.main()
