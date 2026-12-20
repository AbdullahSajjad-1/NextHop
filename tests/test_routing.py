"""Whole-network tests: real Router objects joined by an in-memory wire instead of UDP sockets.

Frames are delivered one at a time in order, so every run is identical and
nothing has to sleep. Tables are checked against Floyd-Warshall, which shares
no code with the routers.
"""
from __future__ import annotations

import io
import json
import random
import sys
import tempfile
import time
import unittest
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common import protocol as p  # noqa: E402
from common.config import load_topology  # noqa: E402
from experiments.topogen import all_pairs, busiest_link, generate  # noqa: E402
from router.node import Router  # noqa: E402
from router.tables import ForwardingTable, Route  # noqa: E402
from router.timers import Periodic  # noqa: E402

T = p.MsgType
MODES = [("ls", False), ("dv", False), ("dv", True)]


def load(raw: dict):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "topology.json"
        path.write_text(json.dumps(raw))
        return load_topology(path)


def line(n: int):
    """R1 - R2 - ... - Rn, every link cost 1, infinity 16."""
    raw = generate(max(n, 4), seed=1)
    raw["links"] = [{"a": f"R{i}", "b": f"R{i + 1}", "cost": 1} for i in range(1, n)]
    raw["routers"] = {f"R{i}": raw["routers"][f"R{i}"] for i in range(1, n + 1)}
    raw["endpoints"] = {}
    raw["protocol"]["dv_infinity"] = 16
    return load(raw)


class Net:
    """All routers of a topology plus the wire between them."""

    def __init__(self, topo, mode, poisoned_reverse=False):
        self.topo, self.wire, self.sent, self.hosts = topo, deque(), [], {}
        self.routers = {}
        for rid, cfg in topo.routers.items():
            r = Router(topo, rid, mode, poisoned_reverse, sock=self.port(cfg.addr))
            r.log = lambda msg: None
            self.routers[rid] = r
        self.by_addr = {r.cfg.addr: r for r in self.routers.values()}
        for r in self.routers.values():
            r.routing.start()
            r.send_hellos()
        self.run()

    def port(self, addr):
        net = self

        class Port:
            def sendto(self, frame, dst):
                net.sent.append(p.unpack_packet(frame, net.topo.hmac_key))
                net.wire.append((frame, addr, dst))

            def close(self):
                pass
        return Port()

    def run(self):
        while self.wire:
            frame, src, dst = self.wire.popleft()
            if dst in self.by_addr:
                self.by_addr[dst].handle_frame(frame, src)
            else:  # an endpoint
                self.hosts.setdefault(dst, []).append(p.unpack_packet(frame, self.topo.hmac_key))

    def control(self, a, b, state, event="test-event"):
        body = {"a": a, "b": b, "state": state, "event_id": event, "t0": time.time()}
        for rid in (a, b):
            cfg = self.topo.routers[rid]
            frame = p.pack_packet(T.CTRL_LINK_STATE, "10.200.1.10", cfg.vip, body, self.topo.hmac_key)
            self.wire.append((frame, ("127.0.0.1", 1), cfg.addr))
        self.run()

    def costs(self):
        """{router: {router: cost}} as the routing tables see it."""
        owner = {cfg.prefix: rid for rid, cfg in self.topo.routers.items()}
        return {rid: {owner[pfx]: route.cost for pfx, route in r.routes.items() if pfx in owner}
                for rid, r in self.routers.items()}

    def send_data(self, src_ep, dst_vip, **packet):
        ep = self.topo.endpoints[src_ep]
        frame = p.pack_packet(packet.pop("msg_type", T.DATA), ep.vip, dst_vip,
                              {"seq": "s1", "trace": []}, self.topo.hmac_key, **packet)
        self.wire.append((frame, ep.addr, self.topo.routers[ep.router].addr))
        self.run()
        return self.hosts.pop(ep.addr, [])


class TestConvergence(unittest.TestCase):
    def test_tables_are_shortest_paths_before_after_and_restored(self):
        for n, seed in ((8, 1), (16, 2), (32, 3)):
            topo = load(generate(n, seed))
            link = busiest_link(topo)
            for mode, poison in MODES:
                with self.subTest(routers=n, mode=mode, poison=poison):
                    net = Net(topo, mode, poison)
                    self.assertEqual(net.costs(), all_pairs(topo))
                    net.control(*link, "down")
                    self.assertEqual(net.costs(), all_pairs(topo, [link]))
                    net.control(*link, "up")
                    for rid in link:
                        net.routers[rid].send_hellos()
                    net.run()
                    self.assertEqual(net.costs(), all_pairs(topo))

    def test_partition_withdraws_unreachable_routes(self):
        topo = load_topology(ROOT / "config" / "topology.local.json")
        cut = [("R3", "R6"), ("R4", "R7")]
        for mode, poison in MODES:
            with self.subTest(mode=mode, poison=poison):
                net = Net(topo, mode, poison)
                for link in cut:
                    net.control(*link, "down")
                self.assertEqual(net.costs(), all_pairs(topo, cut))
                self.assertNotIn("R8", net.costs()["R1"])


class TestCountToInfinity(unittest.TestCase):
    """R1 - R2 - R3, then R2-R3 is cut: the textbook two-router loop."""

    def costs_to_r3(self, poison):
        net = Net(line(3), "dv", poison)
        seen, r2 = [], net.routers["R2"]
        install = r2.install_routes

        def spy(*args):
            changed = install(*args)
            route = r2.routes.get("10.200.3.0/24")
            seen.append(route.cost if route else None)
            return changed
        r2.install_routes = spy
        net.control("R2", "R3", "down")
        return seen

    def test_counts_up_without_poisoned_reverse(self):
        seen = self.costs_to_r3(poison=False)
        self.assertEqual(seen[:7], [3, 5, 7, 9, 11, 13, 15])
        self.assertIsNone(seen[-1])

    def test_poisoned_reverse_withdraws_at_once(self):
        self.assertEqual(set(self.costs_to_r3(poison=True)), {None})


class TestLinkState(unittest.TestCase):
    def setUp(self):
        self.topo = load_topology(ROOT / "config" / "topology.local.json")
        self.net = Net(self.topo, "ls")

    def test_router_outranks_a_newer_copy_of_its_own_lsa(self):
        r1, r2 = self.net.routers["R1"], self.net.routers["R2"]
        fake = {"origin": "R1", "seq": r1.routing.my_seq + 10**6, "links": {},
                "prefixes": ["10.200.1.0/24"], "trigger": {"id": "old", "ts": 0.0}}
        r2.send_to_nbr("R1", T.LSA, fake)
        self.net.run()
        for r in self.net.routers.values():
            self.assertEqual(set(r.routing.lsdb["R1"].lsa["links"]), {"R2", "R3", "R4"})
            self.assertGreater(r.routing.lsdb["R1"].lsa["seq"], fake["seq"])
        self.assertEqual(self.net.costs(), all_pairs(self.topo))

    def test_refresh_keeps_the_event_that_caused_the_lsa(self):
        """If a flooded LSA is lost, the refresh that repairs it must credit the original event."""
        self.net.control("R3", "R6", "down", event="cut-1")
        r3 = self.net.routers["R3"]
        r3.trigger = {"id": "something-later", "ts": time.time()}
        r3.routing.originate("refresh")
        self.assertEqual(r3.routing.lsdb["R3"].lsa["trigger"]["id"], "cut-1")

    def test_refresh_flood_is_not_counted_as_triggered(self):
        r1 = self.net.routers["R1"]
        before = list(r1.stats["triggered"]["LSA"]), list(r1.stats["tx"]["LSA"])
        r1.routing.originate("refresh")
        self.assertEqual(r1.stats["triggered"]["LSA"], before[0])
        self.assertEqual(r1.stats["tx"]["LSA"][0], before[1][0] + 3)  # one per neighbor


class TestRestoreTiming(unittest.TestCase):
    def test_recovery_is_credited_to_the_restore_command(self):
        for mode, poison in MODES:
            with self.subTest(mode=mode, poison=poison):
                net = Net(load_topology(ROOT / "config" / "topology.local.json"), mode, poison)
                net.control("R3", "R6", "down", event="cut")
                net.control("R3", "R6", "up", event="restore")
                for rid in ("R3", "R6"):
                    net.routers[rid].send_hellos()
                net.run()
                self.assertEqual(net.routers["R1"].trigger["id"], "restore")


class TestDestUnreachable(unittest.TestCase):
    def setUp(self):
        self.topo = load_topology(ROOT / "config" / "topology.local.json")
        self.net = Net(self.topo, "ls")

    def test_no_such_host(self):
        [reply] = self.net.send_data("sender", "10.200.8.77")
        body = reply.json()
        self.assertEqual(reply.msg_type, T.DEST_UNREACHABLE)
        self.assertEqual((body["code"], body["router"], body["ack_for"]), (1, "R8", "s1"))

    def test_no_route(self):
        [reply] = self.net.send_data("sender", "10.99.0.1")
        body = reply.json()
        self.assertEqual((reply.msg_type, body["code"], body["router"]), (T.DEST_UNREACHABLE, 0, "R1"))

    def test_errors_never_cause_errors(self):
        for msg_type in (T.ACK, T.TRACE_TTL_EXCEEDED, T.DEST_UNREACHABLE):
            for dst, ttl in (("10.99.0.1", 16), ("10.200.8.77", 16), ("10.200.8.10", 1)):
                self.assertEqual(self.net.send_data("sender", dst, msg_type=msg_type, ttl=ttl), [])

    def test_ttl_expiry_names_the_router(self):
        for ttl, rid in ((1, "R1"), (2, "R3"), (3, "R6"), (4, "R8")):
            [reply] = self.net.send_data("sender", "10.200.8.10", ttl=ttl)
            self.assertEqual((reply.msg_type, reply.json()["router"]), (T.TRACE_TTL_EXCEEDED, rid))


class TestForwardingTable(unittest.TestCase):
    def test_agrees_with_the_simple_longest_prefix_match(self):
        rng = random.Random(332)
        import ipaddress
        for _ in range(50):
            routes = {}
            for i in range(30):
                net = ipaddress.ip_network((rng.getrandbits(12) << 20, rng.randint(0, 32)), strict=False)
                routes[str(net)] = Route(f"R{i}", i)
            fib = ForwardingTable(routes)
            for _ in range(50):
                dst = str(ipaddress.IPv4Address(rng.getrandbits(12) << 20))
                self.assertEqual(fib.lookup(dst), p.longest_prefix_match(dst, routes))


class TestOutput(unittest.TestCase):
    def test_files_are_written_by_flush_not_by_routing(self):
        topo = load_topology(ROOT / "config" / "topology.local.json")
        with tempfile.TemporaryDirectory() as d:
            r = Router(topo, "R1", "dv", state_dir=Path(d), sock=object())
            r.text_log.file = io.StringIO()
            r.routing.start()
            events, table = Path(d) / "R1.events.jsonl", Path(d) / "R1.routes.txt"
            self.assertEqual(events.read_text(), "")
            self.assertFalse(table.exists())
            r.flush()
            [event] = [json.loads(line) for line in events.read_text().splitlines()]
            self.assertEqual(event["changes"]["10.200.1.0/24"], ["LOCAL", 0])
            self.assertIn("10.200.1.0/24", table.read_text())
            self.assertIn("ROUTE_UPDATE", r.text_log.file.getvalue())
            r.events.out.file.close()


class TestPeriodic(unittest.TestCase):
    def test_fires_once_after_a_stall(self):
        timer = Periodic(1.0)
        t = timer.next
        self.assertTrue(timer.due(t))
        self.assertFalse(timer.due(t + 0.9))
        self.assertTrue(timer.due(t + 30))  # thirty periods late
        self.assertFalse(timer.due(t + 30.5))
        self.assertTrue(timer.due(t + 31))


class TestTopologyGenerator(unittest.TestCase):
    def test_shape(self):
        for n in (8, 16, 32, 64):
            topo = load(generate(n, 1))
            self.assertEqual((len(topo.routers), len(topo.links)), (n, n * 3 // 2))
            self.assertLess(max(c for row in all_pairs(topo).values() for c in row.values()),
                            topo.dv_infinity)
        self.assertEqual(generate(16, 4), generate(16, 4))
        self.assertNotEqual(generate(16, 4), generate(16, 5))

    def test_no_single_cut_splits_the_network(self):
        topo = load(generate(16, 1))
        for l in topo.links:
            costs = all_pairs(topo, [(l.a, l.b)])
            self.assertTrue(all(len(row) == 16 for row in costs.values()))

    def test_spreads_over_hosts(self):
        topo = load(generate(8, 1, hosts=("10.1.7.2", "10.1.7.66")))
        self.assertEqual([r.ip for r in topo.routers.values()], ["10.1.7.2"] * 4 + ["10.1.7.66"] * 4)


if __name__ == "__main__":
    unittest.main()
