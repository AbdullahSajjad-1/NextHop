"""Unit tests: wire format, checksum, HMAC, LPM, routing algorithms, config, pcapng writer.

    python3 -m unittest discover -s tests -t .      (or: pytest tests/)
"""
from __future__ import annotations

import ipaddress
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common import protocol as p  # noqa: E402
from common.config import ConfigError, load_topology  # noqa: E402
from router.algorithms import LOCAL, bellman_ford, dijkstra, path_to  # noqa: E402

KEY = b"unit-test-shared-key"
CONFIG = ROOT / "config" / "topology.json"


def graph_from(topo, drop=()):
    g = {r: {} for r in topo.routers}
    for l in topo.links:
        if {l.a, l.b} in [set(d) for d in drop]:
            continue
        g[l.a][l.b] = l.cost
        g[l.b][l.a] = l.cost
    return g


class TestHeader(unittest.TestCase):
    def test_header_is_34_bytes(self):
        self.assertEqual(p.HEADER_LEN, 34)
        self.assertEqual(struct.calcsize("!2sBBBBH4s4sH16s"), 34)

    def test_field_layout(self):
        frame = p.pack_packet(p.MsgType.DATA, "10.200.1.10", "10.200.8.10", b"hi", KEY,
                              ttl=16, flags=p.FLAG_REQUIRES_ACK)
        self.assertEqual(frame[0:2], b"P6")
        self.assertEqual(frame[2], 0x01)
        self.assertEqual(frame[3], 0x04)
        self.assertEqual(frame[4], 16)
        self.assertEqual(frame[5], 0x01)
        self.assertEqual(frame[8:12], ipaddress.IPv4Address("10.200.1.10").packed)
        self.assertEqual(frame[12:16], ipaddress.IPv4Address("10.200.8.10").packed)
        self.assertEqual(struct.unpack("!H", frame[16:18])[0], 2)
        self.assertEqual(frame[34:], b"hi")

    def test_message_type_values(self):
        self.assertEqual([t.value for t in p.MsgType], [1, 2, 3, 4, 5, 6, 7, 8])


class TestRoundTrip(unittest.TestCase):
    def test_json_payload_round_trip(self):
        body = {"msg": "Hello Mini Internet", "trace": ["R1"], "seq": 7}
        frame = p.pack_packet(p.MsgType.DATA, "10.200.1.10", "10.200.8.10", body, KEY, ttl=9)
        pkt = p.unpack_packet(frame, KEY)
        self.assertEqual(pkt.msg_type, p.MsgType.DATA)
        self.assertEqual((pkt.src_vip, pkt.dst_vip, pkt.ttl), ("10.200.1.10", "10.200.8.10", 9))
        self.assertEqual(pkt.json(), body)

    def test_raw_and_empty_payloads(self):
        for payload in (b"", b"\x00\xff\x10", bytes(range(256)) * 4):
            pkt = p.unpack_packet(p.pack_packet(p.MsgType.HELLO, "10.0.0.1", "10.0.0.2", payload, KEY), KEY)
            self.assertEqual(pkt.payload, payload)

    def test_odd_length_payload_checksum(self):
        frame = p.pack_packet(p.MsgType.ACK, "10.0.0.1", "10.0.0.2", b"abc", KEY)
        self.assertEqual(p.unpack_packet(frame, KEY).payload, b"abc")

    def test_repack_changes_ttl_and_payload(self):
        frame = p.pack_packet(p.MsgType.DATA, "10.200.1.10", "10.200.8.10", {"trace": []}, KEY, ttl=16)
        pkt = p.unpack_packet(frame, KEY)
        pkt2 = p.unpack_packet(p.repack(pkt, KEY, ttl=15, payload={"trace": ["R1"]}), KEY)
        self.assertEqual(pkt2.ttl, 15)
        self.assertEqual(pkt2.json()["trace"], ["R1"])

    def test_max_payload_boundary(self):
        p.unpack_packet(p.pack_packet(p.MsgType.DATA, "1.1.1.1", "2.2.2.2", b"x" * 8192, KEY), KEY)
        with self.assertRaises(p.PayloadTooLarge):
            p.pack_packet(p.MsgType.DATA, "1.1.1.1", "2.2.2.2", b"x" * 8193, KEY)


class TestChecksum(unittest.TestCase):
    def test_rfc1071_example(self):
        # RFC 1071 section 3: words 0001 f203 f4f5 f6f7 sum to ddf2 (complement 220d).
        self.assertEqual(p.internet_checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220D)

    def test_checksum_over_frame_verifies_to_zero(self):
        frame = p.pack_packet(p.MsgType.DATA, "10.200.1.10", "10.200.8.10", b"hello!", KEY)
        self.assertEqual(p.internet_checksum(frame), 0)

    def test_corrupted_payload_rejected(self):
        frame = bytearray(p.pack_packet(p.MsgType.DATA, "10.200.1.10", "10.200.8.10", b"hello", KEY))
        frame[-1] ^= 0x01
        with self.assertRaises(p.BadChecksum):
            p.unpack_packet(bytes(frame), KEY)

    def test_corrupted_header_rejected(self):
        frame = bytearray(p.pack_packet(p.MsgType.DATA, "10.200.1.10", "10.200.8.10", b"hello", KEY))
        frame[4] ^= 0x04  # TTL
        with self.assertRaises(p.BadChecksum):
            p.unpack_packet(bytes(frame), KEY)


class TestValidation(unittest.TestCase):
    def setUp(self):
        self.frame = p.pack_packet(p.MsgType.DATA, "10.200.1.10", "10.200.8.10", b"payload", KEY)

    def test_wrong_key_fails_hmac_not_checksum(self):
        forged = p.pack_packet(p.MsgType.DATA, "10.200.1.10", "10.200.8.10", b"payload", b"wrong-key-123")
        self.assertEqual(p.internet_checksum(forged), 0)  # checksum alone looks fine
        with self.assertRaises(p.BadHMAC) as ctx:
            p.unpack_packet(forged, KEY)
        self.assertEqual(ctx.exception.header["src_vip"], "10.200.1.10")

    def test_tamper_with_recomputed_checksum_fails_hmac(self):
        frame = bytearray(self.frame)
        frame[34] ^= 0x20  # flip a payload bit, then fix the checksum like an attacker would
        frame[6:8] = b"\x00\x00"
        frame[6:8] = struct.pack("!H", p.internet_checksum(bytes(frame)))
        with self.assertRaises(p.BadHMAC):
            p.unpack_packet(bytes(frame), KEY)

    def test_bad_magic(self):
        with self.assertRaises(p.BadMagic):
            p.unpack_packet(b"XX" + self.frame[2:], KEY)

    def test_bad_version(self):
        with self.assertRaises(p.BadVersion):
            p.unpack_packet(self.frame[:2] + b"\x02" + self.frame[3:], KEY)

    def test_truncated_and_padded_frames(self):
        with self.assertRaises(p.BadLength):
            p.unpack_packet(self.frame[:20], KEY)
        with self.assertRaises(p.BadLength):
            p.unpack_packet(self.frame[:-1], KEY)
        with self.assertRaises(p.BadLength):
            p.unpack_packet(self.frame + b"\x00", KEY)

    def test_oversized_length_field(self):
        frame = bytearray(self.frame)
        frame[16:18] = struct.pack("!H", 9000)
        with self.assertRaises(p.PayloadTooLarge):
            p.unpack_packet(bytes(frame), KEY)

    def test_unknown_type_rejected_after_auth(self):
        frame = p.pack_packet(0x2A, "1.1.1.1", "2.2.2.2", b"", KEY)
        with self.assertRaises(p.BadType):
            p.unpack_packet(frame, KEY)


class TestLongestPrefixMatch(unittest.TestCase):
    TABLE = {
        "0.0.0.0/0": "default",
        "10.0.0.0/8": "ten",
        "10.200.0.0/16": "overlay",
        "10.200.8.0/24": "R8",
        "10.200.8.10/32": "receiver",
    }

    def test_most_specific_wins(self):
        cases = {
            "10.200.8.10": "receiver", "10.200.8.11": "R8", "10.200.9.1": "overlay",
            "10.1.7.2": "ten", "8.8.8.8": "default",
        }
        for dst, want in cases.items():
            net, route = p.longest_prefix_match(dst, self.TABLE)
            self.assertEqual(route, want, dst)

    def test_no_match(self):
        self.assertIsNone(p.longest_prefix_match("192.168.1.1", {"10.0.0.0/8": "x"}))

    def test_accepts_pairs_and_networks(self):
        table = [(ipaddress.IPv4Network("10.200.0.0/16"), "a"), ("10.200.3.0/24", "b")]
        self.assertEqual(p.longest_prefix_match("10.200.3.7", table)[1], "b")
        self.assertEqual(p.longest_prefix_match("10.200.4.7", table)[1], "a")


class TestAlgorithms(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.topo = load_topology(CONFIG)

    def test_primary_path(self):
        g = graph_from(self.topo)
        self.assertEqual(path_to(g, "R1", "R8"), ["R1", "R3", "R6", "R8"])
        dist, first = dijkstra(g, "R1")
        self.assertEqual((dist["R8"], first["R8"]), (6, "R3"))

    def test_backup_path_after_R3_R6_failure(self):
        g = graph_from(self.topo, drop=[("R3", "R6")])
        self.assertEqual(path_to(g, "R1", "R8"), ["R1", "R4", "R7", "R8"])
        self.assertEqual(path_to(g, "R8", "R1"), ["R8", "R7", "R4", "R1"])
        self.assertEqual(dijkstra(g, "R1")[0]["R8"], 9)

    def test_unreachable_node_absent(self):
        g = {"A": {"B": 1}, "B": {"A": 1}, "C": {}}
        dist, first = dijkstra(g, "A")
        self.assertNotIn("C", dist)
        self.assertNotIn("C", first)

    def test_bellman_ford_matches_dijkstra(self):
        """Iterate DV to a fixed point and compare every router's costs with Dijkstra."""
        g = graph_from(self.topo)
        prefix = {r: self.topo.routers[r].prefix for r in self.topo.routers}
        vectors = {r: {prefix[r]: 0} for r in g}
        for _ in range(20):
            new = {}
            for r in g:
                nv = {n: vectors[n] for n in g[r]}
                table = bellman_ford([prefix[r]], g[r], nv, 16)
                new[r] = {pfx: c for pfx, (c, _) in table.items()}
            if new == vectors:
                break
            vectors = new
        for r in g:
            dist, _ = dijkstra(g, r)
            for dst, d in dist.items():
                self.assertEqual(vectors[r][prefix[dst]], d, f"{r}->{dst}")

    def test_bellman_ford_infinity_and_local(self):
        table = bellman_ford(["10.200.1.0/24"], {"R2": 1},
                             {"R2": {"10.200.2.0/24": 0, "10.200.9.0/24": 15, "10.200.1.0/24": 1}}, 16)
        self.assertEqual(table["10.200.1.0/24"], (0, LOCAL))
        self.assertEqual(table["10.200.2.0/24"], (1, "R2"))
        self.assertNotIn("10.200.9.0/24", table)  # 1 + 15 = 16 = infinity


class TestConfig(unittest.TestCase):
    def test_lab_topology(self):
        t = load_topology(CONFIG)
        self.assertEqual(len(t.routers), 8)
        self.assertEqual(len(t.links), 12)
        self.assertEqual(t.link_cost("R3", "R6"), 2)
        self.assertEqual(t.link_cost("R7", "R4"), 5)
        for i in range(1, 9):
            self.assertEqual(t.routers[f"R{i}"].prefix, f"10.200.{i}.0/24")
        self.assertEqual({t.routers[f"R{i}"].machine for i in range(1, 5)}, {"host-a"})
        self.assertEqual({t.routers[f"R{i}"].machine for i in range(5, 9)}, {"host-b"})
        self.assertEqual(t.endpoints["receiver"].vip, "10.200.8.10")

    def test_rejects_unknown_router_in_link(self):
        raw = json.loads(CONFIG.read_text())
        raw["links"].append({"a": "R1", "b": "R99", "cost": 1})
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bad.json"
            path.write_text(json.dumps(raw))
            with self.assertRaises(ConfigError):
                load_topology(path)


class TestPcapMerge(unittest.TestCase):
    def test_merge_two_pcaps(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import pcap_merge

        def pcap(path, packets):
            with open(path, "wb") as f:
                f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
                for sec, usec, data in packets:
                    f.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)

        with tempfile.TemporaryDirectory() as d:
            a, b, out = (os.path.join(d, n) for n in ("a.pcap", "b.pcap", "o.pcapng"))
            pcap(a, [(10, 5, b"\x01" * 60), (12, 0, b"\x02" * 61)])
            pcap(b, [(11, 0, b"\x03" * 62)])
            n = pcap_merge.write_pcapng(out, [("eth0", pcap_merge.read_pcap(a)),
                                              ("eth1", pcap_merge.read_pcap(b))])
            self.assertEqual(n, 3)
            data = Path(out).read_bytes()
            self.assertEqual(struct.unpack("<I", data[:4])[0], 0x0A0D0D0A)
            # walk the blocks: SHB, 2 IDBs, 3 EPBs in time order (if 0, 1, 0)
            off, kinds, ifaces = 0, [], []
            while off < len(data):
                btype, blen = struct.unpack("<II", data[off:off + 8])
                self.assertEqual(struct.unpack("<I", data[off + blen - 4:off + blen])[0], blen)
                kinds.append(btype)
                if btype == 6:
                    ifaces.append(struct.unpack("<I", data[off + 8:off + 12])[0])
                off += blen
            self.assertEqual(kinds, [0x0A0D0D0A, 1, 1, 6, 6, 6])
            self.assertEqual(ifaces, [0, 1, 0])


if __name__ == "__main__":
    unittest.main()
