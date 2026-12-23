import base64
import contextlib
import hashlib
import io
import json
import random
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from common.config import load_topology
from common.protocol import MsgType
from endpoints.filetransfer import CHUNK, FileReceiver, send_file
from endpoints.sender import Sender


def start(data, n, name="f.bin"):
    return {"id": "t", "n": n, "size": len(data), "name": name, "sha256": hashlib.sha256(data).hexdigest()}


def chunk(i, data):
    return {"id": "t", "i": i, "data": base64.b64encode(data).decode()}


class FileReceiverTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.rx = FileReceiver(self.tmp.name)

    def test_lost_repeated_and_out_of_order(self):
        self.rx.handle("a", start(b"abcdef", 3, "../f.bin"))
        self.assertEqual(self.rx.handle("a", chunk(2, b"ef")), {})
        self.assertEqual(self.rx.handle("a", chunk(0, b"ab")), {})
        self.assertEqual(self.rx.handle("a", chunk(0, b"ab")), {})  # repeat; chunk 1 still missing
        done = {"complete": True, "sha_ok": True}
        self.assertEqual(self.rx.handle("a", chunk(1, b"cd")), done)  # resent later
        self.assertEqual(self.rx.handle("a", chunk(1, b"cd")), done)  # final ACK was lost
        self.assertEqual(Path(self.tmp.name, "f.bin").read_bytes(), b"abcdef")

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            self.rx.handle("a", {**start(b"ab", 1), "size": 10 ** 12})
        self.rx.handle("a", start(b"ab", 1))
        for bad in (chunk(5, b"ab"), chunk(0, b"abc"), {"id": "t", "i": 0, "data": "!!"}):
            with self.assertRaises(ValueError):
                self.rx.handle("a", bad)

    def test_counts_must_be_whole_numbers(self):
        for n in (float("inf"), float("nan"), 1.5, True, "1", None):
            with self.assertRaises(ValueError):
                self.rx.handle("a", start(b"ab", n))
        self.rx.handle("a", start(b"ab", 1))
        with self.assertRaises(ValueError):
            self.rx.handle("a", {**chunk(0, b"ab"), "i": float("inf")})

    def test_names_stay_inside_the_folder(self):
        for i, name in enumerate(("..", ".", "", "/", "../../x", "bad\0name", "a/b/c")):
            self.rx.handle(str(i), start(b"ab", 1, name))
            self.assertTrue(self.rx.handle(str(i), chunk(0, b"ab"))["sha_ok"], name)
        saved = {str(f.relative_to(self.tmp.name)) for f in Path(self.tmp.name).rglob("*")}
        self.assertEqual(saved, {"file", "x", "bad_name", "c"})

    def test_a_file_that_was_not_saved_is_never_reported_as_ok(self):
        Path(self.tmp.name, "taken").write_text("a file where the folder should be")
        rx = FileReceiver(Path(self.tmp.name, "taken"))
        rx.handle("a", start(b"ab", 1))
        for _ in range(2):  # the first answer, and the answer to a resend
            answer = rx.handle("a", chunk(0, b"ab"))
            self.assertFalse(answer["sha_ok"])
            self.assertIn("cannot save", answer["error"])

    def test_wrong_hash(self):
        self.rx.handle("a", {**start(b"ab", 1), "sha256": "0" * 64})
        self.assertFalse(self.rx.handle("a", chunk(0, b"ab"))["sha_ok"])
        self.assertEqual(list(Path(self.tmp.name).iterdir()), [])


class BadNetwork:
    """Stands in for Sender and the whole network: loses, repeats and reorders in both directions."""

    def __init__(self, receiver, loss, seed=1):
        self.receiver, self.loss, self.rng, self.answers = receiver, loss, random.Random(seed), []
        self.sock, self.gateway = self, None

    def frame(self, msg_type, payload, flags=0):
        return json.dumps(payload)

    def sendto(self, frame, _):
        for _ in range(self.rng.choice((1, 1, 1, 2))):  # every fourth packet arrives twice
            if self.rng.random() >= self.loss:
                body = json.loads(frame)
                answer = self.receiver.handle("a", body["file"])
                if self.rng.random() >= self.loss:
                    self.answers.insert(self.rng.randint(0, len(self.answers)), {"ack_for": body["seq"], **answer})

    def recv(self, timeout, want):
        while self.answers:
            body = self.answers.pop()
            if want(SimpleNamespace(msg_type=MsgType.ACK), body):
                return None, body
        time.sleep(timeout)
        return None


class TransferTest(unittest.TestCase):
    def transfer(self, size, loss, timeout=0.005):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            source, data = Path(tmp, "f.bin"), random.Random(size).randbytes(size)
            source.write_bytes(data)
            stats = send_file(BadNetwork(FileReceiver(Path(tmp, "out")), loss), source, timeout=timeout)
            self.assertTrue(stats["sha_ok"])
            self.assertEqual(Path(tmp, "out", "f.bin").read_bytes(), data)
            return stats

    def test_loss_repeats_and_reordering(self):
        self.assertGreater(self.transfer(30 * CHUNK + 7, loss=0.3)["resent"], 0)

    def test_without_loss_nothing_is_resent(self):
        self.assertEqual(self.transfer(5 * CHUNK, loss=0, timeout=5)["resent"], 0)

    def test_empty_file(self):
        self.transfer(0, loss=0)


class SenderPortTest(unittest.TestCase):
    def test_a_link_can_be_cut_during_a_transfer(self):
        topo = load_topology(Path(__file__).resolve().parents[1] / "config/topology.local.json")
        topo.endpoints["sender"] = replace(topo.endpoints["sender"], port=0)
        first = Sender(topo, "sender", "10.200.8.10")
        self.addCleanup(first.sock.close)
        topo.endpoints["sender"] = replace(topo.endpoints["sender"], port=first.sock.getsockname()[1])
        with self.assertRaises(SystemExit):  # two transfers would take each other's ACKs
            Sender(topo, "sender", "10.200.8.10").sock.close()
        control = Sender(topo, "sender", "10.200.8.10", control=True)
        self.addCleanup(control.sock.close)
        self.assertNotEqual(control.sock.getsockname(), first.sock.getsockname())


if __name__ == "__main__":
    unittest.main()
