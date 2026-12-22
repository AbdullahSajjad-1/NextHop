import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

from endpoints.filetransfer import FileReceiver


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


if __name__ == "__main__":
    unittest.main()
