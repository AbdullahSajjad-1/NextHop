import struct
import threading
import time
import unittest

from common.config import load_topology
from common.telemetry import MAX_MESSAGE, TelemetryClient, frame, unframe
from monitor.server import Monitor


class FramingTest(unittest.TestCase):
    def test_split_message(self):
        data = frame({"a": 1})
        messages, rest = unframe(data[:5])
        self.assertEqual(messages, [])
        self.assertEqual(unframe(rest + data[5:]), ([{"a": 1}], b""))

    def test_two_in_one_read(self):
        self.assertEqual(unframe(frame(1) + frame(2))[0], [1, 2])

    def test_too_large(self):
        with self.assertRaises(ValueError):
            unframe(struct.pack("!I", MAX_MESSAGE + 1))


class EndToEndTest(unittest.TestCase):
    def test_state_then_events(self):
        monitor = Monitor(load_topology(), ("127.0.0.1", 0), verbose=False)
        threading.Thread(target=monitor.serve, daemon=True).start()
        client = TelemetryClient(monitor.server.getsockname(), threading.Lock(),
                                 lambda: {"kind": "state", "router": "R1", "up": ["R2"], "routes": {}})
        client.start()
        try:
            self.wait(lambda: "R1" in monitor.routers)
            client.send({"kind": "neighbor", "router": "R1", "nbr": "R3", "state": "up"})
            self.wait(lambda: monitor.routers["R1"]["up"] == {"R2", "R3"})
        finally:
            client.stop()
            monitor.server.close()

    def wait(self, done):
        deadline = time.time() + 3
        while not done():
            self.assertLess(time.time(), deadline, "timed out")
            time.sleep(0.02)


if __name__ == "__main__":
    unittest.main()
