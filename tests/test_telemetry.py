import json
import socket
import struct
import threading
import time
import unittest
from unittest import mock

from common.config import load_topology
from common.telemetry import MAX_MESSAGE, TelemetryClient, frame, unframe
from monitor.server import Monitor
from tests.test_routing import Net

PREFIX = "10.200.1.0/24"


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


def message(kind, rid="R1", **fields):
    return {"t": time.time(), "router": rid, "kind": kind, **fields}


def state(rid="R1", up=("R2",), routes=None):
    return message("state", rid, up=list(up), routes=routes or {})


class MonitorTest(unittest.TestCase):
    """What the monitor accepts, without sockets."""

    def setUp(self):
        self.monitor = Monitor(load_topology(), ("127.0.0.1", 0), verbose=False)
        self.addCleanup(self.monitor.server.close)

    def test_events_change_the_view(self):
        m = self.monitor
        m.apply(state(routes={PREFIX: ["LOCAL", 0]}), "conn")
        before = m.version
        m.apply(message("neighbor", nbr="R3", state="up"), "conn")
        m.apply(message("route_update", changes={"10.200.3.0/24": ["R3", 2], PREFIX: None}), "conn")
        m.apply(message("forward", to="R3"), "conn")
        view = m.view(before)
        self.assertEqual(view["routers"]["R1"],
                         {"connected": True, "up": ["R2", "R3"], "routes": {"10.200.3.0/24": ["R3", 2]}})
        self.assertEqual((len(view["events"]), len(view["packets"])), (3, 1))
        self.assertEqual(m.view(m.version)["events"], [])

    def test_a_bad_message_changes_nothing(self):
        m = self.monitor
        m.apply(state(), "conn")
        before = json.dumps(m.view(0))
        nan = float("nan")
        for bad in ([], 5, None, {}, state("R99"), state(up=["R2", 5]), state(up=["R8"]), state(up=[["R2"]]),
                    {**state(), "t": nan}, {**state(), "t": 10 ** 400}, state(routes={PREFIX: "R2"}),
                    state(routes={PREFIX: ["R2", nan]}), state(routes=[1]),
                    message("neighbor", nbr="R8", state="up"), message("neighbor", nbr="R3", state="maybe"),
                    message("route_update", changes={PREFIX: ["R2"]}), message("forward", to=5),
                    message("forward"), message("unknown"), message("alive", "R2")):
            with self.assertRaises((ValueError, KeyError, TypeError)):
                m.apply(bad, "conn")
            self.assertEqual(json.dumps(m.view(0)), before)

    def test_a_connection_speaks_for_one_router_and_starts_with_its_state(self):
        with self.assertRaises(ValueError):
            self.monitor.apply(message("neighbor", nbr="R3", state="up"), "conn")
        with self.assertRaises(ValueError):
            self.monitor.apply(state("R2", up=["R1"]), "conn", known_as="R1")


class EndToEndTest(unittest.TestCase):
    def setUp(self):
        self.topo = load_topology()
        self.monitor = self.start_monitor(("127.0.0.1", 0))

    def start_monitor(self, addr):
        monitor = Monitor(self.topo, addr, verbose=False)
        thread = threading.Thread(target=monitor.serve, daemon=True)
        thread.start()
        self.addCleanup(self.stop_monitor, monitor, thread)
        self.thread = thread
        return monitor

    def stop_monitor(self, monitor, thread):
        try:
            monitor.server.shutdown(socket.SHUT_RDWR)  # Linux keeps the port while accept() waits
        except OSError:
            pass  # macOS refuses this, but there close() is enough
        monitor.server.close()
        thread.join(5)

    def client(self, rid, lock, get_state):
        client = TelemetryClient(self.monitor.server.getsockname(), lock, get_state, retry=0.05)
        client.start()
        self.addCleanup(client.stop)
        return client

    def test_state_then_events(self):
        client = self.client("R1", threading.Lock(), state)
        self.wait(lambda: "R1" in self.monitor.routers)
        client.send(message("neighbor", nbr="R3", state="up"))
        self.wait(lambda: self.monitor.routers["R1"]["up"] == {"R2", "R3"})

    def test_monitor_shows_the_routers_own_tables(self):
        net = Net(self.topo, "ls")
        for rid, router in net.routers.items():
            router.events.sink = self.client(rid, router.lock, router.telemetry_state).send
        matches = lambda: all(
            rid in self.monitor.routers and self.monitor.routers[rid]["routes"]
            == {prefix: [r.next_hop, r.cost] for prefix, r in router.routes.items()}
            for rid, router in net.routers.items())
        self.wait(matches)
        table = dict(net.routers["R1"].routes)
        net.control("R3", "R6", "down")
        self.assertNotEqual(table, net.routers["R1"].routes)
        self.wait(matches)
        self.assertNotIn("R6", self.monitor.routers["R3"]["up"])

    def test_reconnects_and_learns_what_it_missed(self):
        up = ["R2"]
        client = self.client("R1", threading.Lock(), lambda: state(up=up))
        self.wait(lambda: "R1" in self.monitor.routers)
        addr = self.monitor.server.getsockname()
        self.stop_monitor(self.monitor, self.thread)
        self.monitor.routers["R1"]["conn"].shutdown(socket.SHUT_RDWR)  # the monitor dies
        up.append("R3")
        client.send(message("neighbor", nbr="R3", state="up"))
        restarted = self.start_monitor(addr)
        self.wait(lambda: "R1" in restarted.routers)
        self.assertEqual(restarted.routers["R1"]["up"], {"R2", "R3"})

    def test_a_late_goodbye_of_the_old_connection_is_ignored(self):
        first = self.client("R1", threading.Lock(), state)
        self.wait(lambda: "R1" in self.monitor.routers)
        old = self.monitor.routers["R1"]["conn"]
        self.client("R1", threading.Lock(), state)
        self.wait(lambda: self.monitor.routers["R1"]["conn"] is not old)
        first.stop()
        self.wait(lambda: old.fileno() == -1)
        self.assertTrue(self.monitor.routers["R1"]["connected"])

    def test_silence_ends_the_connection_on_both_sides(self):
        with mock.patch("monitor.server.SILENCE_LIMIT", 0.3), mock.patch("common.telemetry.SILENCE_LIMIT", 0.3):
            self.client("R1", threading.Lock(), state)  # its first "alive" is only due after 2 s
            self.wait(lambda: "R1" in self.monitor.routers)
            first = self.monitor.routers["R1"]["conn"]
            self.wait(lambda: self.monitor.routers["R1"]["conn"] is not first)  # gave up, connected again

    def test_alive_messages_keep_a_quiet_connection_open(self):
        with mock.patch("monitor.server.SILENCE_LIMIT", 2), mock.patch("common.telemetry.SILENCE_LIMIT", 2), \
                mock.patch("common.telemetry.ALIVE_EVERY", 0.05):
            self.client("R1", threading.Lock(), state)
            self.wait(lambda: "R1" in self.monitor.routers)
            first = self.monitor.routers["R1"]["conn"]
            time.sleep(2.5)
            self.assertIs(self.monitor.routers["R1"]["conn"], first)
            self.assertTrue(self.monitor.routers["R1"]["connected"])

    def wait(self, done):
        deadline = time.time() + 5
        while not done():
            self.assertLess(time.time(), deadline, "timed out")
            time.sleep(0.01)


if __name__ == "__main__":
    unittest.main()
