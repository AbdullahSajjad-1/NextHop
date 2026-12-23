"""The commands for the two-laptop network, checked without changing any network."""
import argparse
import unittest

from common.config import ConfigError, load_topology
from deploy.netsetup import plan
from deploy.run_host import commands


class NetSetupTest(unittest.TestCase):
    def setUp(self):
        self.topo = load_topology()

    def up(self, *roles, system="Linux"):
        return [up for up, _ in plan(self.topo, roles, system, "en0")]

    def test_router_has_an_address_in_every_subnet_and_forwards(self):
        up = self.up("router")
        for gateway in ("10.1.7.1/26", "10.1.7.65/27", "10.1.7.97/28"):
            self.assertIn(f"ip addr replace {gateway} dev en0", up)
        self.assertIn("sysctl -w net.ipv4.ip_forward=1", up)
        self.assertIn("sysctl -w net.ipv4.conf.all.send_redirects=0", up)
        self.assertIn("sysctl -w net.ipv4.conf.en0.send_redirects=0", up)

    def test_macbook(self):
        self.assertEqual(self.up("host-b", system="Darwin"), [
            "ifconfig en0 alias 10.1.7.66 netmask 255.255.255.224",
            "route -n add -net 10.1.7.0/26 10.1.7.65",
            "route -n add -net 10.1.7.96/28 10.1.7.65"])

    def test_no_route_to_a_subnet_the_machine_is_already_in(self):
        self.assertEqual(self.up("host-a", "monitor", system="Darwin"), [
            "ifconfig en0 alias 10.1.7.2 netmask 255.255.255.192",
            "ifconfig en0 alias 10.1.7.98 netmask 255.255.255.240",
            "route -n add -net 10.1.7.64/27 10.1.7.1"])

    def test_every_step_can_be_undone(self):
        for roles, system in ((["router"], "Linux"), (["host-a"], "Linux"), (["host-a"], "Darwin")):
            for up, down in plan(self.topo, roles, system, "en0"):
                self.assertNotEqual(up, down)
                self.assertEqual(up.split()[0], down.split()[0])

    def test_rejects_impossible_roles(self):
        for roles, system in ((["host-z"], "Linux"), (["router"], "Darwin"), (["router", "host-a"], "Linux"),
                              (["host-a"], "Windows")):
            with self.assertRaises(ConfigError):
                plan(self.topo, roles, system, "en0")


class RunHostTest(unittest.TestCase):
    def test_the_two_hosts_together_run_everything_once(self):
        topo = load_topology()
        args = argparse.Namespace(monitor=False, web_host="127.0.0.1", mode="dv", poisoned_reverse=True,
                                  no_telemetry=False, logs="logs")
        a, b = commands(topo, "host-a", args), commands(topo, "host-b", args)
        self.assertEqual(list(a), ["R1", "R2", "R3", "R4"])
        self.assertEqual(list(b), ["R5", "R6", "R7", "R8", "receiver"])
        self.assertIn("--telemetry", a["R1"])
        self.assertIn("--poisoned-reverse", a["R1"])
        args.monitor = True
        self.assertIn("monitor", commands(topo, "host-a", args))


if __name__ == "__main__":
    unittest.main()
