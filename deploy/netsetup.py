#!/usr/bin/env python3
"""Turn a machine into one part of the two-laptop network: the router or a host.

    sudo python3 deploy/netsetup.py up router            # MacBook A, or any Linux machine
    sudo python3 deploy/netsetup.py up host-a monitor    # Linux VM on MacBook A, runs the dashboard
    sudo python3 deploy/netsetup.py up host-b            # MacBook B
    python3 deploy/netsetup.py check host-a              # do packets really cross the router?
    sudo python3 deploy/netsetup.py down host-a monitor  # undo

All machines share one LAN and keep their normal address. Each gets a second address in its
own NextHop subnet, so the only way to the other subnets is through the router, which has one
address in every subnet on the same interface ("router on a stick"). Every address comes from
the config file. Add --dry-run to print the commands without running them.
"""
from __future__ import annotations

import argparse
import ipaddress
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import ConfigError, load_topology  # noqa: E402

ROUTER = "router"


def lans(topo) -> dict:
    """{role: (network, gateway, address)} for every subnet in the config."""
    entries = dict(topo.machines)
    if "subnet" in topo.raw.get("monitor", {}):
        entries["monitor"] = topo.raw["monitor"]
    out = {}
    for role, m in entries.items():
        if "subnet" not in m or "gateway" not in m:
            raise ConfigError(f"'{role}' needs a subnet and a gateway in the config")
        net = ipaddress.IPv4Network(m["subnet"])
        for key in ("ip", "gateway"):
            if ipaddress.IPv4Address(m[key]) not in net:
                raise ConfigError(f"'{role}': {key} {m[key]} is not inside {net}")
        out[role] = (net, m["gateway"], m["ip"])
    return out


def plan(topo, roles, system: str, iface: str):
    """[(command that sets up, command that undoes it)] for one machine. Runs nothing."""
    nets = lans(topo)
    if ROUTER in roles:
        if len(roles) > 1 or system not in ("Linux", "Darwin"):
            raise ConfigError("the router must be a macOS or Linux machine with no other role")
        if system == "Darwin":
            return ([(f"ifconfig {iface} alias {gateway} netmask {net.netmask}", f"ifconfig {iface} -alias {gateway}")
                     for net, gateway, _ in nets.values()]
                    + [("sysctl -w net.inet.ip.forwarding=1", "sysctl -w net.inet.ip.forwarding=0"),
                       ("sysctl -w net.inet.ip.redirect=0", "sysctl -w net.inet.ip.redirect=1")])
        steps = [(f"ip addr replace {gateway}/{net.prefixlen} dev {iface}",
                  f"ip addr del {gateway}/{net.prefixlen} dev {iface}") for net, gateway, _ in nets.values()]
        steps.append(("sysctl -w net.ipv4.ip_forward=1", "sysctl -w net.ipv4.ip_forward=0"))
        # Both subnets are on one wire, so Linux would advise each host to skip the router and
        # talk directly (ICMP redirect). A host that follows the advice is no longer routed.
        steps += [(f"sysctl -w net.ipv4.conf.{name}.send_redirects=0",
                   f"sysctl -w net.ipv4.conf.{name}.send_redirects=1") for name in ("all", iface)]
        return steps

    unknown = [r for r in roles if r not in nets]
    if unknown:
        raise ConfigError(f"unknown role {unknown[0]}; the config has {', '.join([ROUTER, *nets])}")
    gateway = nets[roles[0]][1]
    others = [net for role, (net, _, _) in nets.items() if role not in roles]
    if system == "Darwin":
        return ([(f"ifconfig {iface} alias {ip} netmask {net.netmask}", f"ifconfig {iface} -alias {ip}")
                 for net, _, ip in (nets[r] for r in roles)]
                + [(f"route -n add -net {net} {gateway}", f"route -n delete -net {net} {gateway}")
                   for net in others])
    if system == "Linux":
        return ([(f"ip addr replace {ip}/{net.prefixlen} dev {iface}", f"ip addr del {ip}/{net.prefixlen} dev {iface}")
                 for net, _, ip in (nets[r] for r in roles)]
                + [(f"ip route replace {net} via {gateway}", f"ip route del {net} via {gateway}")
                   for net in others])
    raise ConfigError(f"{system} is not supported; use macOS or Linux")


def default_interface(system: str) -> str:
    """The interface that already reaches the LAN."""
    command, pattern = ((["route", "-n", "get", "default"], r"interface: (\S+)") if system == "Darwin"
                        else (["ip", "route", "show", "default"], r"dev (\S+)"))
    found = re.search(pattern, subprocess.run(command, capture_output=True, text=True).stdout)
    if not found:
        raise ConfigError("no default route found; name the interface with --iface")
    return found.group(1)


def hops(target: str) -> list:
    """The routers and host that answer on the way to target ('*' for no answer)."""
    if not shutil.which("traceroute"):  # a fresh Ubuntu has only ping, so raise the TTL by hand
        path = []
        while len(path) < 4 and target not in path:
            out = subprocess.run(["ping", "-n", "-c", "1", "-W", "2", "-t", str(len(path) + 1), target],
                                 capture_output=True, text=True).stdout
            found = re.search(r"from (\d+(?:\.\d+){3})", out, re.I)
            path.append(found.group(1) if found else "*")
        return path
    out = subprocess.run(["traceroute", "-n", "-q", "1", "-w", "2", "-m", "4", target],
                         capture_output=True, text=True).stdout
    return re.findall(r"^\s*\d+\s+(\S+)", out, re.M)


def check(topo, role: str) -> bool:
    """Every other host must answer, and exactly one router must be on the way."""
    nets, ok = lans(topo), True
    if role not in topo.machines:
        raise ConfigError(f"check runs on one of {', '.join(topo.machines)}")
    gateway = nets[role][1]
    for other in topo.machines:
        if other == role:
            continue
        target = nets[other][2]
        path = hops(target)
        # The router may answer with any of its addresses; what matters is that it is on the way.
        good = len(path) == 2 and path[0] != "*" and path[1] == target
        ok &= good
        print(f"{'PASS' if good else 'FAIL'}  {role} -> {other}: {' -> '.join(path) or 'no answer'}"
              f"   (expected {gateway} -> {target})")
    if not ok:
        print("If the router's address is missing from the path, the packets are not being routed.\n"
              "See README section 9: is the router set up, and does the Wi-Fi let clients talk to each other?")
    return ok


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["up", "down", "check"])
    ap.add_argument("roles", nargs="+", help="router, monitor or a machine name from the config")
    ap.add_argument("--config", default=None)
    ap.add_argument("--iface", default=None, help="network interface (default: the one with the default route)")
    ap.add_argument("--dry-run", action="store_true", help="print the commands only")
    args = ap.parse_args(argv)
    system = platform.system()
    topo = load_topology(args.config)
    if args.action == "check":
        return 0 if check(topo, args.roles[0]) else 1

    steps = plan(topo, args.roles, system, args.iface or default_interface(system))
    commands = [up for up, _ in steps] if args.action == "up" else [down for _, down in reversed(steps)]
    failed = 0
    for command in commands:
        print(f"+ {command}", flush=True)
        if not args.dry_run:
            failed += subprocess.run(command.split(), stdout=subprocess.DEVNULL).returncode != 0
    if failed:
        print(f"{failed} of {len(commands)} commands failed" + (" (already undone?)" if args.action == "down" else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ConfigError, OSError) as e:
        sys.exit(f"error: {e}")
