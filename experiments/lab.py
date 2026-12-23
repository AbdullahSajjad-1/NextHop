"""Run every router of one topology and follow what each of them does.

LocalLab runs the routers as processes on this machine (127.0.0.1), DockerLab
runs them in the two-subnet lab. Both start the same router/node.py and read the
same event files, so an experiment does not care which one it is given.
"""
from __future__ import annotations

import json
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.config import load_topology  # noqa: E402
from experiments.topogen import all_pairs  # noqa: E402

POLL = 0.1  # seconds between looks at the event files
MODES = {"ls": ["--mode", "ls"], "dv": ["--mode", "dv"],
         "dv-pr": ["--mode", "dv", "--poisoned-reverse"]}


class LabError(RuntimeError):
    pass


class Lab:
    """config and out_dir are relative to the project root, which is /app inside the containers."""
    python = "python3"

    def __init__(self, config: str, mode: str, out_dir: str, router_args: Sequence[str] = ()):
        self.config, self.mode, self.out_dir = config, mode, out_dir
        self.router_args = router_args
        self.topo = load_topology(ROOT / config)
        self.owner = {cfg.prefix: rid for rid, cfg in self.topo.routers.items()}
        self.offset = {rid: 0 for rid in self.topo.routers}
        self.tables: Dict[str, Dict[str, int]] = {rid: {} for rid in self.topo.routers}
        self.updates: List[dict] = []       # every route_update, in the order read
        self.neighbor_events: List[dict] = []
        self.snapshots: Dict[str, List[dict]] = {rid: [] for rid in self.topo.routers}
        self.timeouts = 0                   # neighbors lost to silence, not to a command
        self.changed_at = time.monotonic()  # when we last saw any table change

    # ------------------------------------------------- what a backend supplies
    def spawn(self, machine: str, argv: List[str], log: str):
        raise NotImplementedError

    def run(self, machine: str, argv: List[str], timeout: float = 60) -> str:
        raise NotImplementedError

    def signal_routers(self):
        raise NotImplementedError

    def stop(self):
        raise NotImplementedError

    # -------------------------------------------------------------- lifecycle
    def __enter__(self):
        out = ROOT / self.out_dir
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        try:
            for rid, cfg in self.topo.routers.items():
                self.spawn(cfg.machine, ["router/node.py", "--node", rid, "--config", self.config,
                                         "--state-dir", self.out_dir, *MODES[self.mode],
                                         *self.router_args],
                           f"{self.out_dir}/{rid}.log")
        except BaseException:
            self.stop()
            raise
        return self

    def __exit__(self, *_):
        self.stop()

    # ------------------------------------------------------------ event files
    def poll(self):
        """Read new complete lines from every router's event file."""
        for rid in self.topo.routers:
            try:
                with open(ROOT / self.out_dir / f"{rid}.events.jsonl", "rb") as f:
                    f.seek(self.offset[rid])
                    data = f.read()
            except FileNotFoundError:
                continue  # not started yet
            data = data[:data.rfind(b"\n") + 1]
            self.offset[rid] += len(data)
            for text in data.splitlines():
                self.on_event(rid, json.loads(text))

    def on_event(self, rid: str, e: dict):
        if e["kind"] == "route_update":
            self.updates.append(e)
            self.changed_at = time.monotonic()
            for prefix, route in e["changes"].items():
                dest = self.owner.get(prefix)  # None for an endpoint's /32
                if dest and route:
                    self.tables[rid][dest] = route[1]
                elif dest:
                    self.tables[rid].pop(dest, None)
        elif e["kind"] == "snapshot":
            self.snapshots[rid].append(e)
        elif e["kind"] == "neighbor":
            self.neighbor_events.append(e)
            self.timeouts += e["reason"].startswith("no HELLO")

    # --------------------------------------------------------------- actions
    def settle(self, cut=(), timeout: float = 60, quiet: float = 1.0) -> bool:
        """Wait until every table is correct and nothing has changed for `quiet` seconds."""
        expected = all_pairs(self.topo, cut)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.poll()
            if self.tables == expected and time.monotonic() - self.changed_at >= quiet:
                return True
            time.sleep(POLL)
        return False

    def snapshot(self, timeout: float = 10) -> Dict[str, dict]:
        """Ask every router for its counters and wait for all the answers."""
        want = {rid: len(s) + 1 for rid, s in self.snapshots.items()}
        self.signal_routers()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.poll()
            if all(len(self.snapshots[rid]) >= n for rid, n in want.items()):
                return {rid: s[-1] for rid, s in self.snapshots.items()}
            time.sleep(POLL)
        missing = [rid for rid, n in want.items() if len(self.snapshots[rid]) < n]
        raise LabError(f"no counters from {', '.join(missing)}; see {self.out_dir}/")

    def set_link(self, link: Tuple[str, str], state: str) -> float:
        """Cut or restore a link. Returns the event time stamped by the sender."""
        flag = "--break-link" if state == "down" else "--restore-link"
        out = self.run(self.topo.endpoints["sender"].machine,
                       ["endpoints/sender.py", "--config", self.config, flag, *link])
        if out.count("applied=True") != 2:
            raise LabError(f"{flag} {link} was not confirmed by both routers:\n{out}")
        return float(re.search(r"t0=([\d.]+)", out).group(1))


class LocalLab(Lab):
    python = sys.executable

    def __init__(self, *args):
        super().__init__(*args)
        self.procs: List[subprocess.Popen] = []

    def spawn(self, machine, argv, log):
        with open(ROOT / log, "w") as f:
            self.procs.append(subprocess.Popen([self.python, "-u", *argv], cwd=ROOT, stdout=f,
                                               stderr=subprocess.STDOUT))

    def run(self, machine, argv, timeout=60):
        return subprocess.run([self.python, *argv], cwd=ROOT, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=timeout).stdout

    def signal_routers(self):
        for proc in self.procs:
            if proc.poll() is not None:
                raise LabError(f"a router exited early; see {self.out_dir}/")
            proc.send_signal(signal.SIGUSR1)

    def stop(self):
        for proc in self.procs:
            proc.terminate()
        for proc in self.procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        self.procs = []


COMPOSE = ["docker", "compose", "-f", "docker/docker-compose.yml"]
DASHBOARD = ("--profile", "dashboard")  # include the monitor container


def compose(*args, timeout: float = 600, check: bool = True) -> str:
    done = subprocess.run([*COMPOSE, *args], cwd=ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, timeout=timeout)
    if check and done.returncode:
        raise LabError(f"docker compose {' '.join(args)} failed:\n{done.stdout}")
    return done.stdout


class DockerLab(Lab):
    """Needs the containers up already (compose up -d)."""

    def machines(self):
        return sorted({cfg.machine for cfg in self.topo.routers.values()})

    def spawn(self, machine, argv, log):
        # exec, so the router replaces the shell and signals reach it directly
        compose("exec", "-d", machine, "sh", "-c",
                f"exec {self.python} -u {' '.join(argv)} > {log} 2>&1")

    def run(self, machine, argv, timeout=60):
        return compose("exec", "-T", machine, self.python, *argv, timeout=timeout, check=False)

    def signal_routers(self):
        for machine in self.machines():
            compose("exec", "-T", machine, "pkill", "-USR1", "-f", "router/node.py")

    def stop(self):
        for machine in self.machines():
            compose("exec", "-T", machine, "pkill", "-f", "router/node.py|endpoints/receiver.py",
                    check=False)


def netem(loss_pct: float, delay_ms: float, control_port: int, interfaces=None) -> str:
    """Impair both directions at the Linux router. netem shapes what an interface sends, so
    putting it on both interfaces hits every cross-subnet packet exactly once each way.

    The experimenter's own commands (control_port) bypass it through a second band: a lost
    cut command would be retried after 1 s and that second counted as slow routing.
    """
    tc = lambda *args, check=True: compose("exec", "-T", "os-router", "tc", *args, check=check)
    if interfaces is None:
        topo = load_topology(ROOT / "config/topology.json")
        gateways = {m["gateway"] for m in topo.machines.values()}
        lines = compose("exec", "-T", "os-router", "ip", "-o", "-4", "addr", "show").splitlines()
        interfaces = [l.split()[1] for l in lines
                      if len(l.split()) > 3 and l.split()[3].split("/")[0] in gateways]
    for dev in interfaces:
        tc("qdisc", "del", "dev", dev, "root", check=False)  # fails harmlessly when there is none
        if not (loss_pct or delay_ms):
            continue
        tc("qdisc", "add", "dev", dev, "root", "handle", "1:", "prio", "bands", "2", "priomap", *["0"] * 16)
        tc("qdisc", "add", "dev", dev, "parent", "1:1", "handle", "10:", "netem", "limit", "10000",
           "delay", f"{delay_ms}ms", "loss", f"{loss_pct}%")
        for side in ("sport", "dport"):
            tc("filter", "add", "dev", dev, "parent", "1:", "protocol", "ip", "prio", "1", "u32",
               "match", "ip", "protocol", "17", "0xff", "match", "ip", side, str(control_port), "0xffff",
               "flowid", "1:2")
    return tc("-s", "qdisc", "show")
