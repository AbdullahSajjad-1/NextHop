#!/usr/bin/env python3
"""Measure NextHop. Every run appends to a CSV in results/ and finished runs are skipped,
so an interrupted experiment continues where it stopped.

    python3 experiments/run.py scaling    # M1, M2, E3: 8 to 64 routers on this machine
    python3 experiments/run.py loss       # M1 with 0, 5, 10% loss between the subnets (Docker)
    python3 experiments/run.py latency    # M3 with loss and delay between the subnets (Docker)
    python3 experiments/run.py goodput    # M4: file transfer under loss (Docker)
    python3 experiments/run.py dashboard  # E1: delay from a router's event to the dashboard (Docker)
    python3 experiments/plot.py           # graphs from the CSVs (needs matplotlib)

One measurement of convergence and overhead:
  1. start the routers, wait until every table equals the Floyd-Warshall answer
  2. steady: count messages for a fixed window in which nothing changes
  3. down:   cut the link whose loss changes the most shortest paths, wait for correct tables
  4. up:     restore it, wait for correct tables
Convergence time is the last table change anywhere minus the moment of the command.
Detection time is when the first end of the link noticed: at once for a cut (the
command tells it), but only at the next HELLO, up to 1 s later, for a restore.
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import random
import statistics
import sys
import time
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.config import load_topology  # noqa: E402
from experiments.lab import COMPOSE, DASHBOARD, MODES, DockerLab, LabError, LocalLab, compose, netem  # noqa: E402
from experiments.topogen import busiest_link, generate  # noqa: E402

RESULTS = ROOT / "results"
WORK = "logs/experiments"
CONTROL = ("HELLO", "LSA", "DV")
CONTROL_PORT = load_topology(ROOT / "config/topology.json").endpoints["sender"].port
ROUTING_FIELDS = [
    "lab", "routers", "links", "seed", "loss_pct", "delay_ms", "mode", "run", "phase", "link",
    "window_s", "correct", "detect_ms", "convergence_ms", "routers_changed", "table_changes",
    "msgs", "bytes", "triggered_msgs", "triggered_bytes", "cpu_pct", "neighbor_timeouts",
]
LATENCY_FIELDS = ["loss_pct", "delay_ms", "run", "seq", "status", "rtt_ms", "path"]
GOODPUT_FIELDS = ["loss_pct", "run", "bytes", "seconds", "goodput_kBps", "sent", "resent",
                  "delivery_ratio", "sha_ok"]


class Table:
    """An append-only CSV that knows which runs it already holds."""

    def __init__(self, path: Path, fields: List[str], key: List[str], fresh: bool):
        self.path, self.fields, self.key = path, fields, key
        self.done = set()
        path.parent.mkdir(parents=True, exist_ok=True)
        if fresh or not path.exists():
            with open(path, "w", newline="") as f:
                csv.writer(f).writerow(fields)
        else:
            with open(path, newline="") as f:
                self.done = {tuple(row[k] for k in key) for row in csv.DictReader(f)}

    def has(self, **key) -> bool:
        return tuple(str(key[k]) for k in self.key) in self.done

    def add(self, rows: List[dict]):
        """All rows of one run together, so a run is either complete in the file or absent."""
        with open(self.path, "a", newline="") as f:
            csv.DictWriter(f, self.fields).writerows(rows)


def total(snap: Dict[str, dict], counter: str, i: int) -> int:
    """Sum messages (i=0) or bytes (i=1) of all control types over all routers."""
    return sum(s[counter].get(t, [0, 0])[i] for s in snap.values() for t in CONTROL)


def phase_row(name: str, a: Dict[str, dict], b: Dict[str, dict]) -> dict:
    """What all routers together sent and used between two snapshots."""
    window = statistics.mean(b[r]["t"] - a[r]["t"] for r in a)
    return {
        "phase": name, "window_s": round(window, 3),
        "msgs": total(b, "tx", 0) - total(a, "tx", 0),
        "bytes": total(b, "tx", 1) - total(a, "tx", 1),
        "triggered_msgs": total(b, "triggered", 0) - total(a, "triggered", 0),
        "triggered_bytes": total(b, "triggered", 1) - total(a, "triggered", 1),
        "cpu_pct": round(100 * sum(b[r]["cpu_s"] - a[r]["cpu_s"] for r in a) / window, 1),
    }


def measure(lab, link, steady_s: float, timeout: float) -> List[dict]:
    """Steady state, then a cut, then a restore, on a lab whose routers were just started."""
    if not lab.settle(timeout=timeout):
        raise LabError(f"no correct tables within {timeout:.0f} s of starting; see {lab.out_dir}/")
    before = lab.snapshot()
    lost = lab.timeouts
    time.sleep(steady_s)  # the measurement window itself
    after = lab.snapshot()
    rows = [{**phase_row("steady", before, after), "correct": int(lab.settle(timeout=timeout)),
             "neighbor_timeouts": lab.timeouts - lost}]
    for state in ("down", "up"):
        before, lost = after, lab.timeouts
        seen, seen_nbr = len(lab.updates), len(lab.neighbor_events)
        t0 = lab.set_link(link, state)
        correct = lab.settle(cut=[link] if state == "down" else [], timeout=timeout)
        after = lab.snapshot()
        ms = lambda t: round((t - t0) * 1000, 3)
        updates = [e for e in lab.updates[seen:] if e["t"] >= t0]
        noticed = [e["t"] for e in lab.neighbor_events[seen_nbr:] if {e["router"], e["nbr"]} == set(link)]
        rows.append({
            **phase_row(state, before, after), "correct": int(correct),
            "detect_ms": ms(min(noticed)) if noticed else "",
            "convergence_ms": ms(max(e["t"] for e in updates)) if updates else "",
            "routers_changed": len({e["router"] for e in updates}), "table_changes": len(updates),
            "neighbor_timeouts": lab.timeouts - lost,
        })
    return rows


def report(label: str, rows: List[dict]):
    steady, down, up = rows
    bad = "" if all(r["correct"] and not r["neighbor_timeouts"] for r in rows) else "  CHECK THIS RUN"
    print(f"{label}: steady {steady['msgs'] / steady['window_s']:.0f} msg/s, "
          f"cpu {steady['cpu_pct']:.0f}%; down {down['convergence_ms']} ms, "
          f"{down['triggered_msgs']} msgs; up {up['convergence_ms']} ms, "
          f"{up['triggered_msgs']} msgs{bad}", flush=True)


# ---------------------------------------------------------------- experiments
def scaling(args):
    """Each run number uses its own random topology, and every mode gets the same ones, so the
    modes are compared on equal terms and the error bars include the choice of network."""
    table = Table(RESULTS / "scaling.csv", ROUTING_FIELDS, ["routers", "mode", "run"], args.fresh)
    (ROOT / WORK).mkdir(parents=True, exist_ok=True)
    for n in args.sizes:
        for run in range(1, args.runs + 1):
            todo = [m for m in args.modes if not table.has(routers=n, mode=m, run=run)]
            if not todo:
                continue
            config = f"{WORK}/topology-n{n}-s{run}.json"
            (ROOT / config).write_text(json.dumps(generate(n, run), indent=1))
            link = None
            for mode in todo:
                with LocalLab(config, mode, f"{WORK}/scaling-n{n}-{mode}-{run}") as lab:
                    link = link or busiest_link(lab.topo)
                    rows = measure(lab, link, args.steady, args.timeout)
                table.add([{"lab": "local", "routers": n, "links": len(lab.topo.links), "seed": run,
                            "loss_pct": 0, "delay_ms": 0, "mode": mode, "run": run,
                            "link": "-".join(link), **r} for r in rows])
                report(f"n={n} run={run} {mode:<5}", rows)


def docker_up():
    print("starting the Docker lab", flush=True)
    compose("up", "-d", "--build")


def loss(args):
    table = Table(RESULTS / "loss.csv", ROUTING_FIELDS, ["loss_pct", "mode", "run"], args.fresh)
    docker_up()
    link = ("R3", "R6")  # the primary cross-subnet link, whose repair must itself cross the lossy path
    try:
        for pct in args.loss:
            netem(pct, 0, CONTROL_PORT)
            for run in range(1, args.runs + 1):
                for mode in args.modes:
                    if table.has(loss_pct=pct, mode=mode, run=run):
                        continue
                    with DockerLab("config/topology.json", mode, f"{WORK}/loss-{pct}-{mode}-{run}") as lab:
                        rows = measure(lab, link, args.steady, args.timeout)
                    table.add([{"lab": "docker", "routers": len(lab.topo.routers),
                                "links": len(lab.topo.links), "seed": "", "loss_pct": pct,
                                "delay_ms": 0, "mode": mode, "run": run, "link": "-".join(link), **r}
                               for r in rows])
                    report(f"loss={pct}% run={run} {mode:<5}", rows)
    finally:
        docker_down(args)


def latency(args):
    table = Table(RESULTS / "latency.csv", LATENCY_FIELDS, ["loss_pct", "delay_ms", "run"], args.fresh)
    docker_up()
    out = f"{WORK}/latency"
    try:
        with DockerLab("config/topology.json", "ls", out) as lab:
            lab.spawn("host-b", ["endpoints/receiver.py", "--config", lab.config], f"{out}/receiver.log")
            netem(0, 0, CONTROL_PORT)
            if not lab.settle(timeout=args.timeout):
                raise LabError(f"routers did not converge; see {out}/")
            # Every condition once, then every condition again: if the machine slows down for a
            # while, it disturbs all conditions alike instead of looking like an effect of one.
            for run, pct, delay in itertools.product(range(1, args.runs + 1), args.loss, args.delay):
                if table.has(loss_pct=pct, delay_ms=delay, run=run):
                    continue
                netem(pct, delay, CONTROL_PORT)
                name = f"{out}/rtt-{pct}-{delay}-{run}.csv"
                lab.run("host-a", ["endpoints/sender.py", "--config", lab.config, "--send", "x" * 64,
                                   "--count", str(args.count), "--interval", "0.02",
                                   "--timeout", "0.5", "--retries", "0", "--csv", name], timeout=600)
                with open(ROOT / name, newline="") as f:
                    packets = list(csv.DictReader(f))
                table.add([{"loss_pct": pct, "delay_ms": delay, "run": run,
                            **{k: p[k] for k in ("seq", "status", "rtt_ms", "path")}} for p in packets])
                rtts = [float(p["rtt_ms"]) for p in packets if p["status"] == "ACK"]
                print(f"run={run} loss={pct}% delay={delay} ms: {len(rtts)}/{len(packets)} answered, "
                      f"mean {statistics.mean(rtts):.2f} ms, "
                      f"p95 {statistics.quantiles(rtts, n=20)[-1]:.2f} ms", flush=True)
    finally:
        docker_down(args)


def goodput(args):
    """M4: one file from host-a to host-b under loss."""
    table = Table(RESULTS / "transfer.csv", GOODPUT_FIELDS, ["loss_pct", "run"], args.fresh)
    docker_up()
    out = f"{WORK}/goodput"
    try:
        with DockerLab("config/topology.json", "ls", out) as lab:
            lab.spawn("host-b", ["endpoints/receiver.py", "--config", lab.config,
                                 "--out", f"{out}/received"], f"{out}/receiver.log")
            data = f"{out}/test.bin"
            (ROOT / data).write_bytes(random.Random(1).randbytes(args.size))
            netem(0, 0, CONTROL_PORT)
            if not lab.settle(timeout=args.timeout):
                raise LabError(f"routers did not converge; see {out}/")
            # alternate the conditions, as in latency()
            for run, pct in itertools.product(range(1, args.runs + 1), args.loss):
                if table.has(loss_pct=pct, run=run):
                    continue
                netem(pct, 0, CONTROL_PORT)
                name = f"{out}/goodput-{pct}-{run}.csv"
                log = lab.run("host-a", ["endpoints/sender.py", "--config", lab.config, "--send-file",
                                         data, "--timeout", "0.5", "--csv", name], timeout=600)
                if not (ROOT / name).exists():
                    raise LabError(f"transfer failed:\n{log}")
                with open(ROOT / name, newline="") as f:
                    row = next(csv.DictReader(f))
                table.add([{"loss_pct": pct, "run": run, **row}])
                print(f"run={run} loss={pct}%: {float(row['goodput_kBps']):.1f} kB/s, "
                      f"delivery ratio {float(row['delivery_ratio']):.3f}, SHA ok {row['sha_ok']}", flush=True)
    finally:
        docker_down(args)


def dashboard(args):
    """E1: how old is an event when the dashboard's stream delivers it? The probe runs next to
    the monitor, so it reads the same clock as the routers and no clock correction is needed.
    The browser then only has to draw, which takes one screen refresh."""
    table = Table(RESULTS / "dashboard.csv", ["run", "delay_ms"], ["run"], args.fresh)
    compose(*DASHBOARD, "up", "-d", "--build")
    out = f"{WORK}/dashboard"
    sender = "python3 endpoints/sender.py"
    cycle = f"{sender} --break-link R3 R6 && sleep 0.5 && {sender} --restore-link R3 R6 && sleep 1.2"
    try:
        with DockerLab("config/topology.json", "ls", out, ["--telemetry"]) as lab:
            if not lab.settle(timeout=args.timeout):
                raise LabError(f"routers did not converge; see {out}/")
            url = f"http://127.0.0.1:{lab.topo.raw['dashboard']['port']}/events"
            for run in range(1, args.runs + 1):
                if table.has(run=run):
                    continue
                log = ROOT / out / f"delays-{run}.txt"
                lab.spawn("monitor", ["experiments/delay_probe.py", url], f"{out}/{log.name}")
                time.sleep(1.5)
                compose("exec", "-T", "host-a", "sh", "-c", " && ".join([cycle] * 4))
                compose("exec", "-T", "monitor", "pkill", "-f", "delay_probe.py")
                delays = [float(x) for x in log.read_text().split()]
                if len(delays) < 40:  # each cut and each restore changes several tables
                    raise LabError(f"only {len(delays)} events reached the probe; see {log}")
                table.add([{"run": run, "delay_ms": d} for d in delays])
                print(f"run={run}: {len(delays)} events, median {statistics.median(delays):.1f} ms, "
                      f"p95 {statistics.quantiles(delays, n=20)[-1]:.1f} ms", flush=True)
    finally:
        docker_down(args)


def docker_down(args):
    if args.keep_up:
        print(f"lab left running; stop it with: {' '.join([*COMPOSE, *DASHBOARD])} down")
    else:
        compose(*DASHBOARD, "down", "--remove-orphans", "-t", "2", check=False)


def main(argv=None):
    ap = argparse.ArgumentParser(description="NextHop experiments",
                                 formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("experiment", choices=["scaling", "loss", "latency", "goodput", "dashboard"])
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--sizes", type=int, nargs="+", default=[8, 16, 32, 64])
    ap.add_argument("--modes", nargs="+", choices=list(MODES), default=list(MODES))
    ap.add_argument("--loss", type=int, nargs="+", default=[0, 5, 10], help="percent, each way")
    ap.add_argument("--delay", type=int, nargs="+", default=[0, 20], help="ms, each way")
    ap.add_argument("--steady", type=float, default=10.0,
                    help="seconds; 10 covers whole LSA (5 s) and DV (2 s) periods")
    ap.add_argument("--count", type=int, default=200, help="latency: packets per run")
    ap.add_argument("--size", type=int, default=500_000, help="goodput: file size in bytes")
    ap.add_argument("--timeout", type=float, default=90.0, help="seconds to wait for correct tables")
    ap.add_argument("--fresh", action="store_true", help="discard earlier results of this experiment")
    ap.add_argument("--keep-up", action="store_true", help="leave the Docker lab running")
    args = ap.parse_args(argv)
    try:
        {"scaling": scaling, "loss": loss, "latency": latency,
         "goodput": goodput, "dashboard": dashboard}[args.experiment](args)
    except LabError as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
