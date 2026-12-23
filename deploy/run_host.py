#!/usr/bin/env python3
"""Start everything the config places on this machine. Ctrl-C stops it all.

    python3 deploy/run_host.py host-a --monitor    # R1 to R4 and the dashboard
    python3 deploy/run_host.py host-b              # R5 to R8 and the receiver

Works in any setup: two laptops, or both halves on one laptop with
--config config/topology.local.json. Logs and routing tables go to logs/.
"""
from __future__ import annotations

import argparse
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.config import ConfigError, load_topology  # noqa: E402


def commands(topo, machine: str, args) -> dict:
    """{name: argv} for the monitor, the routers and the receiver of one machine."""
    config = ["--config", str(topo.path)]
    out = {}
    if args.monitor:
        out["monitor"] = ["monitor/server.py", *config, "--web-host", args.web_host]
    for rid, cfg in topo.routers.items():
        if cfg.machine == machine:
            out[rid] = ["router/node.py", "--node", rid, *config, "--mode", args.mode, "--state-dir", args.logs]
            if args.poisoned_reverse:
                out[rid].append("--poisoned-reverse")
            if topo.monitor and not args.no_telemetry:
                out[rid].append("--telemetry")
    receiver = topo.endpoints.get("receiver")
    if receiver and receiver.machine == machine:
        out["receiver"] = ["endpoints/receiver.py", *config]
    return out


def require_address(ip: str):
    """Fail early with a useful message when the network set-up was forgotten."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((ip, 0))
        except OSError:
            raise ConfigError(f"{ip} is not an address of this machine; run deploy/netsetup.py first") from None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("machine", help="machine name from the config")
    ap.add_argument("--config", default=str(ROOT / "config/topology.json"))
    ap.add_argument("--mode", choices=["ls", "dv"], default="ls")
    ap.add_argument("--poisoned-reverse", action="store_true")
    ap.add_argument("--monitor", action="store_true", help="also run the dashboard here")
    ap.add_argument("--web-host", default="127.0.0.1", help="address the dashboard page is served on")
    ap.add_argument("--no-telemetry", action="store_true")
    ap.add_argument("--logs", default="logs")
    args = ap.parse_args(argv)
    args.config, args.logs = str(Path(args.config).resolve()), str(Path(args.logs).resolve())
    topo = load_topology(args.config)
    if args.machine not in topo.machines:
        raise ConfigError(f"unknown machine {args.machine}; the config has {', '.join(topo.machines)}")
    require_address(topo.machines[args.machine]["ip"])
    if args.monitor:
        if not topo.monitor:
            raise ConfigError("the config has no 'monitor' entry")
        require_address(topo.monitor[0])
    Path(args.logs).mkdir(parents=True, exist_ok=True)

    def interrupt(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupt)
    procs = {}
    try:
        for name, command in commands(topo, args.machine, args).items():
            with open(Path(args.logs) / f"{name}.log", "w") as log:
                # A session of its own, so Ctrl-C reaches only this script, which then stops them in turn.
                procs[name] = subprocess.Popen([sys.executable, "-u", *command], cwd=ROOT, stdout=log,
                                               stderr=subprocess.STDOUT, start_new_session=True)
        print(f"{args.machine}: started {', '.join(procs)}; logs in {args.logs}. Ctrl-C to stop.", flush=True)
        if args.monitor:
            print(f"dashboard: http://{args.web_host}:{topo.raw['dashboard']['port']}", flush=True)
        while procs:
            for name in [name for name, proc in procs.items() if proc.poll() is not None]:
                # The others keep running: a dead router is something the network must survive.
                print(f"{name} stopped with code {procs.pop(name).returncode}; see {args.logs}/{name}.log", flush=True)
            time.sleep(0.5)
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        for proc in procs.values():
            proc.terminate()
        for proc in procs.values():
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ConfigError as e:
        sys.exit(f"error: {e}")
