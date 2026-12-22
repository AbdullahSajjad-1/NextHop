#!/usr/bin/env python3
"""Make captures/tcp.pcapng (set-up and tear-down) and captures/loss.pcapng (loss and resend).

    python3 scripts/capture_tcp_loss.py
"""
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.config import load_topology  # noqa: E402
from experiments.lab import DockerLab, compose, netem  # noqa: E402

CONFIG = "config/topology.json"
OUT = "logs/capture"
topo = load_topology(ROOT / CONFIG)
PROFILE = ("--profile", "dashboard")


def router_do(*args, **kw):
    return compose("exec", "-T", "os-router", *args, **kw)


def interfaces():
    found = {}
    for line in router_do("ip", "-o", "-4", "addr", "show").splitlines():
        parts = line.split()
        if len(parts) > 3:
            found[parts[3].split("/")[0]] = parts[1]
    return [found[topo.machines[m]["gateway"]] for m in ("host-a", "host-b")]


def start_capture(name, ifs, expr):
    for n, dev in enumerate(ifs, 1):
        compose("exec", "-d", "os-router", "tcpdump", "-i", dev, "-U", "-s", "0",
                "-w", f"/captures/{name}{n}.pcap", expr)


def stop_captures(name, ifs):
    time.sleep(1)
    router_do("pkill", "-INT", "tcpdump", check=False)
    time.sleep(1)
    router_do("python3", "scripts/pcap_merge.py", f"/captures/{name}.pcapng",
              *[f"/captures/{name}{n}.pcap:subnet{n}" for n in range(1, len(ifs) + 1)])
    print(f"saved captures/{name}.pcapng")


def main():
    (ROOT / OUT).mkdir(parents=True, exist_ok=True)
    (ROOT / "captures").mkdir(exist_ok=True)
    (ROOT / OUT / "test.bin").write_bytes(random.Random(1).randbytes(50_000))
    lab = DockerLab(CONFIG, "ls", OUT)
    try:
        compose(*PROFILE, "up", "-d", "--build")
        time.sleep(2)
        ifs = interfaces()

        start_capture("tcp", ifs[:1], "tcp port %d" % topo.monitor[1])
        time.sleep(1)
        for rid, cfg in topo.routers.items():
            lab.spawn(cfg.machine, ["router/node.py", "--node", rid, "--config", CONFIG, "--telemetry"],
                      f"{OUT}/{rid}.log")
        lab.spawn("host-b", ["endpoints/receiver.py", "--config", CONFIG, "--out", f"{OUT}/received"],
                  f"{OUT}/receiver.log")
        time.sleep(6)
        compose("exec", "-T", "host-a", "pkill", "-f", "node.py --node R1 ", check=False)  # tear-down
        stop_captures("tcp", ifs[:1])

        lab.spawn("host-a", ["router/node.py", "--node", "R1", "--config", CONFIG], f"{OUT}/R1.log")
        time.sleep(5)
        start_capture("loss", ifs, "udp")
        time.sleep(1)
        netem(10, 0, topo.endpoints["sender"].port)
        log = lab.run("host-a", ["endpoints/sender.py", "--config", CONFIG, "--send-file",
                                 f"{OUT}/test.bin", "--timeout", "0.5"])
        netem(0, 0, topo.endpoints["sender"].port)
        stop_captures("loss", ifs)

        print(log.strip().splitlines()[-1])
        resent = [line.split()[1] for line in log.splitlines() if line.startswith("resend ")]
        if resent:
            print(f'Wireshark filter for one loss: frame contains "\\"{resent[0]}\\""')
        else:
            print("Nothing was lost this time; run the script again.")
    finally:
        compose(*PROFILE, "down", "--remove-orphans", "-t", "2", check=False)


if __name__ == "__main__":
    main()
