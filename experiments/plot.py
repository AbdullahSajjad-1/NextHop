#!/usr/bin/env python3
"""Draw the report's graphs from results/*.csv into results/figures/, plus results/summary.md.

    python3 -m venv .venv && .venv/bin/pip install -r requirements-plots.txt
    .venv/bin/python experiments/plot.py

Lines and bars are means over the runs; error bars run from the smallest to the
largest run, because three runs are too few for a standard deviation to mean much.
A graph is skipped when its CSV does not exist yet.
"""
from __future__ import annotations

import csv
import statistics
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
FIGURES = RESULTS / "figures"

INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
# One color and marker per algorithm in every graph (colorblind-checked as a set).
MODES = {"ls": ("Link state", "#257de0", "o"),
         "dv": ("Distance vector", "#f47230", "s"),
         "dv-pr": ("Distance vector, poisoned reverse", "#00b894", "^")}
LOSS_COLORS = {"0": "#84b9f3", "5": "#338ced", "10": "#0e3d7e"}  # light to dark: more loss

plt.rcParams.update({
    "font.size": 9, "text.color": INK, "axes.labelcolor": INK, "axes.titlesize": 10,
    "axes.titleweight": "bold", "axes.titlelocation": "left", "axes.edgecolor": GRID,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.grid": True, "axes.grid.axis": "y",
    "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "axes.spines.top": False, "axes.spines.right": False, "axes.spines.left": False,
    "legend.frameon": False, "savefig.dpi": 200, "savefig.bbox": "tight",
})


def rows_of(name: str):
    path = RESULTS / name
    if not path.exists():
        print(f"skipping {name}: not measured yet")
        return []
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def group(rows, x: str, value, **where):
    """{mode: [(x, mean, min, max), ...]} for the rows matching `where`."""
    cells = defaultdict(list)
    for r in rows:
        if all(r[k] == v for k, v in where.items()):
            cells[r["mode"], int(r[x])].append(value(r))
    out = defaultdict(list)
    for (mode, xv), vals in sorted(cells.items()):
        out[mode].append((xv, statistics.mean(vals), min(vals), max(vals)))
    return out


def lines(ax, data, xs, title, ylabel, xlabel):
    for mode, (label, color, marker) in MODES.items():
        if mode not in data:
            continue
        x, mean, lo, hi = zip(*data[mode])
        pos = [xs.index(v) for v in x]
        ax.errorbar(pos, mean, yerr=[[m - l for m, l in zip(mean, lo)], [h - m for m, h in zip(mean, hi)]],
                    color=color, marker=marker, markersize=7, markeredgecolor="white", markeredgewidth=1,
                    linewidth=2, elinewidth=1.2, capsize=3, label=label)
    ax.set_ylim(bottom=0)
    ax.set_xticks(range(len(xs)))
    ax.set_xticklabels(xs)
    ax.set(title=title, ylabel=ylabel, xlabel=xlabel)


def bars(ax, data, xs, title, ylabel, xlabel):
    width = 0.26
    for i, (mode, (label, color, _)) in enumerate(MODES.items()):
        if mode not in data:
            continue
        x, mean, lo, hi = zip(*data[mode])
        pos = [xs.index(v) + (i - 1) * width for v in x]
        ax.bar(pos, mean, width, color=color, edgecolor="white", linewidth=1.5, label=label)
        ax.errorbar(pos, mean, yerr=[[m - l for m, l in zip(mean, lo)], [h - m for m, h in zip(mean, hi)]],
                    fmt="none", ecolor=INK, elinewidth=1, capsize=2)
    ax.set_xticks(range(len(xs)))
    ax.set_xticklabels(xs)
    ax.set(title=title, ylabel=ylabel, xlabel=xlabel)


def save(fig, name: str, legend_from=None):
    if legend_from is not None:
        handles, labels = legend_from.get_legend_handles_labels()
        fig.legend(handles, labels, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 0.02))
    fig.tight_layout()
    FIGURES.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES / name)
    plt.close(fig)
    print(f"wrote results/figures/{name}")


def own_share(r) -> float:
    """Convergence without the wait to notice the link: what the algorithm itself needs."""
    return float(r["convergence_ms"]) - float(r["detect_ms"])


def plot_scaling(rows):
    xs = sorted({int(r["routers"]) for r in rows})
    per_s = lambda field, scale=1: lambda r: float(r[field]) / float(r["window_s"]) / scale

    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4), sharey=True)
    for ax, phase, title in ((axes[0], "down", "Link cut"), (axes[1], "up", "Link restored")):
        lines(ax, group(rows, "routers", own_share, phase=phase), xs, title,
              "Convergence after detection (ms)" if phase == "down" else "", "Routers")
    save(fig, "m1_convergence_vs_size.png", axes[0])

    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    bars(axes[0], group(rows, "routers", per_s("msgs"), phase="steady"), xs,
         "Quiet network: messages", "Messages per second, all routers", "Routers")
    bars(axes[1], group(rows, "routers", per_s("bytes", 1000), phase="steady"), xs,
         "Quiet network: volume", "kB per second, all routers", "Routers")
    save(fig, "m2_overhead_steady.png", axes[0])

    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    bars(axes[0], group(rows, "routers", lambda r: int(r["triggered_msgs"]), phase="down"), xs,
         "One link cut: messages", "Messages caused by the cut", "Routers")
    bars(axes[1], group(rows, "routers", lambda r: int(r["triggered_bytes"]) / 1000, phase="down"), xs,
         "One link cut: volume", "kB caused by the cut", "Routers")
    save(fig, "m2_overhead_failure.png", axes[0])


def plot_loss(rows):
    """Every run as its own point. Under loss a run either loses a routing message or does not,
    so the results fall into two groups and a mean would show a value that never happened."""
    xs = sorted({int(r["loss_pct"]) for r in rows})
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4), sharey=True)
    for ax, phase, title in ((axes[0], "down", "Link cut"), (axes[1], "up", "Link restored")):
        for i, (mode, (label, color, marker)) in enumerate(MODES.items()):
            runs = [r for r in rows if r["mode"] == mode and r["phase"] == phase]
            ax.scatter([xs.index(int(r["loss_pct"])) + (i - 1) * 0.2 + (int(r["run"]) - 2) * 0.04 for r in runs],
                       [own_share(r) for r in runs], s=52, color=color, marker=marker,
                       edgecolor="white", linewidth=1, label=label, zorder=3)
        ax.set_yscale("log")
        ax.yaxis.set_major_formatter(lambda v, _: f"{v:,.0f}")
        ax.minorticks_off()
        ax.set_xticks(range(len(xs)))
        ax.set_xticklabels(xs)
        ax.set(title=title, ylabel="Convergence after detection (ms)" if phase == "down" else "",
               xlabel="Packet loss between the subnets (%)", xlim=(-0.5, len(xs) - 0.5), ylim=(1, 5000))
    save(fig, "m1_convergence_vs_loss.png", axes[0])


def plot_latency(rows):
    rtts = defaultdict(list)
    for r in rows:
        if r["status"] == "ACK":
            rtts[int(r["delay_ms"]), r["loss_pct"]].append(float(r["rtt_ms"]))
    delays = sorted({d for d, _ in rtts})

    fig, axes = plt.subplots(1, len(delays), figsize=(4.5 * len(delays), 3.4), squeeze=False)
    for ax, delay in zip(axes[0], delays):
        losses = sorted((l for d, l in rtts if d == delay), key=int)
        box = ax.boxplot([rtts[delay, l] for l in losses], whis=(5, 95), showfliers=False, widths=0.4,
                         patch_artist=True, medianprops={"color": INK, "linewidth": 1.5},
                         whiskerprops={"color": MUTED}, capprops={"color": MUTED})
        for patch, l in zip(box["boxes"], losses):
            patch.set(facecolor=LOSS_COLORS.get(l, "#338ced"), edgecolor="white")
        ax.set_xticklabels(losses)
        ax.set(title=f"Added delay {delay} ms each way", xlabel="Packet loss (%)", ylabel="Round trip (ms)")
    save(fig, "m3_latency_box.png")

    fig, axes = plt.subplots(1, len(delays), figsize=(4.5 * len(delays), 3.4), squeeze=False)
    for ax, delay in zip(axes[0], delays):
        for l in sorted((l for d, l in rtts if d == delay), key=int):
            xs = sorted(rtts[delay, l])
            ax.step(xs, [(i + 1) / len(xs) for i in range(len(xs))], where="post", linewidth=2,
                    color=LOSS_COLORS.get(l, "#338ced"), label=f"{l}% loss")
        everything = sorted(v for (d, _), vals in rtts.items() if d == delay for v in vals)
        ax.set_xlim(everything[0] * 0.95, everything[int(len(everything) * 0.99)])
        ax.axhline(0.95, color=MUTED, linewidth=1.2, linestyle=(0, (6, 4)))
        ax.text(1, 0.94, "95th percentile", color=MUTED, ha="right", va="top", fontsize=8,
                transform=ax.get_yaxis_transform())
        ax.set(title=f"Added delay {delay} ms each way", xlabel="Round trip (ms)",
               ylabel="Share of answered packets", ylim=(0, 1.02))
    save(fig, "m3_latency_cdf.png", axes[0][0])


def plot_goodput(rows):
    xs = sorted({int(r["loss_pct"]) for r in rows})
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    for ax, field, title, ylabel in ((axes[0], "goodput_kBps", "Goodput", "kB per second"),
                                     (axes[1], "delivery_ratio", "Delivery ratio", "Messages / transmissions")):
        vals = [[float(r[field]) for r in rows if int(r["loss_pct"]) == x] for x in xs]
        means = [statistics.mean(v) for v in vals]
        ax.bar(range(len(xs)), means, 0.5, color=[LOSS_COLORS.get(str(x), "#338ced") for x in xs])
        ax.errorbar(range(len(xs)), means, fmt="none", ecolor=INK, capsize=3,
                    yerr=[[m - min(v) for m, v in zip(means, vals)], [max(v) - m for m, v in zip(means, vals)]])
        ax.set_xticks(range(len(xs)))
        ax.set_xticklabels(xs)
        # The bars under loss are too short to read off the axis next to the one without.
        for i, (mean, v) in enumerate(zip(means, vals)):
            ax.annotate(f"{mean:,.0f}" if mean > 1 else f"{mean:.2f}", (i, max(v)), xytext=(0, 5),
                        textcoords="offset points", ha="center")
        ax.margins(y=0.12)
        ax.set(title=title, ylabel=ylabel, xlabel="Packet loss between the subnets (%)")
    save(fig, "m4_goodput.png")


def summary(scaling, loss, latency, transfer, dashboard):
    """The numbers behind the graphs, so the report never has to read them off an axis."""
    out = ["# Results summary", "", "Generated by `experiments/plot.py`. Mean (minimum to maximum) over the runs.", ""]
    fmt = lambda vals, d=0: f"{statistics.mean(vals):,.{d}f} ({min(vals):,.{d}f} to {max(vals):,.{d}f})"

    def routing(rows, x, xlabel):
        cells = defaultdict(list)
        for r in rows:
            cells[int(r[x]), list(MODES).index(r["mode"]), r["mode"], r["phase"]].append(r)
        out.extend([f"| {xlabel} | Mode | Runs | Steady msg/s | Steady kB/s | Cut: ms | Cut: msgs | Cut: kB "
                    "| Restore: detect ms | Restore: ms after detection |", "|" + "---|" * 10])
        for xv, i, mode in sorted({k[:3] for k in cells}):
            s, d, u = (cells[xv, i, mode, phase] for phase in ("steady", "down", "up"))
            out.append("| " + " | ".join([
                str(xv), MODES[mode][0], str(len(d)),
                fmt([float(r["msgs"]) / float(r["window_s"]) for r in s]),
                fmt([float(r["bytes"]) / float(r["window_s"]) / 1000 for r in s], 1),
                fmt([float(r["convergence_ms"]) for r in d], 1), fmt([int(r["triggered_msgs"]) for r in d]),
                fmt([int(r["triggered_bytes"]) / 1000 for r in d], 1),
                fmt([float(r["detect_ms"]) for r in u]), fmt([own_share(r) for r in u], 1)]) + " |")
        wrong = sum(r["correct"] != "1" for r in rows)
        flaps = sum(int(r["neighbor_timeouts"]) for r in rows)
        out.extend(["", f"Checks: {len(rows) - wrong} of {len(rows)} phases ended with every table equal to "
                        f"Floyd-Warshall; {flaps} neighbors were lost to missed HELLOs.", ""])

    if scaling:
        out.extend(["## Network size (M1, M2, E3)", ""])
        routing(scaling, "routers", "Routers")
    if loss:
        out.extend(["## Loss between the subnets (M1), 8-router lab", ""])
        routing(loss, "loss_pct", "Loss %")
    if latency:
        out.extend(["## Round-trip latency (M3), sender to receiver", "",
                    "| Loss % | Delay ms | Answered | Mean ms | Median ms | p95 ms |", "|" + "---|" * 6])
        cells = defaultdict(list)
        for r in latency:
            cells[int(r["loss_pct"]), int(r["delay_ms"])].append(r)
        for (pct, delay), rs in sorted(cells.items()):
            ok = [float(r["rtt_ms"]) for r in rs if r["status"] == "ACK"]
            out.append(f"| {pct} | {delay} | {len(ok)} of {len(rs)} ({100 * len(ok) / len(rs):.1f}%) | "
                       f"{statistics.mean(ok):.2f} | {statistics.median(ok):.2f} | "
                       f"{statistics.quantiles(ok, n=20)[-1]:.2f} |")
        out.append("")
    if transfer:
        out.extend(["## File transfer (M4), sender to receiver", "",
                    "| Loss % | Runs | Goodput kB/s | Resent | Delivery ratio | SHA-256 correct |", "|" + "---|" * 6])
        cells = defaultdict(list)
        for r in transfer:
            cells[int(r["loss_pct"])].append(r)
        for pct, rs in sorted(cells.items()):
            column = lambda field: [float(r[field]) for r in rs]
            out.append(f"| {pct} | {len(rs)} | {fmt(column('goodput_kBps'), 1)} | {fmt(column('resent'))} | "
                       f"{fmt(column('delivery_ratio'), 3)} | {sum(r['sha_ok'] == 'True' for r in rs)} of {len(rs)} |")
        out.append("")
    if dashboard:
        out.extend(["## Delay from a router's event to the dashboard (E1)", "",
                    "| Run | Events | Median ms | p95 ms |", "|" + "---|" * 4])
        cells = defaultdict(list)
        for r in dashboard:
            cells[int(r["run"])].append(float(r["delay_ms"]))
        for run, v in sorted(cells.items()):
            out.append(f"| {run} | {len(v)} | {statistics.median(v):.1f} | {statistics.quantiles(v, n=20)[-1]:.1f} |")
        out.append("")
    (RESULTS / "summary.md").write_text("\n".join(out))
    print("wrote results/summary.md")


def main():
    scaling, loss, latency = rows_of("scaling.csv"), rows_of("loss.csv"), rows_of("latency.csv")
    if scaling:
        plot_scaling(scaling)
    if loss:
        plot_loss(loss)
    if latency:
        plot_latency(latency)
    transfer = rows_of("transfer.csv")
    if transfer:
        plot_goodput(transfer)
    summary(scaling, loss, latency, transfer, rows_of("dashboard.csv"))


if __name__ == "__main__":
    main()
