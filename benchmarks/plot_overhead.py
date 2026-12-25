"""Generate 300 DPI publication-grade charts for the eBPF + Zero-Trust overhead study."""

from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

SHORT_LABELS = {
    "C0_baseline": "C0: Baseline",
    "C1_netpol_kyverno": "C1: +NetPol/Kyverno",
    "C2_plus_ebpf_tetragon": "C2: +eBPF Tetragon",
    "C3_full_hardened_sandbox": "C3: +Sandbox",
}

plt.rcParams.update(
    {
        "figure.dpi": 300,
        "savefig.dpi": 300,
        "font.size": 9.5,
        "axes.titlesize": 11,
        "axes.titleweight": "bold",
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
    }
)


def plot_ablation_overhead(df: pd.DataFrame, out_path: Path, watermark: str = "") -> None:
    order = [c for c in SHORT_LABELS if c in set(df["config"])]
    concs = sorted(df["concurrency"].unique())
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.3))
    x = np.arange(len(order))
    w = 0.34 if len(concs) == 2 else 0.55
    colors = ["#0072B2", "#D55E00", "#009E73"]

    for idx, conc in enumerate(concs):
        s = df[df["concurrency"] == conc].set_index("config")
        p99 = [float(s.loc[c, "p99_ms_mean"]) if c in s.index else 0.0 for c in order]
        p99_err = [float(s.loc[c, "p99_ms_std"]) if c in s.index else 0.0 for c in order]
        rps = [float(s.loc[c, "rps_mean"]) if c in s.index else 0.0 for c in order]
        rps_err = [float(s.loc[c, "rps_std"]) if c in s.index else 0.0 for c in order]
        offset = (idx - (len(concs) - 1) / 2.0) * w
        ax1.bar(x + offset, p99, w, yerr=p99_err, capsize=3, color=colors[idx % len(colors)], label=f"c={conc}")
        ax2.bar(x + offset, rps, w, yerr=rps_err, capsize=3, color=colors[idx % len(colors)], label=f"c={conc}")

    ax1.set_xticks(x)
    ax1.set_xticklabels([SHORT_LABELS[c] for c in order], rotation=18, ha="right")
    ax1.set_ylabel("p99 Latency (ms, Mean ± Std)")
    ax1.set_title("(a) p99 Latency Across Ablation Layers")
    ax1.legend(frameon=False)

    ax2.set_xticks(x)
    ax2.set_xticklabels([SHORT_LABELS[c] for c in order], rotation=18, ha="right")
    ax2.set_ylabel("Throughput (RPS, Mean ± Std)")
    ax2.set_title("(b) Throughput Across Ablation Layers")
    ax2.legend(frameon=False)

    if watermark:
        fig.suptitle(watermark, fontsize=9, color="#B22222", y=0.99)
    fig.tight_layout()
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def plot_resource_and_failover(df: pd.DataFrame, out_path: Path, watermark: str = "") -> None:
    conc = int(df["concurrency"].max())
    s = df[df["concurrency"] == conc].set_index("config")
    order = [c for c in SHORT_LABELS if c in s.index]
    x = np.arange(len(order))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.0, 4.1))
    ax1.bar(
        x - 0.18,
        [float(s.loc[c, "cpu_m_mean"]) for c in order],
        0.35,
        color="#56B4E9",
        label="CPU (millicores)",
    )
    ax1_r = ax1.twinx()
    ax1_r.bar(
        x + 0.18,
        [float(s.loc[c, "mem_mib_mean"]) for c in order],
        0.35,
        color="#E69F00",
        label="Memory (MiB)",
    )
    ax1.set_xticks(x)
    ax1.set_xticklabels([SHORT_LABELS[c] for c in order], rotation=18, ha="right")
    ax1.set_ylabel("CPU (m)")
    ax1_r.set_ylabel("Memory (MiB)")
    ax1.set_title(f"(a) Resource Overhead (c={conc})")
    h1, l1 = ax1.get_legend_handles_labels()
    h2, l2 = ax1_r.get_legend_handles_labels()
    ax1.legend(h1 + h2, l1 + l2, frameon=False, loc="upper left", fontsize=8)

    ax2.bar(
        x,
        [float(s.loc[c, "failover_sec_mean"]) for c in order],
        0.52,
        yerr=[float(s.loc[c, "failover_sec_std"]) for c in order],
        capsize=3,
        color="#009E73",
    )
    ax2.set_xticks(x)
    ax2.set_xticklabels([SHORT_LABELS[c] for c in order], rotation=18, ha="right")
    ax2.set_ylabel("Pod Recovery Time (sec)")
    ax2.set_title(f"(b) Pod Failover Recovery (c={conc})")

    if watermark:
        fig.suptitle(watermark, fontsize=9, color="#B22222", y=0.99)
    fig.tight_layout()
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def plot_security_vs_latency(df: pd.DataFrame, attack_csv: Path, out_path: Path, watermark: str = "") -> None:
    conc = int(df["concurrency"].max())
    s = df[df["concurrency"] == conc].set_index("config")
    order = [c for c in SHORT_LABELS if c in s.index]

    containment_map: dict[str, float] = {}
    if attack_csv.exists():
        adf = pd.read_csv(attack_csv)
        for cfg, grp in adf.groupby("config"):
            containment_map[str(cfg)] = float(grp["contained_or_detected"].mean()) * 100.0

    fig, ax = plt.subplots(figsize=(7.2, 4.4))
    for cfg in order:
        lat = float(s.loc[cfg, "p99_ms_mean"])
        if cfg in containment_map:
            y_val = containment_map[cfg]
            ax.scatter(lat, y_val, s=110, label=SHORT_LABELS[cfg])
            ax.annotate(SHORT_LABELS[cfg], (lat, y_val), textcoords="offset points", xytext=(6, 5), fontsize=8)

    ax.set_xlabel(f"p99 Latency at c={conc} (ms)")
    ax.set_ylabel("Attack Containment / Detection Rate (%)")
    ax.set_ylim(-5, 110)
    ax.set_title("Security-Performance Frontier (Containment vs. p99 Latency)")
    if not containment_map:
        ax.text(
            0.5,
            0.5,
            "Run attack_sim.sh to populate containment points",
            transform=ax.transAxes,
            ha="center",
            va="center",
            fontsize=9,
            color="#64748B",
        )
    if watermark:
        fig.suptitle(watermark, fontsize=9, color="#B22222", y=0.99)
    fig.tight_layout()
    fig.savefig(out_path, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Plot 300 DPI K8s/eBPF overhead figures.")
    parser.add_argument("--summary", type=Path, default=Path("results/overhead_summary.csv"))
    parser.add_argument("--attacks", type=Path, default=Path("results/attack_containment.csv"))
    parser.add_argument("--out-dir", type=Path, default=Path("results"))
    parser.add_argument("--watermark", type=str, default="")
    args = parser.parse_args()

    if not args.summary.exists():
        raise FileNotFoundError(f"Missing summary CSV: {args.summary}. Run `make bench` first.")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(args.summary)
    plot_ablation_overhead(df, args.out_dir / "ablation_overhead.png", args.watermark)
    plot_resource_and_failover(df, args.out_dir / "resource_and_failover.png", args.watermark)
    plot_security_vs_latency(df, args.attacks, args.out_dir / "security_vs_latency.png", args.watermark)
    print(f"Saved 300 DPI charts -> {args.out_dir}")


if __name__ == "__main__":
    main()
