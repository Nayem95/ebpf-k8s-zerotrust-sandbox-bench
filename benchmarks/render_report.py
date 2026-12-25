"""Auto-update README.md results strictly from real generated CSV/JSON outputs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

START_MARKER = "<!-- RESULTS_START -->"
END_MARKER = "<!-- RESULTS_END -->"

PLOTS = (
    ("Security vs. p99 Latency Frontier", "results/security_vs_latency.png"),
    ("Ablation Latency & Throughput Overhead", "results/ablation_overhead.png"),
    ("Resource & Pod Failover Overhead", "results/resource_and_failover.png"),
)


def render_markdown(results_dir: Path) -> str:
    df = pd.read_csv(results_dir / "overhead_summary.csv")
    lines: list[str] = []

    meta_path = results_dir / "run_metadata.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        lines.extend(
            [
                "### Reproducibility Spec",
                f"- **OS / Kernel / BTF:** `{meta.get('os', '?')}` | Kernel `{meta.get('kernel', '?')}` | BTF `{meta.get('btf_enabled', '?')}`",
                f"- **Hardware:** `{meta.get('vcpu_count', '?')} vCPU`, `{meta.get('ram_gb', '?')} GiB RAM` | `{meta.get('trials', '?')} trials` (`{meta.get('duration_sec', '?')}s` per run)",
                "",
            ]
        )

    lines.extend(
        [
            "### Load & Failover Summary (Mean ± Std)",
            "",
            "| Config | Conc. | RPS | p50 (ms) | p95 (ms) | p99 (ms) | CPU (m) | RAM (MiB) | Benign Alerts | Failover (s) | FO Err % |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for _, r in df.iterrows():
        benign = f"{r['benign_ebpf_alerts_mean']:.1f}" if "benign_ebpf_alerts_mean" in df.columns else "N/A"
        fo_err = f"{r['failover_error_pct_mean']:.2f}%" if "failover_error_pct_mean" in df.columns else "N/A"
        lines.append(
            f"| `{r['config']}` | {int(r['concurrency'])} | "
            f"{r['rps_mean']:.1f} ± {r['rps_std']:.1f} | "
            f"{r['p50_ms_mean']:.2f} ± {r['p50_ms_std']:.2f} | "
            f"{r['p95_ms_mean']:.2f} ± {r['p95_ms_std']:.2f} | "
            f"{r['p99_ms_mean']:.2f} ± {r['p99_ms_std']:.2f} | "
            f"{r['cpu_m_mean']:.1f} | {r['mem_mib_mean']:.1f} | "
            f"{benign} | {r['failover_sec_mean']:.2f} ± {r['failover_sec_std']:.2f} | {fo_err} |"
        )
    lines.append("")

    attack_path = results_dir / "attack_containment.csv"
    if attack_path.exists():
        adf = pd.read_csv(attack_path)
        has_split = "blocked_by_runtime" in adf.columns and "traced_by_ebpf" in adf.columns
        if has_split:
            lines.extend(
                [
                    "### Attack Containment & eBPF Observability (10-Test Suite)",
                    "",
                    "| Config | Tests | Blocked (Runtime) | Traced (eBPF) | Either (%) | Mean Latency (ms) |",
                    "|---|---:|---:|---:|---:|---:|",
                ]
            )
            for cfg, grp in adf.groupby("config"):
                total = int(len(grp))
                blk = int(grp["blocked_by_runtime"].sum())
                trc = int(grp["traced_by_ebpf"].sum())
                hits = int(grp["contained_or_detected"].sum())
                lines.append(
                    f"| `{cfg}` | {total} | {blk}/{total} | {trc}/{total} | "
                    f"{hits / total * 100.0:.1f}% | {grp['detection_latency_ms'].mean():.1f} |"
                )
        else:
            lines.extend(
                [
                    "### Attack Containment Rate (10-Test Suite)",
                    "",
                    "| Config | Tests Run | Contained / Detected | Rate (%) | Mean Latency (ms) |",
                    "|---|---:|---:|---:|---:|",
                ]
            )
            for cfg, grp in adf.groupby("config"):
                hits = int(grp["contained_or_detected"].sum())
                total = int(len(grp))
                lines.append(
                    f"| `{cfg}` | {total} | {hits} | {hits / total * 100.0:.1f}% | {grp['detection_latency_ms'].mean():.1f} |"
                )
        lines.append("")

    found_plots = [(t, p) for t, p in PLOTS if (results_dir / Path(p).name).exists()]
    if found_plots:
        lines.extend(["### Publication-Grade Figures (300 DPI)", ""])
        for title, rel in found_plots:
            lines.extend([f"![{title}]({rel})", ""])

    return "\n".join(lines).strip()


def update_readme(readme_path: Path, results_dir: Path) -> bool:
    if not (results_dir / "overhead_summary.csv").exists():
        print(f"No live CSV at {results_dir / 'overhead_summary.csv'}. README.md unchanged.")
        return False
    text = readme_path.read_text(encoding="utf-8")
    if START_MARKER not in text or END_MARKER not in text:
        raise ValueError("Missing RESULTS markers in README.md.")
    rendered = render_markdown(results_dir)
    before, rest = text.split(START_MARKER, 1)
    _, after = rest.split(END_MARKER, 1)
    readme_path.write_text(f"{before}{START_MARKER}\n{rendered}\n{END_MARKER}{after}", encoding="utf-8")
    print(f"Updated {readme_path} strictly from live results.")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Update README.md from live overhead CSV outputs.")
    parser.add_argument("--results-dir", type=Path, default=Path("results"))
    parser.add_argument("--readme", type=Path, default=Path("README.md"))
    args = parser.parse_args()
    update_readme(args.readme, args.results_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
