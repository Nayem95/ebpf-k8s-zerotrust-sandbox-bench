"""Load, resource, and pod-failover benchmark runner for configurations C0–C3.

Ablation Matrix:
- C0_baseline: Unhardened kind deployment (baseline latency, throughput, CPU/RAM, failover)
- C1_netpol_kyverno: + Default-Deny NetworkPolicies + Kyverno admission policies
- C2_plus_ebpf_tetragon: + Cilium Tetragon eBPF kernel syscall tracing
- C3_full_hardened_sandbox: + Non-root readOnlyRootFilesystem + RuntimeDefault seccomp + systemd drop-in

Modes:
- `live`: Executes real `hey` load tests (50 & 100 concurrent connections), `kubectl top`
          sampling, and real pod-delete failover recovery timing.
- `mock`: Isolated plumbing smoke check ONLY (writes to `mock_overhead_summary.csv` so
          synthetic smoke rows never overwrite real experimental CSVs).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

CONFIG_ORDER = [
    "C0_baseline",
    "C1_netpol_kyverno",
    "C2_plus_ebpf_tetragon",
    "C3_full_hardened_sandbox",
]


def collect_metadata(mode: str, trials: int, duration_sec: int) -> dict[str, object]:
    btf_available = Path("/sys/kernel/btf/vmlinux").exists()
    ram_gb: float | None = None
    if Path("/proc/meminfo").exists():
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                ram_gb = round(int(line.split()[1]) / (1024 * 1024), 2)
                break

    def _cmd_first(cmd: list[str]) -> str:
        if not shutil.which(cmd[0]):
            return "not_installed"
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        out = (proc.stdout or proc.stderr).strip()
        return out.splitlines()[0] if out else "unknown"

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "trials": trials,
        "duration_sec": duration_sec,
        "os": platform.platform(),
        "kernel": platform.release(),
        "btf_enabled": btf_available,
        "vcpu_count": os.cpu_count(),
        "ram_gb": ram_gb,
        "python_version": platform.python_version(),
        "kubectl": _cmd_first(["kubectl", "version", "--client", "--short"]),
        "hey": _cmd_first(["hey", "-version"]),
    }


def parse_hey_output(output: str) -> dict[str, float]:
    """Extract RPS and p50/p95/p99 latency (in ms) from `hey` stdout."""
    rps_m = re.search(r"Requests/sec:\s*([\d.]+)", output)
    p50_m = re.search(r"50%\s+in\s+([\d.]+)\s+secs", output)
    p95_m = re.search(r"95%\s+in\s+([\d.]+)\s+secs", output)
    p99_m = re.search(r"99%\s+in\s+([\d.]+)\s+secs", output)
    if not (rps_m and p50_m and p95_m and p99_m):
        raise ValueError(f"Could not parse hey output:\n{output[:400]}")
    return {
        "rps": float(rps_m.group(1)),
        "p50_ms": float(p50_m.group(1)) * 1000.0,
        "p95_ms": float(p95_m.group(1)) * 1000.0,
        "p99_ms": float(p99_m.group(1)) * 1000.0,
    }


def sample_pod_resources(namespace: str) -> tuple[float, float]:
    """Return total CPU (millicores) and Memory (MiB) across pods in namespace."""
    proc = subprocess.run(
        ["kubectl", "-n", namespace, "top", "pods", "--no-headers"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return 0.0, 0.0
    cpu_m = 0.0
    mem_mib = 0.0
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        c_raw, m_raw = parts[1], parts[2]
        if c_raw.endswith("m"):
            cpu_m += float(c_raw[:-1])
        if m_raw.endswith("Mi"):
            mem_mib += float(m_raw[:-2])
        elif m_raw.endswith("Gi"):
            mem_mib += float(m_raw[:-2]) * 1024.0
    return cpu_m, mem_mib


def measure_pod_failover_sec(namespace: str, label: str = "app=payment-api") -> float:
    """Delete one replica pod and time recovery until deployment is fully available."""
    get_pod = subprocess.run(
        ["kubectl", "-n", namespace, "get", "pods", "-l", label, "-o", "jsonpath={.items[0].metadata.name}"],
        capture_output=True,
        text=True,
        check=True,
    )
    pod_name = get_pod.stdout.strip()
    t0 = time.perf_counter()
    subprocess.run(
        ["kubectl", "-n", namespace, "delete", "pod", pod_name, "--wait=false"],
        capture_output=True,
        text=True,
        check=True,
    )
    subprocess.run(
        ["kubectl", "-n", namespace, "rollout", "status", "deployment/payment-api", "--timeout=90s"],
        capture_output=True,
        text=True,
        check=True,
    )
    return time.perf_counter() - t0


def compute_incremental_deltas(summary_df: pd.DataFrame) -> pd.DataFrame:
    """Compute overhead % vs. C0_baseline for each concurrency level."""
    rows: list[dict[str, object]] = []
    for conc, grp in summary_df.groupby("concurrency"):
        by_cfg = grp.set_index("config")
        if "C0_baseline" not in by_cfg.index:
            continue
        base_p99 = float(by_cfg.loc["C0_baseline", "p99_ms_mean"])
        base_rps = float(by_cfg.loc["C0_baseline", "rps_mean"])
        base_cpu = float(by_cfg.loc["C0_baseline", "cpu_m_mean"])
        for cfg in [c for c in CONFIG_ORDER if c in by_cfg.index]:
            row = by_cfg.loc[cfg]
            p99_pct = ((float(row["p99_ms_mean"]) - base_p99) / base_p99 * 100.0) if base_p99 > 0 else 0.0
            rps_pct = ((float(row["rps_mean"]) - base_rps) / base_rps * 100.0) if base_rps > 0 else 0.0
            cpu_pct = ((float(row["cpu_m_mean"]) - base_cpu) / base_cpu * 100.0) if base_cpu > 0 else 0.0
            rows.append(
                {
                    "concurrency": int(conc),
                    "config": cfg,
                    "p99_overhead_pct_vs_c0": round(p99_pct, 2),
                    "rps_delta_pct_vs_c0": round(rps_pct, 2),
                    "cpu_overhead_pct_vs_c0": round(cpu_pct, 2),
                }
            )
    return pd.DataFrame(rows)


def aggregate_trials(per_trial_df: pd.DataFrame) -> pd.DataFrame:
    metrics = ["rps", "p50_ms", "p95_ms", "p99_ms", "cpu_m", "mem_mib", "failover_sec"]
    rows: list[dict[str, object]] = []
    for (cfg, conc), grp in per_trial_df.groupby(["config", "concurrency"], sort=False):
        row: dict[str, object] = {"config": cfg, "concurrency": int(conc), "n_trials": int(len(grp))}
        for col in metrics:
            vals = pd.to_numeric(grp[col], errors="coerce").dropna()
            row[f"{col}_mean"] = round(float(vals.mean()), 3) if not vals.empty else 0.0
            row[f"{col}_std"] = round(float(vals.std(ddof=1)) if len(vals) > 1 else 0.0, 3)
        rows.append(row)
    return pd.DataFrame(rows)


def run_mock_trials(configs: list[str], concurrencies: list[int], trials: int, seed: int) -> pd.DataFrame:
    """Deterministic CI smoke double ONLY (never cited as real measurements)."""
    rng = np.random.default_rng(seed)
    rows: list[dict[str, object]] = []
    for idx, cfg in enumerate(configs):
        for conc in concurrencies:
            scale = 1.0 + 0.06 * idx
            for t in range(1, trials + 1):
                base_p50 = (6.0 + 0.04 * conc) * scale
                rows.append(
                    {
                        "trial": t,
                        "config": cfg,
                        "concurrency": conc,
                        "rps": round(max(50.0, (900.0 / scale) + rng.normal(0, 8)), 2),
                        "p50_ms": round(base_p50 + abs(rng.normal(0, 0.3)), 3),
                        "p95_ms": round(base_p50 * 1.9 + abs(rng.normal(0, 0.6)), 3),
                        "p99_ms": round(base_p50 * 2.5 + abs(rng.normal(0, 0.9)), 3),
                        "cpu_m": round(120.0 * scale + abs(rng.normal(0, 4)), 2),
                        "mem_mib": round(360.0 + 28.0 * idx + abs(rng.normal(0, 6)), 2),
                        "failover_sec": round(4.2 + 0.3 * idx + abs(rng.normal(0, 0.2)), 3),
                    }
                )
    return pd.DataFrame(rows)


def run_live_trials(
    config: str,
    target_url: str,
    namespace: str,
    concurrencies: list[int],
    trials: int,
    duration_sec: int,
) -> pd.DataFrame:
    if not shutil.which("hey"):
        raise RuntimeError("`hey` load generator not found. Install via docs/EC2_RUNBOOK.md.")
    payload = json.dumps(
        {
            "merchant_id": "mock-merchant-01",
            "amount_cents": 12500,
            "currency": "CAD",
            "client_ip": "198.51.100.10",
        }
    )
    rows: list[dict[str, object]] = []
    for conc in concurrencies:
        for t in range(1, trials + 1):
            proc = subprocess.run(
                [
                    "hey",
                    "-z",
                    f"{duration_sec}s",
                    "-c",
                    str(conc),
                    "-m",
                    "POST",
                    "-H",
                    "Content-Type: application/json",
                    "-d",
                    payload,
                    target_url,
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            stats = parse_hey_output(proc.stdout)
            cpu_m, mem_mib = sample_pod_resources(namespace)
            failover_sec = measure_pod_failover_sec(namespace)
            rows.append(
                {
                    "trial": t,
                    "config": config,
                    "concurrency": conc,
                    **stats,
                    "cpu_m": cpu_m,
                    "mem_mib": mem_mib,
                    "failover_sec": round(failover_sec, 3),
                }
            )
            print(f"[{config}] c={conc} trial={t}/{trials} p99={stats['p99_ms']:.2f}ms rps={stats['rps']:.1f}")
    return pd.DataFrame(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run K8s/eBPF load & failover benchmark.")
    parser.add_argument("--mode", choices=["live", "mock"], default="live")
    parser.add_argument("--config", choices=CONFIG_ORDER, default="C0_baseline")
    parser.add_argument("--target-url", default="http://127.0.0.1:30080/v2/auth")
    parser.add_argument("--namespace", default="fintech-demo")
    parser.add_argument("--concurrencies", default="50,100")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--duration-sec", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--results-dir", type=Path, default=Path("results"))
    args = parser.parse_args()

    args.results_dir.mkdir(parents=True, exist_ok=True)
    concurrencies = [int(c.strip()) for c in args.concurrencies.split(",") if c.strip()]

    if args.mode == "mock":
        per_trial_path = args.results_dir / "mock_per_trial_overhead.csv"
        summary_path = args.results_dir / "mock_overhead_summary.csv"
        delta_path = args.results_dir / "mock_overhead_deltas.csv"
        meta_path = args.results_dir / "mock_run_metadata.json"
        df_new = run_mock_trials(CONFIG_ORDER, concurrencies, args.trials, args.seed)
        per_trial_df = df_new
    else:
        per_trial_path = args.results_dir / "per_trial_overhead.csv"
        summary_path = args.results_dir / "overhead_summary.csv"
        delta_path = args.results_dir / "overhead_deltas.csv"
        meta_path = args.results_dir / "run_metadata.json"
        df_new = run_live_trials(
            args.config, args.target_url, args.namespace, concurrencies, args.trials, args.duration_sec
        )
        if per_trial_path.exists():
            existing = pd.read_csv(per_trial_path)
            existing = existing[existing["config"] != args.config]
            per_trial_df = pd.concat([existing, df_new], ignore_index=True)
        else:
            per_trial_df = df_new

    per_trial_df.to_csv(per_trial_path, index=False)
    summary_df = aggregate_trials(per_trial_df)
    summary_df.to_csv(summary_path, index=False)
    deltas_df = compute_incremental_deltas(summary_df)
    deltas_df.to_csv(delta_path, index=False)
    meta_path.write_text(json.dumps(collect_metadata(args.mode, args.trials, args.duration_sec), indent=2), encoding="utf-8")

    print(f"Saved summary -> {summary_path}")
    print(summary_df[["config", "concurrency", "p50_ms_mean", "p95_ms_mean", "p99_ms_mean", "rps_mean", "failover_sec_mean"]].to_string(index=False))


if __name__ == "__main__":
    main()
