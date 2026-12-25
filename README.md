# eBPF Kernel Tracing, Kubernetes Zero-Trust & OS Sandboxing Overhead Benchmark

[![CI](https://github.com/Nayem95/ebpf-k8s-zerotrust-sandbox-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/Nayem95/ebpf-k8s-zerotrust-sandbox-bench/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Kubernetes: kind](https://img.shields.io/badge/kubernetes-kind-326CE5.svg)
![eBPF: Tetragon](https://img.shields.io/badge/eBPF-Tetragon-00A88F.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**Author:** Md. Julker Nine | **Repository:** [github.com/Nayem95/ebpf-k8s-zerotrust-sandbox-bench](https://github.com/Nayem95/ebpf-k8s-zerotrust-sandbox-bench)

A reproducible, clean-room empirical study measuring **attack containment & compliance gains** versus **p50/p95/p99 latency, throughput, CPU/RAM, and pod-failover overhead** across an isolated **4-layer ablation matrix (`C0 → C3`)** on a FinTech microservice stack (`Nginx` + `FastAPI Payment API` + `MySQL 8.0`).

> **Research Integrity Notice:** Zero projected or fabricated benchmark numbers appear in this repository. All CSVs, 300 DPI plots, and IEEE technical-note values are generated **only** by executing the live `C0–C3` benchmark on AWS EC2 Ubuntu 24.04 LTS (Kernel 6.8+, BTF enabled) — see [`docs/EC2_RUNBOOK.md`](docs/EC2_RUNBOOK.md).

---

## System Architecture & Ablation Matrix

```mermaid
flowchart LR
    A["Load Generator<br/>(hey: c=50, c=100 × 3 trials)"] --> B["Nginx NodePort<br/>(:30080)"]
    B --> C["FastAPI Payment API<br/>(2 replicas)"]
    C --> D["MySQL 8.0<br/>(fintech-demo)"]
    subgraph Layers["Incremental Security Layers (C0 → C3)"]
      L1["C1: Default-Deny NetworkPolicy<br/>+ Kyverno Enforce Policies"]
      L2["C2: + eBPF Tetragon Tracing<br/>(/etc/shadow, ptrace, execve)"]
      L3["C3: + Non-Root / readOnlyRootFS<br/>+ seccomp + systemd Sandbox"]
    end
    Layers --> C
    L2 --> E["10-Test attack_sim.sh<br/>Containment Rate (%) & Alert Latency"]
    C --> F["Overhead Metrics<br/>(p50/p95/p99, RPS, CPU/RAM, Failover)"]
```

| Config | Active Security Layers | Isolated Attribution |
|---|---|---|
| `C0_baseline` | Unhardened `kind` FinTech stack | Baseline reference |
| `C1_netpol_kyverno` | `C0` + Default-Deny `NetworkPolicy` + Kyverno `Enforce` | `C1 − C0`: Admission & L3/L4 policy overhead |
| `C2_plus_ebpf_tetragon` | `C1` + Cilium Tetragon eBPF `TracingPolicyNamespaced` | `C2 − C1`: Kernel tracing overhead |
| `C3_full_hardened_sandbox` | `C2` + Non-root `readOnlyRootFilesystem` + `RuntimeDefault` seccomp *(companion host drop-in: `systemd_sandbox.yml`)* | `C3 − C2`: Container sandboxing & hardening overhead |

> **Scope Note (Host `systemd` Drop-In):** `C3_full_hardened_sandbox` directly measures in-cluster Pod Security Context (`runAsNonRoot`, `readOnlyRootFilesystem`, `drop: [ALL]`) and `RuntimeDefault` seccomp. The playbook `security/ansible-systemd-sandbox/systemd_sandbox.yml` provides the companion **host-level OS sandboxing drop-in artifact** (`NoNewPrivileges=true`, `ProtectSystem=strict`, `SystemCallFilter=@system-service`) for non-containerized daemons rather than modifying the `kind` container runtime itself.

---

## Research Questions

- **RQ1 (Attack Containment & Compliance Gain):** Across the 10-test reproducible suite (`benchmarks/attack_sim.sh`) and external scanners (Trivy, Kubescape, Lynis), how does Attack Containment Rate (%) and compliance score progress from `C0_baseline` to `C3_full_hardened_sandbox`?
- **RQ2 (Layer-by-Layer Performance Overhead):** At 50 and 100 concurrent connections across 3 trials (Mean ± Std), how much `p50/p95/p99` latency, throughput (RPS), CPU/RAM, benign eBPF alert noise, and pod-failover recovery overhead (including dropped requests under active load) is introduced individually by NetworkPolicy/Kyverno (`C1 − C0`), eBPF Tetragon (`C2 − C1`), and container sandboxing (`C3 − C2`)?

---

## Repository Layout

```text
ebpf-k8s-zerotrust-sandbox-bench/
├── .github/workflows/ci.yml               # Offline ruff, yamllint, bash -n, pytest + ansible syntax check
├── app/payment_api/                       # Clean-room FastAPI Payment API + Dockerfile
├── cluster/
│   ├── kind-config.yaml                   # 2-node kind cluster (disableDefaultCNI for Calico/Cilium)
│   ├── external-sim/echo.yaml             # Reachable echo pod for genuine T04 egress test
│   ├── app-baseline/                      # C0 unhardened manifests
│   └── app-hardened/                      # C3 hardened Kustomize patch (nginx-unprivileged + non-root)
├── security/
│   ├── network-policies/                  # Default-deny + least-privilege FinTech flows
│   ├── kyverno-policies/                  # Enforce privileged/hostPath/non-root policies
│   ├── ebpf-tetragon-policies/            # TracingPolicyNamespaced (/etc/shadow, ptrace, execve)
│   ├── ansible-systemd-sandbox/           # Stock ansible-core systemd hardening drop-in
│   └── seccomp/fintech-api-seccomp.json   # Minimal SCMP_ACT_ERRNO seccomp profile
├── benchmarks/
│   ├── attack_sim.sh                      # 10 safe container-escape & policy-violation tests
│   ├── run_load_bench.py                  # C0–C3 load, CPU/RAM & pod-failover runner
│   ├── plot_overhead.py                   # 3× 300 DPI Matplotlib figures
│   └── render_report.py                   # Auto-updates README results strictly from real CSVs
├── tests/test_manifests_and_bench.py      # Offline validation & unit test suite
├── docs/
│   ├── technical_note.tex                 # 2-page IEEEtran draft with Related Work & citations
│   └── EC2_RUNBOOK.md                     # Step-by-step AWS EC2 Ubuntu 24.04 live runbook
├── Makefile
├── pyproject.toml
└── requirements.txt
```

---

## Quickstart

### 1. Offline Validation & Unit Tests

```bash
git clone https://github.com/Nayem95/ebpf-k8s-zerotrust-sandbox-bench.git
cd ebpf-k8s-zerotrust-sandbox-bench
make setup
source .venv/bin/activate
make lint
make test
```

### 2. Live `C0 → C3` Benchmark on AWS EC2 (`Ubuntu 24.04 LTS`, Kernel 6.8+)

See [`docs/EC2_RUNBOOK.md`](docs/EC2_RUNBOOK.md) for installing `kind`, `kubectl`, `helm`, `tetragon`, `kyverno`, and `hey`, then running:

```bash
make cluster-up
make install-cni-and-metrics   # Calico CNI (NetworkPolicy enforcement) + metrics-server
make deploy-external-sim       # Reachable echo service for T04 egress test
make bench CONFIG=C0_baseline
make bench CONFIG=C1_netpol_kyverno
make bench CONFIG=C2_plus_ebpf_tetragon
make bench CONFIG=C3_full_hardened_sandbox
make attack-sim
make plot
make report
make note
```

---

## Experimental Results

<!-- RESULTS_START -->
*Status:* **Awaiting live AWS EC2 execution.** No projected or hardcoded numbers are listed here.

### Reproducibility Spec (auto-populated from `results/run_metadata.json`)
- **OS / Kernel / BTF:** *Pending live run (target: Ubuntu 24.04 LTS, Kernel 6.8+, BTF enabled)*
- **Hardware:** *Pending live run (target: AWS EC2 `t3.medium`, 2 vCPU, 4 GiB RAM)*
- **Protocol:** `3 trials`, `c = 50, 100` concurrent connections (`hey`), Mean ± Std

After executing `make bench` (`C0–C3`), `make attack-sim`, `make plot`, and `make report`, this block updates automatically with:
- `results/overhead_summary.csv` & `results/attack_containment.csv`
- `results/security_vs_latency.png`
- `results/ablation_overhead.png`
- `results/resource_and_failover.png`
<!-- RESULTS_END -->

---

## Limitations & Future Work

1. **Nested `kind` Virtualization Overhead:** Running Kubernetes-in-Docker inside a single `t3.medium` VM shares host CPU/memory; multi-node bare-metal or EKS/RKE2 clusters are needed to generalize production tail latency.
2. **Syscall Allowlist Tuning:** The included `seccomp` profile serves as a baseline template; automated per-service syscall profiling during canary traffic would tighten `SCMP_ACT_ERRNO` coverage without breaking rare runtime paths.
3. **Observability vs. Inline Enforcement:** Current Tetragon policies emit `Post` audit events; switching critical probes to `Sigkill`/`Override` enforcement would measure active-prevention latency and failure modes.

---

## License

MIT License — © 2026 Md. Julker Nine.
