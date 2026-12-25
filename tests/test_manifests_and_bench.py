"""Offline unit tests for manifests, security policies, Ansible sandbox, and benchmark helpers."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import yaml

from benchmarks.render_report import END_MARKER, START_MARKER, update_readme
from benchmarks.run_load_bench import (
    CONFIG_ORDER,
    aggregate_trials,
    compute_incremental_deltas,
    parse_hey_output,
    run_mock_trials,
)


def test_all_k8s_and_security_yaml_parse() -> None:
    yaml_files = list(Path("cluster").rglob("*.yaml")) + list(Path("security").rglob("*.yaml"))
    assert len(yaml_files) >= 12
    for path in yaml_files:
        docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d is not None]
        assert docs, f"Empty YAML: {path}"
        for doc in docs:
            assert isinstance(doc, dict)
            assert "apiVersion" in doc and "kind" in doc, f"Missing apiVersion/kind in {path}"


def test_kyverno_policies_enforce() -> None:
    for path in Path("security/kyverno-policies").glob("*.yaml"):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert doc["kind"] == "ClusterPolicy"
        assert doc["spec"]["validationFailureAction"] == "Enforce"


def test_network_policy_default_deny_both_directions() -> None:
    doc = yaml.safe_load(Path("security/network-policies/default-deny.yaml").read_text(encoding="utf-8"))
    assert doc["kind"] == "NetworkPolicy"
    assert doc["spec"]["podSelector"] == {}
    assert set(doc["spec"]["policyTypes"]) == {"Ingress", "Egress"}


def test_tetragon_ebpf_policies_cover_core_hooks() -> None:
    combined = "\n".join(p.read_text(encoding="utf-8") for p in Path("security/ebpf-tetragon-policies").glob("*.yaml"))
    assert "/etc/shadow" in combined
    assert "sys_ptrace" in combined
    assert "sys_execve" in combined


def test_seccomp_profile_default_deny_valid_json() -> None:
    profile = json.loads(Path("security/seccomp/fintech-api-seccomp.json").read_text(encoding="utf-8"))
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert profile["syscalls"][0]["action"] == "SCMP_ACT_ALLOW"
    assert "openat" in profile["syscalls"][0]["names"]


def test_ansible_systemd_sandbox_syntax_and_directives() -> None:
    playbook = Path("security/ansible-systemd-sandbox/systemd_sandbox.yml")
    text = playbook.read_text(encoding="utf-8")
    assert "NoNewPrivileges=true" in text
    assert "ProtectSystem=strict" in text
    assert "SystemCallFilter=@system-service" in text
    if shutil.which("ansible-playbook"):
        proc = subprocess.run(
            ["ansible-playbook", "--syntax-check", "-i", "localhost,", str(playbook)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout


def test_kind_config_disables_default_cni_and_external_sim_exists() -> None:
    kind_cfg = yaml.safe_load(Path("cluster/kind-config.yaml").read_text(encoding="utf-8"))
    assert kind_cfg["networking"]["disableDefaultCNI"] is True
    echo_docs = [
        d for d in yaml.safe_load_all(Path("cluster/external-sim/echo.yaml").read_text(encoding="utf-8")) if d
    ]
    kinds = {d["kind"] for d in echo_docs}
    assert {"Namespace", "Deployment", "Service"}.issubset(kinds)


def test_attack_sim_defines_ten_tests_and_bash_syntax() -> None:
    script = Path("benchmarks/attack_sim.sh")
    text = script.read_text(encoding="utf-8")
    for idx in range(1, 11):
        assert f"T{idx:02d}" in text
    assert "blocked_by_runtime" in text
    assert "traced_by_ebpf" in text
    assert "RUN_NONCE" in text
    assert "--since=" in text
    assert "external-echo-svc.external-sim" in text
    assert "203.0.113.99" not in text
    if shutil.which("bash"):
        proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr


def test_hey_parser_deltas_and_render_report(tmp_path: Path) -> None:
    sample_hey = """
Summary:
  Requests/sec:\t842.50
Latency distribution:
  50% in 0.0112 secs
  95% in 0.0245 secs
  99% in 0.0410 secs

Status code distribution:
  [200]\t995 responses
  [503]\t3 responses

Error distribution:
  [2]\tconnection reset by peer
"""
    parsed = parse_hey_output(sample_hey)
    assert parsed["rps"] == 842.5
    assert round(parsed["p99_ms"], 1) == 41.0
    assert parsed["total_reqs"] == 1000.0
    assert parsed["failed_reqs"] == 5.0
    assert parsed["error_pct"] == 0.5

    trials_df = run_mock_trials(CONFIG_ORDER, [50, 100], trials=2, seed=42)
    summary_df = aggregate_trials(trials_df)
    deltas_df = compute_incremental_deltas(summary_df)
    assert len(summary_df) == 8
    assert "benign_ebpf_alerts_mean" in summary_df.columns
    assert "failover_error_pct_mean" in summary_df.columns
    c0_row = deltas_df[(deltas_df["concurrency"] == 50) & (deltas_df["config"] == "C0_baseline")]
    assert float(c0_row["p99_overhead_pct_vs_c0"].iloc[0]) == 0.0

    # Safe no-op when live CSV absent
    readme_copy = tmp_path / "README.md"
    initial = f"# Demo\n{START_MARKER}\nPending\n{END_MARKER}\n"
    readme_copy.write_text(initial, encoding="utf-8")
    assert update_readme(readme_copy, tmp_path / "empty") is False
    assert readme_copy.read_text(encoding="utf-8") == initial

    # Accurate formatting with temp CSV + split attack CSV
    res_dir = tmp_path / "results"
    res_dir.mkdir()
    summary_df.to_csv(res_dir / "overhead_summary.csv", index=False)
    (res_dir / "attack_containment.csv").write_text(
        "config,test_id,attack_name,expected_layer,blocked_by_runtime,traced_by_ebpf,contained_or_detected,detection_latency_ms,details\n"
        "C0_baseline,T01,read_etc_shadow,ebpf_tetragon,1,0,1,45,runtime_block=1;ebpf_trace=0\n"
        "C3_full_hardened_sandbox,T03,execve_shell_spawn,ebpf_tetragon,0,1,1,18,nonce=probe_1\n",
        encoding="utf-8",
    )
    assert update_readme(readme_copy, res_dir) is True
    updated = readme_copy.read_text(encoding="utf-8")
    assert "C0_baseline" in updated
    assert "C3_full_hardened_sandbox" in updated
    assert "Blocked (Runtime)" in updated
    assert "Traced (eBPF)" in updated
    assert "Benign Alerts" in updated
    assert "FO Err %" in updated


def test_readme_mermaid_and_markers() -> None:
    readme = Path("README.md").read_text(encoding="utf-8")
    assert readme.count("```mermaid") == 1
    assert START_MARKER in readme and END_MARKER in readme
