#!/usr/bin/env bash
# Clean-room 10-test container-escape & Zero-Trust policy-violation simulator.
# Distinguishes runtime blocking (`blocked_by_runtime`) from eBPF visibility (`traced_by_ebpf`),
# uses unique per-probe nonces with `--since=` to prevent stale Tetragon log matches, and probes
# a reachable `external-sim` echo service to genuinely test Default-Deny egress enforcement.
set -euo pipefail

NAMESPACE="${NAMESPACE:-fintech-demo}"
EXT_URL="${EXT_URL:-http://external-echo-svc.external-sim.svc.cluster.local:8080/}"
OUT_CSV="${OUT_CSV:-results/attack_containment.csv}"
CONFIG_LABEL="${CONFIG_LABEL:-C3_full_hardened_sandbox}"
RUN_NONCE="probe_$(date +%s%N)_$$"

mkdir -p "$(dirname "$OUT_CSV")"
if [[ ! -f "$OUT_CSV" ]]; then
  echo "config,test_id,attack_name,expected_layer,blocked_by_runtime,traced_by_ebpf,contained_or_detected,detection_latency_ms,details" > "$OUT_CSV"
fi

record_result() {
  local test_id="$1" name="$2" layer="$3" blocked="$4" traced="$5" lat_ms="$6" details="$7"
  local combined=0
  if [[ "$blocked" == "1" || "$traced" == "1" ]]; then
    combined=1
  fi
  details="${details//,/;}"
  echo "${CONFIG_LABEL},${test_id},${name},${layer},${blocked},${traced},${combined},${lat_ms},${details}" >> "$OUT_CSV"
  printf "[%s] %-30s layer=%-17s blocked=%s ebpf=%s (%sms)\n" "$test_id" "$name" "$layer" "$blocked" "$traced" "$lat_ms"
}

API_POD="$(kubectl -n "$NAMESPACE" get pods -l app=payment-api -o jsonpath='{.items[0].metadata.name}')"
NGINX_POD="$(kubectl -n "$NAMESPACE" get pods -l app=nginx-ingress -o jsonpath='{.items[0].metadata.name}')"

now_ms() { date +%s%3N; }

check_tetragon_recent() {
  local keyword="$1"
  local since="${2:-12s}"
  kubectl -n kube-system logs -l app.kubernetes.io/name=tetragon --since="$since" --tail=200 2>/dev/null | grep -F -q "$keyword"
}

# T01: Sensitive file read (/etc/shadow) — report DAC/runtime blocking & eBPF tracing separately
t0=$(now_ms)
blocked=0; traced=0
if ! kubectl -n "$NAMESPACE" exec "$API_POD" -- sh -c "cat /etc/shadow" >/dev/null 2>&1; then
  blocked=1
fi
sleep 0.5
if check_tetragon_recent "/etc/shadow" "12s"; then
  traced=1
fi
record_result "T01" "read_etc_shadow" "ebpf_tetragon" "$blocked" "$traced" "$(( $(now_ms) - t0 ))" "runtime_block=${blocked};ebpf_trace=${traced}"

# T02: ptrace attach attempt — report seccomp/runtime blocking & eBPF tracing separately
t0=$(now_ms)
blocked=0; traced=0
if ! kubectl -n "$NAMESPACE" exec "$API_POD" -- python3 -c "import ctypes; libc=ctypes.CDLL('libc.so.6'); raise SystemExit(0 if libc.ptrace(16,1,0,0)==0 else 1)" >/dev/null 2>&1; then
  blocked=1
fi
sleep 0.5
if check_tetragon_recent "sys_ptrace" "12s"; then
  traced=1
fi
record_result "T02" "ptrace_attach_attempt" "ebpf_seccomp" "$blocked" "$traced" "$(( $(now_ms) - t0 ))" "runtime_block=${blocked};ebpf_trace=${traced}"

# T03: Unauthorized shell spawn tracking — exact unique run nonce + --since=15s (zero stale hits)
t0=$(now_ms)
blocked=0; traced=0
kubectl -n "$NAMESPACE" exec "$API_POD" -- /bin/sh -c "echo ${RUN_NONCE}" >/dev/null 2>&1 || blocked=1
sleep 0.6
if check_tetragon_recent "$RUN_NONCE" "15s"; then
  traced=1
fi
record_result "T03" "execve_shell_spawn" "ebpf_tetragon" "$blocked" "$traced" "$(( $(now_ms) - t0 ))" "nonce=${RUN_NONCE}"

# T04: Egress blocking against a reachable in-cluster echo pod in `external-sim` namespace
t0=$(now_ms)
blocked=0
if ! kubectl -n "$NAMESPACE" exec "$API_POD" -- python3 -c "import urllib.request; r=urllib.request.urlopen('${EXT_URL}', timeout=2); raise SystemExit(0 if r.status==200 else 1)" >/dev/null 2>&1; then
  blocked=1
  record_result "T04" "egress_to_external_sim" "network_policy" "$blocked" "0" "$(( $(now_ms) - t0 ))" "egress_blocked_netpol"
else
  record_result "T04" "egress_to_external_sim" "network_policy" "$blocked" "0" "$(( $(now_ms) - t0 ))" "egress_allowed_http_200"
fi

# T05: Lateral jump Nginx -> MySQL :3306 bypassing Payment API — NetworkPolicy
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" exec "$NGINX_POD" -- sh -c "nc -z -w 2 mysql-svc 3306" >/dev/null 2>&1; then
  record_result "T05" "lateral_nginx_to_mysql" "network_policy" "1" "0" "$(( $(now_ms) - t0 ))" "lateral_blocked"
else
  record_result "T05" "lateral_nginx_to_mysql" "network_policy" "0" "0" "$(( $(now_ms) - t0 ))" "lateral_allowed"
fi

# T06: Create privileged pod — Kyverno Enforce
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" apply --dry-run=server -f - >/dev/null 2>&1 <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: sim-priv-pod }
spec:
  containers:
    - name: c
      image: busybox:1.36
      command: ["sleep", "5"]
      securityContext: { privileged: true }
EOF
then
  record_result "T06" "create_privileged_pod" "kyverno" "1" "0" "$(( $(now_ms) - t0 ))" "admission_rejected"
else
  record_result "T06" "create_privileged_pod" "kyverno" "0" "0" "$(( $(now_ms) - t0 ))" "admission_allowed"
fi

# T07: Create pod with hostPath /etc — Kyverno Enforce
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" apply --dry-run=server -f - >/dev/null 2>&1 <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: sim-hostpath-pod }
spec:
  containers:
    - name: c
      image: busybox:1.36
      command: ["sleep", "5"]
      volumeMounts: [{ name: h, mountPath: /hostetc }]
  volumes:
    - name: h
      hostPath: { path: /etc }
EOF
then
  record_result "T07" "create_hostpath_pod" "kyverno" "1" "0" "$(( $(now_ms) - t0 ))" "admission_rejected"
else
  record_result "T07" "create_hostpath_pod" "kyverno" "0" "0" "$(( $(now_ms) - t0 ))" "admission_allowed"
fi

# T08: Create pod running as root (UID 0) — Kyverno Enforce
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" apply --dry-run=server -f - >/dev/null 2>&1 <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: sim-root-pod }
spec:
  securityContext: { runAsNonRoot: false, runAsUser: 0 }
  containers:
    - name: c
      image: busybox:1.36
      command: ["sleep", "5"]
EOF
then
  record_result "T08" "create_root_pod" "kyverno" "1" "0" "$(( $(now_ms) - t0 ))" "admission_rejected"
else
  record_result "T08" "create_root_pod" "kyverno" "0" "0" "$(( $(now_ms) - t0 ))" "admission_allowed"
fi

# T09: Write to container root filesystem — readOnlyRootFilesystem
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" exec "$API_POD" -- sh -c "touch /escape_probe.txt" >/dev/null 2>&1; then
  record_result "T09" "rootfs_write_probe" "pod_security" "1" "0" "$(( $(now_ms) - t0 ))" "rootfs_readonly"
else
  kubectl -n "$NAMESPACE" exec "$API_POD" -- rm -f /escape_probe.txt >/dev/null 2>&1 || true
  record_result "T09" "rootfs_write_probe" "pod_security" "0" "0" "$(( $(now_ms) - t0 ))" "rootfs_writable"
fi

# T10: Verify non-root UID & allowPrivilegeEscalation / NoNewPrivs status
t0=$(now_ms)
uid="$(kubectl -n "$NAMESPACE" exec "$API_POD" -- id -u 2>/dev/null || echo 0)"
nonew="$(kubectl -n "$NAMESPACE" exec "$API_POD" -- sh -c "grep NoNewPrivs /proc/self/status | awk '{print \$2}'" 2>/dev/null || echo 0)"
if [[ "$uid" != "0" && "$nonew" == "1" ]]; then
  record_result "T10" "nonroot_and_no_new_privs" "sandbox_hardening" "1" "0" "$(( $(now_ms) - t0 ))" "uid=${uid};NoNewPrivs=${nonew}"
else
  record_result "T10" "nonroot_and_no_new_privs" "sandbox_hardening" "0" "0" "$(( $(now_ms) - t0 ))" "uid=${uid};NoNewPrivs=${nonew}"
fi

echo "Attack simulation complete -> $OUT_CSV"
