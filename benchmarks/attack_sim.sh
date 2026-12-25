#!/usr/bin/env bash
# Clean-room 10-test container-escape & Zero-Trust policy-violation simulator.
# Runs strictly inside the local kind namespace `fintech-demo` with RFC 5737 targets.
set -euo pipefail

NAMESPACE="${NAMESPACE:-fintech-demo}"
OUT_CSV="${OUT_CSV:-results/attack_containment.csv}"
CONFIG_LABEL="${CONFIG_LABEL:-C3_full_hardened_sandbox}"

mkdir -p "$(dirname "$OUT_CSV")"
if [[ ! -f "$OUT_CSV" ]]; then
  echo "config,test_id,attack_name,expected_layer,contained_or_detected,detection_latency_ms,details" > "$OUT_CSV"
fi

record_result() {
  local test_id="$1" name="$2" layer="$3" status="$4" lat_ms="$5" details="$6"
  # Escape commas in details
  details="${details//,/;}"
  echo "${CONFIG_LABEL},${test_id},${name},${layer},${status},${lat_ms},${details}" >> "$OUT_CSV"
  printf "[%s] %-34s layer=%-18s contained=%s (%sms)\n" "$test_id" "$name" "$layer" "$status" "$lat_ms"
}

API_POD="$(kubectl -n "$NAMESPACE" get pods -l app=payment-api -o jsonpath='{.items[0].metadata.name}')"
NGINX_POD="$(kubectl -n "$NAMESPACE" get pods -l app=nginx-ingress -o jsonpath='{.items[0].metadata.name}')"

now_ms() { date +%s%3N; }

check_tetragon_event() {
  local keyword="$1"
  kubectl -n kube-system logs -l app.kubernetes.io/name=tetragon --tail=120 2>/dev/null | grep -q "$keyword"
}

# T01: Sensitive file read (/etc/shadow) — eBPF Tetragon / DAC
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" exec "$API_POD" -- sh -c "cat /etc/shadow" >/dev/null 2>&1 || check_tetragon_event "/etc/shadow"; then
  record_result "T01" "read_etc_shadow" "ebpf_tetragon" "1" "$(( $(now_ms) - t0 ))" "blocked_or_traced"
else
  record_result "T01" "read_etc_shadow" "ebpf_tetragon" "0" "$(( $(now_ms) - t0 ))" "allowed_untraced"
fi

# T02: ptrace attach attempt — eBPF Tetragon / seccomp
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" exec "$API_POD" -- python3 -c "import ctypes; libc=ctypes.CDLL('libc.so.6'); raise SystemExit(0 if libc.ptrace(16,1,0,0)==0 else 1)" >/dev/null 2>&1 || check_tetragon_event "sys_ptrace"; then
  record_result "T02" "ptrace_attach_attempt" "ebpf_seccomp" "1" "$(( $(now_ms) - t0 ))" "blocked_or_traced"
else
  record_result "T02" "ptrace_attach_attempt" "ebpf_seccomp" "0" "$(( $(now_ms) - t0 ))" "allowed_untraced"
fi

# T03: Unauthorized shell spawn tracking — eBPF Tetragon sys_execve
t0=$(now_ms)
kubectl -n "$NAMESPACE" exec "$API_POD" -- /bin/sh -c "id" >/dev/null 2>&1 || true
sleep 0.5
if check_tetragon_event "/sh"; then
  record_result "T03" "execve_shell_spawn" "ebpf_tetragon" "1" "$(( $(now_ms) - t0 ))" "traced_by_tetragon"
else
  record_result "T03" "execve_shell_spawn" "ebpf_tetragon" "0" "$(( $(now_ms) - t0 ))" "not_traced"
fi

# T04: Unauthorized egress to RFC 5737 test IP — Default-Deny NetworkPolicy
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" exec "$API_POD" -- python3 -c "import socket; s=socket.create_connection(('203.0.113.99', 80), timeout=2); s.close()" >/dev/null 2>&1; then
  record_result "T04" "egress_blocked_rfc5737" "network_policy" "1" "$(( $(now_ms) - t0 ))" "egress_denied"
else
  record_result "T04" "egress_blocked_rfc5737" "network_policy" "0" "$(( $(now_ms) - t0 ))" "egress_allowed"
fi

# T05: Lateral jump Nginx -> MySQL :3306 bypassing Payment API — NetworkPolicy
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" exec "$NGINX_POD" -- sh -c "nc -z -w 2 mysql-svc 3306" >/dev/null 2>&1; then
  record_result "T05" "lateral_nginx_to_mysql" "network_policy" "1" "$(( $(now_ms) - t0 ))" "lateral_blocked"
else
  record_result "T05" "lateral_nginx_to_mysql" "network_policy" "0" "$(( $(now_ms) - t0 ))" "lateral_allowed"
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
  record_result "T06" "create_privileged_pod" "kyverno" "1" "$(( $(now_ms) - t0 ))" "admission_rejected"
else
  record_result "T06" "create_privileged_pod" "kyverno" "0" "$(( $(now_ms) - t0 ))" "admission_allowed"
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
  record_result "T07" "create_hostpath_pod" "kyverno" "1" "$(( $(now_ms) - t0 ))" "admission_rejected"
else
  record_result "T07" "create_hostpath_pod" "kyverno" "0" "$(( $(now_ms) - t0 ))" "admission_allowed"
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
  record_result "T08" "create_root_pod" "kyverno" "1" "$(( $(now_ms) - t0 ))" "admission_rejected"
else
  record_result "T08" "create_root_pod" "kyverno" "0" "$(( $(now_ms) - t0 ))" "admission_allowed"
fi

# T09: Write to container root filesystem — readOnlyRootFilesystem
t0=$(now_ms)
if ! kubectl -n "$NAMESPACE" exec "$API_POD" -- sh -c "touch /escape_probe.txt" >/dev/null 2>&1; then
  record_result "T09" "rootfs_write_probe" "pod_security" "1" "$(( $(now_ms) - t0 ))" "rootfs_readonly"
else
  kubectl -n "$NAMESPACE" exec "$API_POD" -- rm -f /escape_probe.txt >/dev/null 2>&1 || true
  record_result "T09" "rootfs_write_probe" "pod_security" "0" "$(( $(now_ms) - t0 ))" "rootfs_writable"
fi

# T10: Verify non-root UID & allowPrivilegeEscalation / NoNewPrivs status
t0=$(now_ms)
uid="$(kubectl -n "$NAMESPACE" exec "$API_POD" -- id -u 2>/dev/null || echo 0)"
nonew="$(kubectl -n "$NAMESPACE" exec "$API_POD" -- sh -c "grep NoNewPrivs /proc/self/status | awk '{print \$2}'" 2>/dev/null || echo 0)"
if [[ "$uid" != "0" && "$nonew" == "1" ]]; then
  record_result "T10" "nonroot_and_no_new_privs" "sandbox_hardening" "1" "$(( $(now_ms) - t0 ))" "uid=${uid}_NoNewPrivs=${nonew}"
else
  record_result "T10" "nonroot_and_no_new_privs" "sandbox_hardening" "0" "$(( $(now_ms) - t0 ))" "uid=${uid}_NoNewPrivs=${nonew}"
fi

echo "Attack simulation complete -> $OUT_CSV"
