# AWS EC2 Live Benchmark Runbook (Project 2)

Execute the `C0 → C3` isolated ablation matrix on **Ubuntu 24.04 LTS (Kernel 6.8+, BTF enabled)** to capture live eBPF, Kyverno, NetworkPolicy, and sandboxing overhead metrics.

## 1. Launch EC2 & Verify eBPF BTF Support
- Instance: `t3.medium` (2 vCPU, 4 GiB RAM, 30 GB `gp3`), Ubuntu 24.04 LTS
- Security Group: SSH (22) from **My IP only**
- Verify BTF:
  ```bash
  uname -r && ls -l /sys/kernel/btf/vmlinux
  ```

## 2. Install Toolchain
```bash
sudo apt-get update && sudo apt-get install -y docker.io git make python3-pip python3-venv ansible-core jq curl
sudo usermod -aG docker "$USER" && newgrp docker

# kubectl, kind, helm, hey
curl -fsSL https://dl.k8s.io/release/$(curl -sL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl -o /tmp/kubectl && sudo install /tmp/kubectl /usr/local/bin/kubectl
curl -fsSL https://kind.sigs.k8s.io/dl/v0.24.0/kind-linux-amd64 -o /tmp/kind && sudo install /tmp/kind /usr/local/bin/kind
curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
curl -fsSL https://hey-release.s3.us-east-2.amazonaws.com/hey_linux_amd64 -o /tmp/hey && sudo install /tmp/hey /usr/local/bin/hey
```

## 3. Clone, Build Local Payment API Image & Create `kind` Cluster
```bash
git clone https://github.com/Nayem95/ebpf-k8s-zerotrust-sandbox-bench.git
cd ebpf-k8s-zerotrust-sandbox-bench
make setup && source .venv/bin/activate

docker build -t mock-payment-api:local app/payment_api
make cluster-up
kind load docker-image mock-payment-api:local --name zerotrust-bench
```

## 4. Run Incremental Ablation (`C0 → C3` × 3 Trials)
1. **C0 (Baseline):**
   ```bash
   make deploy-baseline
   kubectl -n fintech-demo rollout status deployment/payment-api deployment/nginx-ingress
   make bench CONFIG=C0_baseline
   ```
2. **C1 (+NetworkPolicy & Kyverno):**
   > **CNI Enforcement Note:** Default `kindnet` does not enforce `NetworkPolicy`. For strict L3/L4 blocking on `T04`/`T05`, set `networking.disableDefaultCNI: true` in `cluster/kind-config.yaml` and install **Calico** or **Cilium** before applying `security/network-policies/`.
   ```bash
   helm repo add kyverno https://kyverno.github.io/kyverno/ && helm repo update
   helm upgrade --install kyverno kyverno/kyverno -n kyverno --create-namespace --wait
   kubectl apply -f security/network-policies/ -f security/kyverno-policies/
   make bench CONFIG=C1_netpol_kyverno
   ```
3. **C2 (+eBPF Tetragon):**
   ```bash
   helm repo add cilium https://helm.cilium.io && helm repo update
   helm upgrade --install tetragon cilium/tetragon -n kube-system --wait
   kubectl apply -f security/ebpf-tetragon-policies/
   make bench CONFIG=C2_plus_ebpf_tetragon
   ```
4. **C3 (+Hardened Pods & Ansible systemd Sandbox):**
   ```bash
   make deploy-hardened
   kubectl -n fintech-demo rollout status deployment/payment-api deployment/nginx-ingress
   ansible-playbook -i localhost, security/ansible-systemd-sandbox/systemd_sandbox.yml
   make attack-sim
   make bench CONFIG=C3_full_hardened_sandbox
   ```

## 5. Generate Charts, Update README & Stop EC2
```bash
make plot
make report
make note   # Optional if texlive is installed
git status  # Verify no kubeconfig or .env is tracked
```
Commit `results/*.csv`, `results/*.png`, `results/run_metadata.json`, updated `README.md`, and `docs/technical_note.pdf`, then **STOP the EC2 instance** immediately.
