.PHONY: help setup lint test cluster-up cluster-down deploy-baseline deploy-hardened apply-security attack-sim bench plot report note clean

PYTHON ?= python3
VENV ?= .venv
BIN := $(VENV)/bin
TRIALS ?= 3
CONFIG ?= C0_baseline

help:
	@echo "eBPF + K8s Zero-Trust & Sandboxing Overhead Benchmark"
	@echo ""
	@echo "Targets:"
	@echo "  make setup            Create Python venv and install analysis/test deps"
	@echo "  make lint             Run ruff and yamllint checks"
	@echo "  make test             Run offline pytest suite (manifests, Ansible syntax, stats)"
	@echo "  make cluster-up       Create kind Kubernetes cluster"
	@echo "  make cluster-down     Delete kind Kubernetes cluster"
	@echo "  make deploy-baseline  Deploy C0 baseline FinTech demo stack"
	@echo "  make deploy-hardened  Deploy hardened FinTech demo stack"
	@echo "  make apply-security   Apply NetworkPolicies, Kyverno, and Tetragon eBPF policies"
	@echo "  make attack-sim       Run 10 safe container-escape / policy-violation tests"
	@echo "  make bench            Run load & failover benchmark for CONFIG=<C0..C3>"
	@echo "  make plot             Generate 300 DPI publication-grade charts"
	@echo "  make report           Update README.md results block from real CSV/JSON outputs"
	@echo "  make note             Compile docs/technical_note.tex -> docs/technical_note.pdf"

setup:
	$(PYTHON) -m venv $(VENV)
	$(BIN)/pip install --upgrade pip
	$(BIN)/pip install -r requirements.txt

lint:
	ruff check benchmarks tests app
	yamllint -d "{extends: relaxed, rules: {line-length: disable}}" cluster security .github

test:
	pytest -v

cluster-up:
	kind create cluster --name zerotrust-bench --config cluster/kind-config.yaml

cluster-down:
	kind delete cluster --name zerotrust-bench

deploy-baseline:
	kubectl apply -k cluster/app-baseline

deploy-hardened:
	kubectl apply -k cluster/app-hardened

apply-security:
	kubectl apply -f security/network-policies/
	kubectl apply -f security/kyverno-policies/
	kubectl apply -f security/ebpf-tetragon-policies/

attack-sim:
	bash benchmarks/attack_sim.sh

bench:
	$(PYTHON) benchmarks/run_load_bench.py --mode live --config $(CONFIG) --trials $(TRIALS)

plot:
	$(PYTHON) benchmarks/plot_overhead.py

report:
	$(PYTHON) benchmarks/render_report.py

note:
	cd docs && pdflatex -interaction=nonstopmode technical_note.tex && pdflatex -interaction=nonstopmode technical_note.tex

clean:
	rm -rf .pytest_cache .ruff_cache __pycache__
	find . -name "__pycache__" -type d -exec rm -rf {} +
