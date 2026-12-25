"""Clean-room mock FinTech Payment API microservice for K8s/eBPF overhead benchmarking."""

from __future__ import annotations

import hashlib
import os
import time
from datetime import datetime, timezone

from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="Clean-Room FinTech Payment API", version="0.1.0")


class AuthRequest(BaseModel):
    merchant_id: str = Field(default="mock-merchant-01", max_length=64)
    amount_cents: int = Field(default=12500, ge=1, le=100_000_000)
    currency: str = Field(default="CAD", max_length=3)
    client_ip: str = Field(default="198.51.100.10", max_length=45)


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "mock-payment-api", "mode": os.getenv("SECURITY_PROFILE", "baseline")}


@app.post("/v2/auth")
def authorize_payment(req: AuthRequest) -> dict[str, object]:
    """Simulate lightweight cryptographic authorization check (CPU + deterministic digest)."""
    t0 = time.perf_counter()
    token_material = f"{req.merchant_id}:{req.amount_cents}:{req.currency}:{req.client_ip}"
    # Deterministic lightweight hashing to exercise userspace/syscall path consistently
    digest = hashlib.sha256(token_material.encode("utf-8")).hexdigest()[:16]
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    return {
        "decision": "authorized",
        "tx_ref": f"MOCK-{digest}",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "processing_ms": latency_ms,
        "security_profile": os.getenv("SECURITY_PROFILE", "baseline"),
    }


@app.get("/v2/ledger/stats")
def ledger_stats() -> dict[str, object]:
    return {
        "db_host": os.getenv("DB_HOST", "mysql-svc"),
        "clean_room": True,
        "profile": os.getenv("SECURITY_PROFILE", "baseline"),
    }
