"""FastAPI backend for AGENTFORENSIC — GUI handoff & real-world witness API."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = PROJECT_ROOT / "evidence"
VAULT_DB = EVIDENCE_DIR / "vault.db"
KEYS_DIR = EVIDENCE_DIR / "keys"
DISCLAIMER = "Technical grades do not establish legal responsibility or intent."

app = FastAPI(
    title="AGENTFORENSIC API",
    version="1.0.0",
    description="Deterministic forensic readiness, integrity, provenance & graded attribution API.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _load_private_key():
    from cryptography.hazmat.primitives import serialization
    priv = KEYS_DIR / "ed25519_private.pem"
    if not priv.exists():
        KEYS_DIR.mkdir(parents=True, exist_ok=True)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.generate()
        priv.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        pub = KEYS_DIR / "ed25519_public.pem"
        pub.write_bytes(
            key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    return serialization.load_pem_private_key(priv.read_bytes(), password=None)


def _load_public_key():
    from cryptography.hazmat.primitives import serialization
    pub = KEYS_DIR / "ed25519_public.pem"
    return serialization.load_pem_public_key(pub.read_bytes())


def _ensure_vault_schema(con: sqlite3.Connection) -> None:
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS evidence_vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            seq_no INTEGER NOT NULL,
            event_id TEXT NOT NULL,
            correlation_id TEXT,
            parent_event_id TEXT,
            timestamp_utc TEXT,
            source_boundary TEXT,
            source_type TEXT,
            actor TEXT,
            action TEXT,
            target TEXT,
            permission TEXT,
            input_hash TEXT,
            output_hash TEXT,
            status TEXT,
            event_json TEXT,
            prev_hash TEXT,
            record_hash TEXT,
            signature TEXT,
            key_id TEXT,
            sealed_at_utc TEXT,
            UNIQUE(run_id, seq_no)
        )
        """
    )


def _get_runs() -> list[dict[str, Any]]:
    if not VAULT_DB.exists():
        return []
    con = sqlite3.connect(str(VAULT_DB))
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            """
            SELECT run_id, COUNT(*) AS event_count, MIN(timestamp_utc) AS first_ts, MAX(timestamp_utc) AS last_ts
            FROM evidence_vault GROUP BY run_id ORDER BY last_ts DESC
            """
        ).fetchall()
        return [
            {
                "run_id": r["run_id"],
                "case_id": f"AF-{r['run_id'][:8].upper()}",
                "event_count": r["event_count"],
                "first_timestamp_utc": r["first_ts"],
                "last_timestamp_utc": r["last_ts"],
            }
            for r in rows
        ]
    finally:
        con.close()


def _verify_run(run_id: str) -> dict[str, Any]:
    if not VAULT_DB.exists():
        raise HTTPException(status_code=404, detail="vault.db not found")
    con = sqlite3.connect(str(VAULT_DB))
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT * FROM evidence_vault WHERE run_id=? ORDER BY seq_no ASC", (run_id,)
    ).fetchall()
    con.close()
    if not rows:
        raise HTTPException(status_code=404, detail=f"No records for run_id={run_id}")

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    import base64
    pub = _load_public_key()
    assert isinstance(pub, Ed25519PublicKey)

    prev_expected = "GENESIS"
    verified = 0
    broken_chain = []
    hash_mismatch = []
    invalid_signature = []

    for r in rows:
        problems = []
        if r["prev_hash"] != prev_expected:
            problems.append("broken_chain")
        try:
            event_dict = json.loads(r["event_json"])
        except Exception:
            event_dict = {}
            problems.append("invalid_event_json")

        recomputed = sha256_hex(canonical_json({"event": event_dict, "prev_hash": r["prev_hash"]}))
        if recomputed != r["record_hash"]:
            problems.append("hash_mismatch")

        # Column vs event_json consistency
        for col in ("actor", "action", "target", "permission", "source_type", "source_boundary"):
            if col in event_dict and str(r[col]) != str(event_dict[col]):
                if "hash_mismatch" not in problems:
                    problems.append("hash_mismatch")

        sig_ok = False
        try:
            sig_bytes = bytes.fromhex(r["signature"])
            pub.verify(sig_bytes, str(r["record_hash"]).encode("utf-8"))
            sig_ok = True
        except Exception:
            sig_ok = False
        if not sig_ok:
            problems.append("invalid_signature")

        if not problems:
            verified += 1
        else:
            entry = {"seq_no": r["seq_no"], "event_id": r["event_id"], "problems": problems}
            if "broken_chain" in problems:
                broken_chain.append(entry)
            if "hash_mismatch" in problems or "invalid_event_json" in problems:
                hash_mismatch.append(entry)
            if "invalid_signature" in problems:
                invalid_signature.append(entry)

        prev_expected = r["record_hash"]

    return {
        "run_id": run_id,
        "verified": verified,
        "total": len(rows),
        "broken_chain": len(broken_chain),
        "hash_mismatch": len(hash_mismatch),
        "invalid_signature": len(invalid_signature),
        "integrity_status": "VERIFIED" if verified == len(rows) else "COMPROMISED",
        "failed_records": broken_chain + hash_mismatch + invalid_signature,
    }


class LiveWitnessEvent(BaseModel):
    run_id: str | None = None
    correlation_id: str | None = None
    parent_event_id: str | None = None
    source_boundary: str
    actor: str
    action: str
    target: str
    permission: str = "not_applicable"
    source_type: str = "independent_boundary_witness"
    input_payload: Any = None
    output_payload: Any = None
    status: str = "success"


@app.get("/api/status")
def api_status():
    return {
        "service": "AGENTFORENSIC",
        "version": "1.0.0",
        "clock_utc": datetime.now(timezone.utc).isoformat(),
        "evidence_mode": "Append-Only & Sealed",
        "chain_of_custody": "Active",
        "disclaimer": DISCLAIMER,
    }


@app.get("/api/runs")
def api_runs():
    return {"runs": _get_runs()}


@app.get("/api/runs/{run_id}/events")
def api_events(run_id: str):
    if not VAULT_DB.exists():
        raise HTTPException(status_code=404, detail="vault.db not found")
    con = sqlite3.connect(str(VAULT_DB))
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT * FROM evidence_vault WHERE run_id=? ORDER BY seq_no ASC", (run_id,)
    ).fetchall()
    con.close()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["event"] = json.loads(r["event_json"])
        except Exception:
            d["event"] = None
        out.append(d)
    return {"run_id": run_id, "count": len(out), "events": out}


@app.post("/api/runs/{run_id}/verify")
def api_verify(run_id: str):
    return _verify_run(run_id)


@app.get("/api/runs/{run_id}/provenance")
def api_provenance(run_id: str):
    p = EVIDENCE_DIR / f"prov_{run_id}.json"
    if not p.exists():
        raise HTTPException(status_code=404, detail="PROV-JSON not found for this run")
    return json.loads(p.read_text())


@app.get("/api/runs/{run_id}/gaps")
def api_gaps(run_id: str):
    p = EVIDENCE_DIR / f"gaps_{run_id}.json"
    if not p.exists():
        raise HTTPException(status_code=404, detail="Gap report not found for this run")
    return json.loads(p.read_text())


@app.get("/api/runs/{run_id}/attribution")
def api_attribution(run_id: str):
    p = EVIDENCE_DIR / f"attribution_{run_id}.json"
    if not p.exists():
        raise HTTPException(status_code=404, detail="Attribution report not found for this run")
    return json.loads(p.read_text())


@app.get("/api/evaluation")
def api_evaluation():
    p = EVIDENCE_DIR / "evaluation_results.json"
    if not p.exists():
        raise HTTPException(status_code=404, detail="evaluation_results.json not found")
    md = EVIDENCE_DIR / "evaluation_summary.md"
    return {
        "results": json.loads(p.read_text()),
        "summary_markdown": md.read_text() if md.exists() else None,
    }


@app.post("/api/witness/event")
def api_witness_event(evt: LiveWitnessEvent):
    """Real-world live capture endpoint: seals an external agent boundary event into vault."""
    if not VAULT_DB.exists():
        VAULT_DB.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(VAULT_DB))
    _ensure_vault_schema(con)
    con.row_factory = sqlite3.Row

    run_id = evt.run_id or f"live-{uuid.uuid4().hex[:8]}"
    last = con.execute(
        "SELECT seq_no, record_hash FROM evidence_vault WHERE run_id=? ORDER BY seq_no DESC LIMIT 1",
        (run_id,),
    ).fetchone()
    seq_no = (last["seq_no"] + 1) if last else 1
    prev_hash = last["record_hash"] if last else "GENESIS"

    event_dict = {
        "seq_no": seq_no,
        "event_id": str(uuid.uuid4()),
        "run_id": run_id,
        "correlation_id": evt.correlation_id or f"corr-{run_id}",
        "parent_event_id": evt.parent_event_id,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source_boundary": evt.source_boundary,
        "source_type": evt.source_type,
        "actor": evt.actor,
        "action": evt.action,
        "target": evt.target,
        "permission": evt.permission,
        "input_hash": sha256_hex(canonical_json(evt.input_payload)),
        "output_hash": sha256_hex(canonical_json(evt.output_payload)),
        "status": evt.status,
    }

    event_json = canonical_json(event_dict)
    record_hash = sha256_hex(canonical_json({"event": event_dict, "prev_hash": prev_hash}))

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    priv = _load_private_key()
    assert isinstance(priv, Ed25519PrivateKey)
    signature = priv.sign(record_hash.encode("utf-8")).hex()
    pub = _load_public_key()
    from cryptography.hazmat.primitives import serialization
    key_id = hashlib.sha256(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).hexdigest()[:16]

    con.execute(
        """
        INSERT INTO evidence_vault (
            run_id, seq_no, event_id, correlation_id, parent_event_id, timestamp_utc,
            source_boundary, source_type, actor, action, target, permission,
            input_hash, output_hash, status, event_json, prev_hash, record_hash,
            signature, key_id, sealed_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id, seq_no, event_dict["event_id"], event_dict["correlation_id"],
            event_dict["parent_event_id"], event_dict["timestamp_utc"],
            event_dict["source_boundary"], event_dict["source_type"], event_dict["actor"],
            event_dict["action"], event_dict["target"], event_dict["permission"],
            event_dict["input_hash"], event_dict["output_hash"], event_dict["status"],
            event_json, prev_hash, record_hash, signature, key_id,
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    con.commit()
    con.close()

    # Also append to raw_events.jsonl if useful
    try:
        with open(EVIDENCE_DIR / "raw_events.jsonl", "a", encoding="utf-8") as f:
            f.write(event_json + "\n")
    except Exception:
        pass

    return {
        "status": "sealed",
        "run_id": run_id,
        "seq_no": seq_no,
        "event_id": event_dict["event_id"],
        "record_hash": record_hash,
        "prev_hash": prev_hash,
    }


# Optional: serve built frontend from friend's GUI when available
DIST_DIR = PROJECT_ROOT / "frontend" / "dist"
if DIST_DIR.exists() and (DIST_DIR / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=str(DIST_DIR / "assets")), name="assets")

    @app.get("/")
    def serve_root():
        return FileResponse(str(DIST_DIR / "index.html"))


else:
    @app.get("/")
    def root_fallback():
        return {
            "service": "AGENTFORENSIC",
            "status": "Backend API is running",
            "docs": "/docs",
            "api_status": "/api/status",
            "runs": "/api/runs",
            "note": "Frontend GUI not merged yet. Open /docs for API explorer."
        }
