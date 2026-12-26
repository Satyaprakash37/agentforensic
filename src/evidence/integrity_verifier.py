"""Verify evidence vault hash chains, hashes, and signatures."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.evidence.crypto_signer import load_or_create_keypair, verify_signature
from src.evidence.vault import EVENT_COLUMNS, default_vault_path
from src.witness.boundary_logger import canonical_json_hash


@dataclass(frozen=True)
class IntegrityResult:
    """Summary and record-level details from an integrity verification."""

    verified_count: int
    broken_chain_records: list[dict[str, Any]]
    hash_mismatch_records: list[dict[str, Any]]
    invalid_signature_records: list[dict[str, Any]]
    details: list[dict[str, Any]]


def _record_reference(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "run_id": row["run_id"],
        "seq_no": row["seq_no"],
        "event_id": row["event_id"],
    }


def _read_keypair_info(
    keys_dir: str | Path | None,
) -> tuple[Ed25519PublicKey, str]:
    _, public_key, key_id = load_or_create_keypair(keys_dir)
    return public_key, key_id


def verify_vault(
    database_path: str | Path | None = None,
    keys_dir: str | Path | None = None,
) -> IntegrityResult:
    """Verify all vault records grouped by run and ordered by sequence."""
    vault_path = Path(database_path) if database_path is not None else default_vault_path()
    public_key, expected_key_id = _read_keypair_info(keys_dir)
    connection = sqlite3.connect(vault_path)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            "SELECT * FROM evidence_vault ORDER BY run_id, seq_no"
        ).fetchall()
    finally:
        connection.close()

    broken_chain_records: list[dict[str, Any]] = []
    hash_mismatch_records: list[dict[str, Any]] = []
    invalid_signature_records: list[dict[str, Any]] = []
    details: list[dict[str, Any]] = []
    verified_count = 0
    previous_hash_by_run: dict[str, str] = {}

    for row in rows:
        reference = _record_reference(row)
        issues: list[str] = []
        expected_prev_hash = previous_hash_by_run.get(row["run_id"], "GENESIS")
        if row["prev_hash"] != expected_prev_hash:
            broken_chain_records.append(reference)
            issues.append("prev_hash does not link to the previous record")

        try:
            event = json.loads(row["event_json"])
            if not isinstance(event, dict):
                raise ValueError("event_json is not an object")
        except (json.JSONDecodeError, ValueError) as error:
            event = None
            if reference not in hash_mismatch_records:
                hash_mismatch_records.append(reference)
            issues.append(f"event_json is invalid: {error}")

        if isinstance(event, dict):
            if row["event_json"] != json.dumps(
                event,
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ):
                if reference not in hash_mismatch_records:
                    hash_mismatch_records.append(reference)
                issues.append("event_json is not canonical JSON")
            for column in EVENT_COLUMNS:
                if column not in event or event[column] != row[column]:
                    if reference not in hash_mismatch_records:
                        hash_mismatch_records.append(reference)
                    issues.append(
                        f"stored column {column} does not match event_json"
                    )

            calculated_hash = canonical_json_hash(
                {"event": event, "prev_hash": row["prev_hash"]}
            )
            if calculated_hash != row["record_hash"]:
                if reference not in hash_mismatch_records:
                    hash_mismatch_records.append(reference)
                issues.append("record_hash does not match event_json and prev_hash")

        signature_valid = verify_signature(
            row["record_hash"].encode("utf-8"),
            row["signature"],
            public_key,
        )
        if not signature_valid or row["key_id"] != expected_key_id:
            invalid_signature_records.append(reference)
            issues.append(
                "signature verification failed"
                if not signature_valid
                else "key_id does not match the verification key"
            )

        if not issues:
            verified_count += 1
            details.append({**reference, "status": "verified", "issues": []})
        else:
            details.append({**reference, "status": "failed", "issues": issues})
        previous_hash_by_run[row["run_id"]] = row["record_hash"]

    return IntegrityResult(
        verified_count=verified_count,
        broken_chain_records=broken_chain_records,
        hash_mismatch_records=hash_mismatch_records,
        invalid_signature_records=invalid_signature_records,
        details=details,
    )
