"""Ingest Phase 1 events and demonstrate Phase 2 integrity verification."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from pathlib import Path

from src.evidence.integrity_verifier import IntegrityResult, verify_vault
from src.evidence.vault import default_vault_path, ingest_events
from src.run_phase1 import run_workflow


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EVENTS_PATH = PROJECT_ROOT / "evidence" / "raw_events.jsonl"
DEFAULT_KEYS_DIR = PROJECT_ROOT / "evidence" / "keys"


def _print_result(result: IntegrityResult) -> None:
    """Print verification totals and each failed record's reason."""
    print(
        "Integrity verification: "
        f"{result.verified_count} verified, "
        f"{len(result.broken_chain_records)} broken chain, "
        f"{len(result.hash_mismatch_records)} hash mismatch, "
        f"{len(result.invalid_signature_records)} invalid signature"
    )
    for detail in result.details:
        if detail["status"] == "failed":
            print(
                f"Failed record run_id={detail['run_id']} "
                f"seq_no={detail['seq_no']}: "
                f"{'; '.join(detail['issues'])}"
            )


def _demonstrate_tampering(
    database_path: Path,
    keys_dir: Path,
) -> IntegrityResult:
    """Tamper with a temporary copy and return its verification result."""
    with tempfile.TemporaryDirectory(prefix="agentforensic-tamper-") as directory:
        copy_path = Path(directory) / "tampered_vault.db"
        source = sqlite3.connect(database_path)
        copy = sqlite3.connect(copy_path)
        try:
            source.backup(copy)
        finally:
            copy.close()
            source.close()

        connection = sqlite3.connect(copy_path)
        try:
            row = connection.execute(
                """
                SELECT id, run_id, seq_no FROM evidence_vault
                ORDER BY run_id, seq_no LIMIT 1
                """
            ).fetchone()
            if row is None:
                raise ValueError("Cannot demonstrate tampering: vault is empty")
            connection.execute(
                "UPDATE evidence_vault SET action = ? WHERE id = ?",
                ("tampered_action", row[0]),
            )
            connection.commit()
        finally:
            connection.close()

        result = verify_vault(copy_path, keys_dir)
        print(
            "Controlled tamper demonstration (temporary database copy):"
        )
        _print_result(result)
        return result


def run_phase2(
    raw_events_path: str | Path | None = None,
    database_path: str | Path | None = None,
    keys_dir: str | Path | None = None,
) -> IntegrityResult:
    """Ingest events, verify the vault, and demonstrate detection on a copy."""
    events_path = (
        Path(raw_events_path) if raw_events_path is not None else DEFAULT_EVENTS_PATH
    )
    vault_path = (
        Path(database_path) if database_path is not None else default_vault_path()
    )
    key_directory = Path(keys_dir) if keys_dir is not None else DEFAULT_KEYS_DIR

    if not events_path.exists():
        run_workflow(events_path)

    inserted_count = ingest_events(events_path, vault_path, key_directory)
    print(f"Ingested {inserted_count} new event(s).")

    result = verify_vault(vault_path, key_directory)
    _print_result(result)
    if (
        result.broken_chain_records
        or result.hash_mismatch_records
        or result.invalid_signature_records
    ):
        raise RuntimeError("Evidence vault integrity verification failed")

    tampered_result = _demonstrate_tampering(vault_path, key_directory)
    if len(tampered_result.hash_mismatch_records) != 1:
        raise RuntimeError("Controlled tampering was not detected as expected")

    print(f"Raw events: {events_path}")
    print(f"Vault database: {vault_path}")
    print(f"Signing keys: {key_directory}")
    return result


def main() -> None:
    """Run Phase 2 against the project evidence files."""
    run_phase2()


if __name__ == "__main__":
    main()
