"""Tests for Phase 2 evidence vault integrity."""

import json
import sqlite3
from pathlib import Path

from src.evidence.integrity_verifier import verify_vault
from src.evidence.vault import ingest_events
from src.run_phase1 import run_workflow


def _create_events(events_path: Path, *run_ids: str) -> list[dict[str, object]]:
    for run_id in run_ids:
        run_workflow(events_path, run_id=run_id)
    return [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
    ]


def test_ingested_records_verify_cleanly_and_chain_per_run(
    tmp_path: Path,
) -> None:
    events_path = tmp_path / "raw_events.jsonl"
    database_path = tmp_path / "vault.db"
    keys_dir = tmp_path / "keys"
    events = _create_events(events_path, "run-one", "run-two")

    inserted_count = ingest_events(events_path, database_path, keys_dir)
    result = verify_vault(database_path, keys_dir)

    assert inserted_count == len(events)
    assert result.verified_count == len(events)
    assert result.broken_chain_records == []
    assert result.hash_mismatch_records == []
    assert result.invalid_signature_records == []

    connection = sqlite3.connect(database_path)
    try:
        first_records = connection.execute(
            """
            SELECT run_id, prev_hash FROM evidence_vault
            WHERE seq_no = 1 ORDER BY run_id
            """
        ).fetchall()
    finally:
        connection.close()
    assert first_records == [("run-one", "GENESIS"), ("run-two", "GENESIS")]

    assert ingest_events(events_path, database_path, keys_dir) == 0


def test_tampered_record_is_reported_as_hash_mismatch(tmp_path: Path) -> None:
    events_path = tmp_path / "raw_events.jsonl"
    database_path = tmp_path / "vault.db"
    keys_dir = tmp_path / "keys"
    events = _create_events(events_path, "tamper-run")
    ingest_events(events_path, database_path, keys_dir)

    connection = sqlite3.connect(database_path)
    try:
        row = connection.execute(
            """
            SELECT id, run_id, seq_no FROM evidence_vault
            ORDER BY seq_no LIMIT 1
            """
        ).fetchone()
        assert row is not None
        connection.execute(
            "UPDATE evidence_vault SET action = ? WHERE id = ?",
            ("tampered_action", row[0]),
        )
        connection.commit()
    finally:
        connection.close()

    result = verify_vault(database_path, keys_dir)

    assert result.verified_count == len(events) - 1
    assert result.broken_chain_records == []
    assert result.hash_mismatch_records == [
        {"id": row[0], "run_id": row[1], "seq_no": row[2], "event_id": events[0]["event_id"]}
    ]
    assert result.invalid_signature_records == []
