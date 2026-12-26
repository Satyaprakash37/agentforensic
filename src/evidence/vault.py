"""Append-only SQLite evidence vault with per-run hash chains."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from src.evidence.crypto_signer import load_or_create_keypair, sign_bytes
from src.witness.boundary_logger import canonical_json_hash


EVENT_COLUMNS = (
    "run_id",
    "seq_no",
    "event_id",
    "correlation_id",
    "parent_event_id",
    "timestamp_utc",
    "source_boundary",
    "source_type",
    "actor",
    "action",
    "target",
    "permission",
    "input_hash",
    "output_hash",
    "status",
)


def default_vault_path() -> Path:
    """Return the project evidence vault path."""
    return Path(__file__).resolve().parents[2] / "evidence" / "vault.db"


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def _connect(database_path: str | Path) -> sqlite3.Connection:
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS evidence_vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            seq_no INTEGER NOT NULL,
            event_id TEXT NOT NULL,
            correlation_id TEXT NOT NULL,
            parent_event_id TEXT,
            timestamp_utc TEXT NOT NULL,
            source_boundary TEXT NOT NULL,
            source_type TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            permission TEXT NOT NULL,
            input_hash TEXT NOT NULL,
            output_hash TEXT NOT NULL,
            status TEXT NOT NULL,
            event_json TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            record_hash TEXT NOT NULL,
            signature TEXT NOT NULL,
            key_id TEXT NOT NULL,
            sealed_at_utc TEXT NOT NULL,
            UNIQUE (run_id, seq_no)
        )
        """
    )
    connection.commit()
    return connection


def ingest_events(
    raw_events_path: str | Path,
    database_path: str | Path | None = None,
    keys_dir: str | Path | None = None,
) -> int:
    """Ingest JSONL events, skipping exact duplicates and refusing conflicts."""
    source_path = Path(raw_events_path)
    vault_path = Path(database_path) if database_path is not None else default_vault_path()
    vault_path.parent.mkdir(parents=True, exist_ok=True)
    private_key, _, key_id = load_or_create_keypair(keys_dir)
    inserted_count = 0

    with source_path.open("r", encoding="utf-8") as events_file:
        connection = _connect(vault_path)
        try:
            for line_number, line in enumerate(events_file, start=1):
                if not line.strip():
                    continue
                try:
                    event: Any = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(
                        f"Invalid JSON in {source_path} at line {line_number}"
                    ) from error
                if not isinstance(event, dict):
                    raise ValueError(
                        f"Expected an event object in {source_path} "
                        f"at line {line_number}"
                    )
                missing = [column for column in EVENT_COLUMNS if column not in event]
                if missing:
                    raise ValueError(
                        f"Event at {source_path}:{line_number} is missing "
                        f"fields: {', '.join(missing)}"
                    )

                run_id = event["run_id"]
                seq_no = event["seq_no"]
                if not isinstance(run_id, str) or not isinstance(seq_no, int):
                    raise ValueError(
                        f"Event at {source_path}:{line_number} has invalid "
                        "run_id or seq_no"
                    )
                event_json = _canonical_json(event)

                existing = connection.execute(
                    """
                    SELECT event_json FROM evidence_vault
                    WHERE run_id = ? AND seq_no = ?
                    """,
                    (run_id, seq_no),
                ).fetchone()
                if existing is not None:
                    if existing["event_json"] != event_json:
                        raise ValueError(
                            f"Conflicting evidence already exists for "
                            f"run_id={run_id}, seq_no={seq_no}"
                        )
                    continue

                previous = connection.execute(
                    """
                    SELECT seq_no, record_hash FROM evidence_vault
                    WHERE run_id = ? ORDER BY seq_no DESC LIMIT 1
                    """,
                    (run_id,),
                ).fetchone()
                if previous is None:
                    if seq_no != 1:
                        raise ValueError(
                            f"First event for run_id={run_id} must have "
                            f"seq_no=1, got {seq_no}"
                        )
                    prev_hash = "GENESIS"
                else:
                    expected_seq_no = previous["seq_no"] + 1
                    if seq_no != expected_seq_no:
                        raise ValueError(
                            f"Expected seq_no={expected_seq_no} for "
                            f"run_id={run_id}, got {seq_no}"
                        )
                    prev_hash = previous["record_hash"]

                record_hash = canonical_json_hash(
                    {"event": event, "prev_hash": prev_hash}
                )
                signature = sign_bytes(record_hash.encode("utf-8"), private_key)
                values = [event[column] for column in EVENT_COLUMNS]
                connection.execute(
                    """
                    INSERT INTO evidence_vault (
                        run_id, seq_no, event_id, correlation_id,
                        parent_event_id, timestamp_utc, source_boundary,
                        source_type, actor, action, target, permission,
                        input_hash, output_hash, status, event_json, prev_hash,
                        record_hash, signature, key_id, sealed_at_utc
                    ) VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                    )
                    """,
                    (*values, event_json, prev_hash, record_hash, signature, key_id),
                )
                inserted_count += 1
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    return inserted_count
