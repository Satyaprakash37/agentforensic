"""Append-only event capture at workflow boundaries."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal


SourceType = Literal["independent_boundary_witness", "agent_self_report"]


def canonical_json_hash(value: object) -> str:
    """Return the SHA-256 hash of a value encoded as canonical JSON."""
    canonical_json = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


class BoundaryLogger:
    """Write boundary events to an append-only JSONL file."""

    def __init__(self, events_path: str | Path | None = None) -> None:
        project_root = Path(__file__).resolve().parents[2]
        self.events_path = Path(events_path) if events_path is not None else (
            project_root / "evidence" / "raw_events.jsonl"
        )
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self._sequence_by_run = self._read_existing_sequences()
        self._lock = threading.Lock()

    def _read_existing_sequences(self) -> dict[str, int]:
        sequences: dict[str, int] = {}
        if not self.events_path.exists():
            return sequences

        with self.events_path.open("r", encoding="utf-8") as events_file:
            for line_number, line in enumerate(events_file, start=1):
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(
                        f"Invalid JSON in {self.events_path} at line {line_number}"
                    ) from error
                if not isinstance(event, dict):
                    raise ValueError(
                        f"Expected an event object in {self.events_path} "
                        f"at line {line_number}"
                    )

                run_id = event.get("run_id")
                seq_no = event.get("seq_no")
                if not isinstance(run_id, str) or not isinstance(seq_no, int):
                    raise ValueError(
                        f"Missing valid run_id or seq_no in {self.events_path} "
                        f"at line {line_number}"
                    )
                sequences[run_id] = max(sequences.get(run_id, 0), seq_no)
        return sequences

    def write_event(
        self,
        *,
        run_id: str,
        correlation_id: str,
        parent_event_id: str | None,
        source_boundary: str,
        source_type: SourceType,
        actor: str,
        action: str,
        target: str,
        permission: str,
        input_data: object,
        output_data: object,
        status: str,
    ) -> dict[str, object]:
        """Hash and append one event, returning the captured event."""
        if source_type not in (
            "independent_boundary_witness",
            "agent_self_report",
        ):
            raise ValueError(f"Unsupported source_type: {source_type}")

        with self._lock:
            seq_no = self._sequence_by_run.get(run_id, 0) + 1
            event: dict[str, object] = {
                "seq_no": seq_no,
                "event_id": str(uuid.uuid4()),
                "run_id": run_id,
                "correlation_id": correlation_id,
                "parent_event_id": parent_event_id,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "source_boundary": source_boundary,
                "source_type": source_type,
                "actor": actor,
                "action": action,
                "target": target,
                "permission": permission,
                "input_hash": canonical_json_hash(input_data),
                "output_hash": canonical_json_hash(output_data),
                "status": status,
            }
            line = json.dumps(event, sort_keys=True, separators=(",", ":"))
            with self.events_path.open("a", encoding="utf-8") as events_file:
                events_file.write(line + "\n")
            self._sequence_by_run[run_id] = seq_no
        return event


def boundary_witness(
    logger: BoundaryLogger,
    *,
    run_id: str,
    correlation_id: str,
    parent_event_id: str | None,
    source_boundary: str,
    actor: str,
    action: str,
    target: str,
    permission: str,
    input_data: object,
    output_data: object,
    status: str,
    source_type: SourceType = "independent_boundary_witness",
) -> dict[str, object]:
    """Capture an event at a gateway; agent self-reports are opt-in."""
    return logger.write_event(
        run_id=run_id,
        correlation_id=correlation_id,
        parent_event_id=parent_event_id,
        source_boundary=source_boundary,
        source_type=source_type,
        actor=actor,
        action=action,
        target=target,
        permission=permission,
        input_data=input_data,
        output_data=output_data,
        status=status,
    )
