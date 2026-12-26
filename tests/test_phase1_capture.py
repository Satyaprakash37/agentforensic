"""Tests for Phase 1 boundary witness capture."""

import json
import re
from pathlib import Path

from src.run_phase1 import run_workflow


REQUIRED_FIELDS = {
    "seq_no",
    "event_id",
    "run_id",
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
}


def test_workflow_writes_complete_boundary_events(tmp_path: Path) -> None:
    events_path = tmp_path / "raw_events.jsonl"

    run_workflow(events_path, run_id="phase1-test-run")

    assert events_path.is_file()
    events = [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
    ]
    assert events

    sequence_numbers = [event["seq_no"] for event in events]
    assert all(
        earlier < later
        for earlier, later in zip(sequence_numbers, sequence_numbers[1:])
    )

    for event in events:
        assert REQUIRED_FIELDS.issubset(event)
        assert re.fullmatch(r"[0-9a-f]{64}", event["input_hash"])
        assert re.fullmatch(r"[0-9a-f]{64}", event["output_hash"])
        assert event["source_type"] == "independent_boundary_witness"
