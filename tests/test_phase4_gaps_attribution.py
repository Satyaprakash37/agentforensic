"""Tests for deterministic Phase 4 gap detection and attribution."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from src.analysis.attribution_engine import (
    CORROBORATED,
    CONTRADICTED,
    DISCLAIMER,
    INFERRED,
    assess_attribution,
)
from src.analysis.gap_detector import detect_gaps
from src.run_phase1 import run_workflow


def _phase1_events(tmp_path: Path) -> list[dict[str, Any]]:
    events_path = tmp_path / "raw_events.jsonl"
    run_workflow(events_path, run_id="phase4-test-run")
    return [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
    ]


def _gap_types(result: dict[str, Any]) -> list[str]:
    return [gap["gap_type"] for gap in result["gaps"]]


def test_gap_detector_reports_expected_run_anomalies(tmp_path: Path) -> None:
    events = _phase1_events(tmp_path)
    run_id = "phase4-test-run"

    assert detect_gaps(run_id, events)["gap_count"] == 0

    missing_seq_events = [
        event for event in events if event["seq_no"] != 3
    ]
    missing_result = detect_gaps(run_id, missing_seq_events)
    assert _gap_types(missing_result).count("MISSING_SEQ") == 1
    assert next(
        gap for gap in missing_result["gaps"] if gap["gap_type"] == "MISSING_SEQ"
    )["seq_no"] == 3

    duplicate_events = deepcopy(events)
    duplicate = deepcopy(duplicate_events[1])
    duplicate["event_id"] = "duplicate-event"
    duplicate_events.append(duplicate)
    assert "DUPLICATE_SEQ" in _gap_types(detect_gaps(run_id, duplicate_events))

    orphan_events = deepcopy(events)
    orphan_events[1]["parent_event_id"] = "missing-parent"
    assert "ORPHAN_PARENT" in _gap_types(detect_gaps(run_id, orphan_events))

    source_events = deepcopy(events)
    source_events[0]["source_type"] = "agent_self_report"
    assert "SOURCE_TYPE_ANOMALY" in _gap_types(detect_gaps(run_id, source_events))

    correlation_events = deepcopy(events)
    correlation_events[0]["correlation_id"] = "different-correlation"
    assert "CORRELATION_MISMATCH" in _gap_types(
        detect_gaps(run_id, correlation_events)
    )

    timestamp_events = deepcopy(events)
    timestamp_events[1]["timestamp_utc"], timestamp_events[2]["timestamp_utc"] = (
        timestamp_events[2]["timestamp_utc"],
        timestamp_events[1]["timestamp_utc"],
    )
    assert "TIMESTAMP_ANOMALY" in _gap_types(
        detect_gaps(run_id, timestamp_events)
    )

    integrity_events = [
        {
            "event_id": events[3]["event_id"],
            "seq_no": events[3]["seq_no"],
        }
    ]
    integrity_result = {
        "broken_chain_records": integrity_events,
        "hash_mismatch_records": [],
        "invalid_signature_records": [],
    }
    integrity_gaps = detect_gaps(
        run_id,
        events,
        {"integrity_result": integrity_result},
    )
    assert "INTEGRITY_FAILURE" in _gap_types(integrity_gaps)


def test_attribution_grades_include_evidence_and_disclaimer(
    tmp_path: Path,
) -> None:
    events = _phase1_events(tmp_path)
    run_id = "phase4-test-run"
    gaps = detect_gaps(run_id, events)

    result = assess_attribution(run_id, events, gaps)
    tool_assessment = next(
        assessment
        for assessment in result["assessments"]
        if assessment["actor"] == "tool_executor"
        and assessment["claimed_action"] == "call_tool"
    )
    assert tool_assessment["grade"] == CORROBORATED
    assert tool_assessment["source_event_ids"]
    assert tool_assessment["corroborating_event_ids"]

    planner_contribution = next(
        item
        for item in result["provenance_contribution"]
        if item["actor"] == "planner"
    )
    assert planner_contribution["grade"] == INFERRED
    assert planner_contribution["source_event_ids"]

    assert result["disclaimer"] == (
        "Technical grades do not establish legal responsibility or intent."
    )
    assert all(
        assessment["source_event_ids"]
        for assessment in result["assessments"]
    )


def test_denied_permission_followed_by_success_is_contradicted(
    tmp_path: Path,
) -> None:
    events = _phase1_events(tmp_path)
    permission_event = next(
        event for event in events if event["action"] == "check_permission"
    )
    permission_event["permission"] = "denied"

    result = assess_attribution(
        "phase4-test-run",
        events,
        detect_gaps("phase4-test-run", events),
    )
    tool_assessment = next(
        assessment
        for assessment in result["assessments"]
        if assessment["actor"] == "tool_executor"
        and assessment["claimed_action"] == "call_tool"
    )
    assert tool_assessment["grade"] == CONTRADICTED
    assert set(tool_assessment["source_event_ids"]) == {
        permission_event["event_id"],
        next(event["event_id"] for event in events if event["action"] == "call_tool"),
    }
