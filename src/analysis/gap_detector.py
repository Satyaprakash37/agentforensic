"""Detect missing or inconsistent evidence within one workflow run."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


SEVERITIES = ("INFO", "WARNING", "CRITICAL")
DEFAULT_READINESS_PROFILE = {
    "expected_seq_start": 1,
    "expected_source_type": "independent_boundary_witness",
    "expected_correlation_single": True,
}
INTEGRITY_FAILURE_FIELDS = (
    "broken_chain_records",
    "hash_mismatch_records",
    "invalid_signature_records",
)


def _event_order(event: dict[str, Any]) -> tuple[int, str]:
    return event["seq_no"], str(event.get("event_id", ""))


def _parse_timestamp(timestamp: str) -> datetime:
    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _integrity_failures(integrity_result: object) -> list[tuple[str, Any]]:
    failures: list[tuple[str, Any]] = []
    for field in INTEGRITY_FAILURE_FIELDS:
        records = (
            integrity_result.get(field, [])
            if isinstance(integrity_result, dict)
            else getattr(integrity_result, field, [])
        )
        if isinstance(records, list):
            failures.extend((field, record) for record in records)
        elif records:
            failures.append((field, records))
    return failures


def detect_gaps(
    run_id: str,
    events: list[dict[str, Any]],
    readiness_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return deterministic gap findings for events belonging to one run."""
    profile = {**DEFAULT_READINESS_PROFILE, **(readiness_profile or {})}
    for event in events:
        if event.get("run_id") != run_id:
            raise ValueError(
                f"Event {event.get('event_id')!r} does not belong to run {run_id!r}"
            )

    gaps: list[dict[str, Any]] = []

    def add_gap(
        gap_type: str,
        severity: str,
        detail: str,
        affected_event_ids: list[str],
        *,
        seq_no: int | None = None,
        event_id: str | None = None,
    ) -> None:
        gap: dict[str, Any] = {
            "gap_type": gap_type,
            "severity": severity,
            "detail": detail,
            "affected_event_ids": sorted(set(affected_event_ids)),
        }
        if seq_no is not None:
            gap["seq_no"] = seq_no
        else:
            gap["event_id"] = event_id
        gaps.append(gap)

    events_by_seq: dict[int, list[dict[str, Any]]] = {}
    for event in events:
        events_by_seq.setdefault(event["seq_no"], []).append(event)
    sorted_seq_numbers = sorted(events_by_seq)

    expected_seq_no = profile["expected_seq_start"]
    for seq_no in sorted_seq_numbers:
        if seq_no > expected_seq_no:
            for missing_seq_no in range(expected_seq_no, seq_no):
                preceding = [
                    item["event_id"]
                    for previous_seq in sorted_seq_numbers
                    if previous_seq < missing_seq_no
                    for item in events_by_seq[previous_seq]
                ]
                following = [
                    item["event_id"]
                    for next_seq in sorted_seq_numbers
                    if next_seq > missing_seq_no
                    for item in events_by_seq[next_seq]
                ]
                affected = (
                    [preceding[-1]] if preceding else []
                ) + ([following[0]] if following else [])
                add_gap(
                    "MISSING_SEQ",
                    "CRITICAL",
                    f"Expected seq_no {missing_seq_no} in the continuous run sequence.",
                    affected,
                    seq_no=missing_seq_no,
                )
        duplicates = events_by_seq[seq_no]
        if len(duplicates) > 1:
            duplicate_ids = [event["event_id"] for event in duplicates]
            add_gap(
                "DUPLICATE_SEQ",
                "CRITICAL",
                f"seq_no {seq_no} occurs {len(duplicates)} times.",
                duplicate_ids,
                seq_no=seq_no,
            )
        expected_seq_no = max(expected_seq_no, seq_no + 1)

    events_by_id = {event["event_id"]: event for event in events}
    for event in sorted(events, key=_event_order):
        parent_event_id = event.get("parent_event_id")
        if parent_event_id is not None and parent_event_id not in events_by_id:
            add_gap(
                "ORPHAN_PARENT",
                "WARNING",
                f"parent_event_id {parent_event_id!r} is not present in this run.",
                [event["event_id"]],
                event_id=event["event_id"],
            )

        if event.get("source_type") != profile["expected_source_type"]:
            add_gap(
                "SOURCE_TYPE_ANOMALY",
                "CRITICAL",
                "Event source_type does not match the readiness profile.",
                [event["event_id"]],
                event_id=event["event_id"],
            )

    if profile["expected_correlation_single"]:
        correlation_ids = {event.get("correlation_id") for event in events}
        if len(correlation_ids) > 1:
            ordered_ids = [
                event["event_id"] for event in sorted(events, key=_event_order)
            ]
            first_event_id = ordered_ids[0] if ordered_ids else None
            add_gap(
                "CORRELATION_MISMATCH",
                "WARNING",
                "Run contains more than one correlation_id.",
                ordered_ids,
                event_id=first_event_id,
            )

    ordered_by_seq = sorted(events, key=_event_order)
    parsed_times = {
        event["event_id"]: _parse_timestamp(event["timestamp_utc"])
        for event in events
    }
    for previous, current in zip(ordered_by_seq, ordered_by_seq[1:]):
        if parsed_times[current["event_id"]] < parsed_times[previous["event_id"]]:
            add_gap(
                "TIMESTAMP_ANOMALY",
                "WARNING",
                "Timestamp order conflicts with seq_no order.",
                [previous["event_id"], current["event_id"]],
                event_id=current["event_id"],
            )

    if "integrity_result" in profile:
        events_by_id_and_seq = {
            event["event_id"]: event for event in events
        }
        for field, record in _integrity_failures(profile["integrity_result"]):
            if isinstance(record, dict):
                failed_run_id = record.get("run_id")
                if failed_run_id is not None and failed_run_id != run_id:
                    continue
                failed_event_id = record.get("event_id")
                failed_seq_no = record.get("seq_no")
            else:
                failed_event_id = None
                failed_seq_no = None

            affected_event_ids: list[str] = []
            if isinstance(failed_event_id, str):
                if failed_event_id in events_by_id_and_seq:
                    affected_event_ids.append(failed_event_id)
            elif isinstance(failed_seq_no, int):
                affected_event_ids.extend(
                    event["event_id"]
                    for event in events
                    if event["seq_no"] == failed_seq_no
                )
            detail_id = (
                f"event_id {failed_event_id}"
                if failed_event_id is not None
                else f"seq_no {failed_seq_no}"
            )
            add_gap(
                "INTEGRITY_FAILURE",
                "CRITICAL",
                f"{field} reported a failed record ({detail_id}).",
                affected_event_ids,
                seq_no=failed_seq_no if isinstance(failed_seq_no, int) else None,
                event_id=(
                    failed_event_id
                    if isinstance(failed_event_id, str)
                    else None
                ),
            )

    gaps.sort(
        key=lambda gap: (
            gap["gap_type"],
            gap.get("seq_no", -1),
            gap.get("event_id") or "",
            gap["detail"],
        )
    )
    summary_by_type: dict[str, int] = {}
    for gap in gaps:
        summary_by_type[gap["gap_type"]] = (
            summary_by_type.get(gap["gap_type"], 0) + 1
        )
    summary_by_severity = {
        severity: sum(gap["severity"] == severity for gap in gaps)
        for severity in SEVERITIES
    }
    return {
        "run_id": run_id,
        "event_count": len(events),
        "gap_count": len(gaps),
        "gaps": gaps,
        "summary_by_type": dict(sorted(summary_by_type.items())),
        "summary_by_severity": summary_by_severity,
    }
