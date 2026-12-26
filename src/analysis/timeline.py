"""Project validated events into a chronological timeline."""

from __future__ import annotations

from typing import Any


TIMELINE_FIELDS = (
    "seq_no",
    "timestamp_utc",
    "event_id",
    "source_boundary",
    "actor",
    "action",
    "target",
    "permission",
    "parent_event_id",
    "source_type",
)


def build_timeline(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the requested event fields sorted by time and sequence."""
    ordered_events = sorted(
        events,
        key=lambda event: (event["timestamp_utc"], event["seq_no"]),
    )
    return [
        {field: event[field] for field in TIMELINE_FIELDS}
        for event in ordered_events
    ]
