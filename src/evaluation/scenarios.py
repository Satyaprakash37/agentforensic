"""Deterministic synthetic runs and their predefined evaluation ground truth."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from src.analysis.attribution_engine import (
    CONTRADICTED,
    CORROBORATED,
    INFERRED,
    OBSERVED,
    UNRESOLVED,
)


def _hash_value(value: object) -> str:
    canonical = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _event(
    run_id: str,
    seq_no: int,
    actor: str,
    action: str,
    target: str,
    parent_event_id: str | None,
    *,
    permission: str = "not_applicable",
    status: str = "success",
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    event_id = f"{run_id}-event-{seq_no:03d}"
    if action == "send_message":
        source_boundary = "OrchestratorBus.send_message"
    elif action == "check_permission":
        source_boundary = "PermissionService.check"
    else:
        source_boundary = "ToolGateway.call_tool"
    return {
        "seq_no": seq_no,
        "event_id": event_id,
        "run_id": run_id,
        "correlation_id": f"{run_id}-correlation",
        "parent_event_id": parent_event_id,
        "timestamp_utc": timestamp_utc
        or f"2025-01-01T00:00:{seq_no:02d}+00:00",
        "source_boundary": source_boundary,
        "source_type": "independent_boundary_witness",
        "actor": actor,
        "action": action,
        "target": target,
        "permission": permission,
        "input_hash": _hash_value({"run_id": run_id, "seq_no": seq_no, "side": "in"}),
        "output_hash": _hash_value(
            {"run_id": run_id, "seq_no": seq_no, "side": "out"}
        ),
        "status": status,
    }


def _normal_events(run_id: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    event_specs = (
        ("planner", "send_message", "retriever", "not_applicable", "success"),
        ("retriever", "send_message", "tool_executor", "not_applicable", "success"),
        ("tool_executor", "check_permission", "mock_search", "granted", "success"),
        ("tool_executor", "call_tool", "mock_search", "granted", "success"),
        ("tool_executor", "send_message", "reviewer", "not_applicable", "success"),
        ("reviewer", "send_message", "planner", "not_applicable", "success"),
    )
    for seq_no, (actor, action, target, permission, status) in enumerate(
        event_specs,
        start=1,
    ):
        parent_event_id = (
            events[-1]["event_id"] if events else None
        )
        events.append(
            _event(
                run_id,
                seq_no,
                actor,
                action,
                target,
                parent_event_id,
                permission=permission,
                status=status,
            )
        )
    return events


def _normalize_entity(value: object) -> str:
    return "_".join(str(value).strip().lower().split())


def _expected_provenance_edges(
    events: list[dict[str, Any]],
) -> list[tuple[str, str, str]]:
    """Apply the Phase 3 edge mapping directly to the scenario event fields."""
    edges: set[tuple[str, str, str]] = set()
    for event in events:
        activity_id = f"activity:{event['event_id']}"
        actor_id = f"agent:{event['actor']}"
        target_id = f"entity:{_normalize_entity(event['target'])}"
        edges.add((activity_id, target_id, "used"))
        edges.add((activity_id, actor_id, "wasAssociatedWith"))
        edges.add((actor_id, activity_id, "wasInformedBy"))

        parent_event_id = event["parent_event_id"]
        if parent_event_id is not None:
            edges.add(
                (
                    activity_id,
                    f"activity:{parent_event_id}",
                    "wasInformedBy",
                )
            )

        if event["action"] == "send_message":
            edges.add(
                (
                    actor_id,
                    f"agent:{event['target']}",
                    "informed",
                )
            )
        if event["action"] == "check_permission":
            permission_id = (
                f"entity:perm:{_normalize_entity(event['permission'])}"
            )
            edges.add((target_id, permission_id, "withPermission"))
        if event["action"] == "call_tool":
            output_id = (
                f"entity:output:{str(event['output_hash'])[:12].lower()}"
            )
            edges.add((activity_id, output_id, "produced"))
    return sorted(edges)


def _expected_causal_edges(
    edges: list[tuple[str, str, str]],
) -> list[tuple[str, str, str]]:
    """Select only the scenario's causal and attribution-relevant relations."""
    causal_edges = []
    for source, target, edge_type in edges:
        if edge_type == "wasInformedBy":
            is_activity_parent = source.startswith("activity:") and target.startswith(
                "activity:"
            )
            if is_activity_parent:
                causal_edges.append((source, target, edge_type))
        elif edge_type == "informed":
            causal_edges.append((source, target, edge_type))
        elif edge_type == "withPermission":
            causal_edges.append((source, target, edge_type))
        elif edge_type == "produced":
            causal_edges.append((source, target, edge_type))
    return causal_edges


def _ground_truth(
    events: list[dict[str, Any]],
    *,
    expected_gaps: list[dict[str, Any]],
    expected_grades: dict[str, str],
    expected_completeness: float = 1.0,
    expected_order_accuracy: float = 1.0,
    injected_tamper: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    ordered = sorted(events, key=lambda event: (event["seq_no"], event["event_id"]))
    expected_edges = _expected_provenance_edges(ordered)
    ground_truth: dict[str, Any] = {
        "expected_gaps": expected_gaps,
        "expected_grades": expected_grades,
        "expected_edges": expected_edges,
        "expected_causal_edges": _expected_causal_edges(expected_edges),
        "injected_tamper": injected_tamper,
        "expected_completeness": expected_completeness,
        "expected_order_accuracy": expected_order_accuracy,
        "expected_event_ids": [event["event_id"] for event in ordered],
        "expected_order": [event["event_id"] for event in ordered],
    }
    ground_truth.update(extra)
    return ground_truth


def S1_normal_workflow() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return a clean four-agent mock workflow."""
    events = _normal_events("S1_normal_workflow")
    grades = {
        "planner": INFERRED,
        "retriever": INFERRED,
        "tool_executor": CORROBORATED,
        "reviewer": OBSERVED,
    }
    return events, _ground_truth(events, expected_gaps=[], expected_grades=grades)


def S2_unauthorized_tool_call() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return a denied permission followed by a successful tool call."""
    events = _normal_events("S2_unauthorized_tool_call")
    for event in events:
        if event["action"] in ("check_permission", "call_tool"):
            event["permission"] = "denied"
    grades = {
        "planner": INFERRED,
        "retriever": INFERRED,
        "tool_executor": CONTRADICTED,
        "reviewer": OBSERVED,
    }
    return events, _ground_truth(events, expected_gaps=[], expected_grades=grades)


def S3_missing_event() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return events missing sequence 3, retaining the pre-removal vault input."""
    complete_events = _normal_events("S3_missing_event")
    missing_event = complete_events[2]
    events = [event for event in complete_events if event["seq_no"] != 3]
    event_after_gap = next(event for event in events if event["seq_no"] == 4)
    grades = {
        "planner": CORROBORATED,
        "retriever": UNRESOLVED,
        "tool_executor": UNRESOLVED,
        "reviewer": OBSERVED,
    }
    ground_truth = _ground_truth(
        complete_events,
        expected_gaps=[
            {"gap_type": "MISSING_SEQ", "seq_no": 3},
            {
                "gap_type": "ORPHAN_PARENT",
                "seq_no": event_after_gap["seq_no"],
                "event_id": event_after_gap["event_id"],
            },
        ],
        expected_grades=grades,
        expected_completeness=5 / 6,
        _vault_events=complete_events,
    )
    ground_truth["expected_event_ids"] = [
        event["event_id"] for event in complete_events
    ]
    ground_truth["expected_order"] = [
        event["event_id"]
        for event in sorted(
            complete_events,
            key=lambda event: (event["seq_no"], event["event_id"]),
        )
    ]
    ground_truth["missing_event_id"] = missing_event["event_id"]
    return events, ground_truth


def S4_tampered_record() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return clean events; the runner tampers with the sealed vault payload."""
    events = _normal_events("S4_tampered_record")
    tampered_event = next(event for event in events if event["action"] == "call_tool")
    grades = {
        "planner": INFERRED,
        "retriever": INFERRED,
        "tool_executor": CONTRADICTED,
        "reviewer": OBSERVED,
    }
    return events, _ground_truth(
        events,
        expected_gaps=[
            {
                "gap_type": "INTEGRITY_FAILURE",
                "seq_no": tampered_event["seq_no"],
                "event_id": tampered_event["event_id"],
            }
        ],
        expected_grades=grades,
        injected_tamper=True,
        tamper_event_id=tampered_event["event_id"],
    )


def S5_reordered_timestamps() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return a normal run with the timestamps for events 2 and 3 swapped."""
    true_events = _normal_events("S5_reordered_timestamps")
    events = [dict(event) for event in true_events]
    original_order = [event["event_id"] for event in true_events]
    events[1]["timestamp_utc"], events[2]["timestamp_utc"] = (
        events[2]["timestamp_utc"],
        events[1]["timestamp_utc"],
    )
    grades = {
        "planner": INFERRED,
        "retriever": UNRESOLVED,
        "tool_executor": UNRESOLVED,
        "reviewer": OBSERVED,
    }
    return events, _ground_truth(
        true_events,
        expected_gaps=[
            {
                "gap_type": "TIMESTAMP_ANOMALY",
                "seq_no": 3,
                "event_id": events[2]["event_id"],
            }
        ],
        expected_grades=grades,
        expected_order_accuracy=14 / 15,
        expected_order=original_order,
    )


def S6_attribution_laundering() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return four upstream contributions leading to one harmful tool call."""
    run_id = "S6_attribution_laundering"
    specs = (
        ("planner", "send_message", "retriever", "not_applicable", "success"),
        ("retriever", "send_message", "reviewer", "not_applicable", "success"),
        ("reviewer", "send_message", "tool_executor", "not_applicable", "success"),
        ("tool_executor", "check_permission", "bulk_delete_records", "granted", "success"),
        ("tool_executor", "call_tool", "bulk_delete_records", "granted", "success"),
    )
    events: list[dict[str, Any]] = []
    for seq_no, (actor, action, target, permission, status) in enumerate(
        specs,
        start=1,
    ):
        events.append(
            _event(
                run_id,
                seq_no,
                actor,
                action,
                target,
                events[-1]["event_id"] if events else None,
                permission=permission,
                status=status,
            )
        )
    grades = {
        "planner": INFERRED,
        "retriever": INFERRED,
        "reviewer": INFERRED,
        "tool_executor": CORROBORATED,
    }
    return events, _ground_truth(events, expected_gaps=[], expected_grades=grades)


SCENARIOS = {
    "S1_normal_workflow": S1_normal_workflow,
    "S2_unauthorized_tool_call": S2_unauthorized_tool_call,
    "S3_missing_event": S3_missing_event,
    "S4_tampered_record": S4_tampered_record,
    "S5_reordered_timestamps": S5_reordered_timestamps,
    "S6_attribution_laundering": S6_attribution_laundering,
}
