"""Metrics comparing Phase 1 through 4 outputs with scenario ground truth."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any, Callable

import networkx as nx

from src.analysis.attribution_engine import (
    CONTRADICTED,
    CORROBORATED,
    INFERRED,
    OBSERVED,
    UNRESOLVED,
)


GRADE_PRIORITY = (
    CONTRADICTED,
    UNRESOLVED,
    CORROBORATED,
    OBSERVED,
    INFERRED,
)


def compute_completeness(
    events: list[dict[str, Any]],
    ground_truth: dict[str, Any],
) -> float:
    """Measure the fraction of expected event IDs present in the capture."""
    expected_ids = set(ground_truth.get("expected_event_ids", []))
    if not expected_ids:
        expected_count = ground_truth.get("expected_event_count", 0)
        if not expected_count:
            return 1.0 if not events else 0.0
        return min(len(events) / expected_count, 1.0)
    actual_ids = {event["event_id"] for event in events}
    return len(expected_ids & actual_ids) / len(expected_ids)


def _parse_timestamp(timestamp: str) -> datetime:
    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def compute_order_accuracy(
    events: list[dict[str, Any]],
    ground_truth: dict[str, Any],
) -> float:
    """Measure pairwise timestamp order agreement with the expected sequence."""
    expected_order = ground_truth.get("expected_order")
    if expected_order is None:
        expected_order = [
            event["event_id"]
            for event in sorted(
                events,
                key=lambda event: (event["seq_no"], event["event_id"]),
            )
        ]
    actual_by_id = {event["event_id"]: event for event in events}
    expected_present = [
        event_id for event_id in expected_order if event_id in actual_by_id
    ]
    actual_order = [
        event["event_id"]
        for event in sorted(
            events,
            key=lambda event: (
                _parse_timestamp(event["timestamp_utc"]),
                event["seq_no"],
                event["event_id"],
            ),
        )
        if event["event_id"] in set(expected_present)
    ]
    expected_positions = {
        event_id: position for position, event_id in enumerate(expected_present)
    }
    pair_count = len(actual_order) * (len(actual_order) - 1) // 2
    if pair_count == 0:
        return 1.0

    concordant_pairs = 0
    for first_index, first_id in enumerate(actual_order):
        for second_id in actual_order[first_index + 1 :]:
            if expected_positions[first_id] < expected_positions[second_id]:
                concordant_pairs += 1
    return concordant_pairs / pair_count


def _integrity_failure_count(verifier_result: object) -> int:
    fields = (
        "broken_chain_records",
        "hash_mismatch_records",
        "invalid_signature_records",
    )
    total = 0
    for field in fields:
        values = (
            verifier_result.get(field, [])
            if isinstance(verifier_result, dict)
            else getattr(verifier_result, field, [])
        )
        total += len(values) if isinstance(values, (list, tuple, set)) else int(bool(values))
    return total


def compute_integrity_detection(
    verifier_result: object,
    ground_truth: dict[str, Any],
) -> float:
    """Score correct injected-tamper detection or clean-run classification."""
    failures = _integrity_failure_count(verifier_result)
    detected = failures > 0
    expected_detection = bool(ground_truth.get("injected_tamper", False))
    return 1.0 if detected == expected_detection else 0.0


def compute_gap_recall(
    gap_report: dict[str, Any],
    ground_truth: dict[str, Any],
) -> float:
    """Measure expected gap findings recovered by the gap detector."""
    expected_gaps = ground_truth.get("expected_gaps", [])
    actual_gaps = gap_report.get("gaps", [])
    if not expected_gaps:
        return 1.0 if not actual_gaps else 0.0

    remaining_actual = list(actual_gaps)
    matches = 0
    for expected in expected_gaps:
        for index, actual in enumerate(remaining_actual):
            if actual.get("gap_type") != expected.get("gap_type"):
                continue
            if "event_id" in expected:
                matches_expected_record = (
                    actual.get("event_id") == expected["event_id"]
                    or expected["event_id"] in actual.get("affected_event_ids", [])
                )
            elif "seq_no" in expected:
                matches_expected_record = actual.get("seq_no") == expected["seq_no"]
            else:
                matches_expected_record = True
            if matches_expected_record:
                matches += 1
                remaining_actual.pop(index)
                break
    return matches / len(expected_gaps)


def compute_provenance_precision_recall(
    graph: nx.DiGraph,
    ground_truth: dict[str, Any],
) -> dict[str, float]:
    """Compare all and causal directed edge triples with scenario ground truth."""

    def normalized_edges(
        edges: Any,
    ) -> set[tuple[str, str, str]]:
        return {
            (str(source), str(target), str(edge_type))
            for source, target, edge_type in edges
        }

    actual_full_edges = normalized_edges(
        (
            source,
            target,
            attributes["edge_type"],
        )
        for source, target, attributes in graph.edges(data=True)
    )
    expected_full_edges = normalized_edges(
        ground_truth.get("expected_edges", [])
    )

    causal_types = {"wasInformedBy", "informed", "withPermission", "produced"}

    def is_causal_edge(edge: tuple[str, str, str]) -> bool:
        source, target, edge_type = edge
        if edge_type not in causal_types:
            return False
        if edge_type == "wasInformedBy":
            return source.startswith("activity:") and target.startswith("activity:")
        if edge_type == "informed":
            return source.startswith("agent:") and target.startswith("agent:")
        if edge_type == "withPermission":
            return source.startswith("entity:") and target.startswith("entity:perm:")
        return source.startswith("activity:") and target.startswith("entity:output:")

    actual_causal_edges = {
        edge for edge in actual_full_edges if is_causal_edge(edge)
    }
    expected_causal_edges = normalized_edges(
        ground_truth.get("expected_causal_edges", [])
    )

    def precision_recall(
        actual_edges: set[tuple[str, str, str]],
        expected_edges: set[tuple[str, str, str]],
    ) -> tuple[float, float]:
        true_positives = len(actual_edges & expected_edges)
        precision = (
            true_positives / len(actual_edges)
            if actual_edges
            else (1.0 if not expected_edges else 0.0)
        )
        recall = (
            true_positives / len(expected_edges)
            if expected_edges
            else (1.0 if not actual_edges else 0.0)
        )
        return precision, recall

    full_precision, full_recall = precision_recall(
        actual_full_edges,
        expected_full_edges,
    )
    causal_precision, causal_recall = precision_recall(
        actual_causal_edges,
        expected_causal_edges,
    )
    return {
        "precision": full_precision,
        "recall": full_recall,
        "causal_precision": causal_precision,
        "causal_recall": causal_recall,
    }


def _actual_actor_grades(attributions: dict[str, Any]) -> dict[str, str]:
    assessments_by_actor: dict[str, list[str]] = {}
    for assessment in attributions.get("assessments", []):
        assessments_by_actor.setdefault(assessment["actor"], []).append(
            assessment["grade"]
        )
    contribution_grades = {
        item["actor"]: item["grade"]
        for item in attributions.get("provenance_contribution", [])
    }
    actor_grades: dict[str, str] = {}
    for actor, grades in assessments_by_actor.items():
        for overriding_grade in (CONTRADICTED, UNRESOLVED):
            if overriding_grade in grades:
                actor_grades[actor] = overriding_grade
                break
        else:
            if actor in contribution_grades:
                actor_grades[actor] = contribution_grades[actor]
            else:
                actor_grades[actor] = next(
                    grade for grade in GRADE_PRIORITY if grade in grades
                )
    return actor_grades


def compute_attribution_consistency(
    attributions: dict[str, Any],
    ground_truth: dict[str, Any],
) -> dict[str, float]:
    """Calculate actor-grade agreement and Cohen's kappa."""
    expected_grades = ground_truth.get("expected_grades", {})
    actual_grades = _actual_actor_grades(attributions)
    actors = sorted(expected_grades)
    if not actors:
        return {"agreement": 1.0, "kappa": 1.0}

    actual_labels = [
        actual_grades.get(actor, UNRESOLVED) for actor in actors
    ]
    expected_labels = [expected_grades[actor] for actor in actors]
    agreement = sum(
        actual == expected
        for actual, expected in zip(actual_labels, expected_labels)
    ) / len(actors)

    labels = set(actual_labels) | set(expected_labels)
    actual_counts = {
        label: actual_labels.count(label) / len(actors) for label in labels
    }
    expected_counts = {
        label: expected_labels.count(label) / len(actors) for label in labels
    }
    expected_agreement = sum(
        actual_counts[label] * expected_counts[label] for label in labels
    )
    if expected_agreement == 1.0:
        kappa = 1.0 if agreement == 1.0 else 0.0
    else:
        kappa = (agreement - expected_agreement) / (1.0 - expected_agreement)
    return {"agreement": agreement, "kappa": kappa}


def compute_overhead(
    func: Callable[..., Any],
    *args: Any,
) -> dict[str, float | int]:
    """Measure callable latency and serialized output size."""
    started_at = time.perf_counter()
    result = func(*args)
    latency_ms = (time.perf_counter() - started_at) * 1000
    if isinstance(result, bytes):
        output_bytes = result
    elif isinstance(result, str):
        output_bytes = result.encode("utf-8")
    else:
        output_bytes = json.dumps(
            result,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
    return {
        "latency_ms": latency_ms,
        "storage_bytes": len(output_bytes),
    }
