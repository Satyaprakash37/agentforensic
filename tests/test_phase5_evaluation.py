"""Tests for controlled Phase 5 scenarios and computed metrics."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.analysis.attribution_engine import CONTRADICTED, INFERRED
from src.evaluation.runner import run_all_scenarios
from src.evaluation.scenarios import (
    S1_normal_workflow,
    S2_unauthorized_tool_call,
    S3_missing_event,
    S4_tampered_record,
    S5_reordered_timestamps,
    S6_attribution_laundering,
)


REQUIRED_AGGREGATE_KEYS = {
    "mean_completeness",
    "mean_order_accuracy",
    "integrity_detection_rate",
    "gap_recall",
    "mean_provenance_precision",
    "mean_provenance_recall",
    "mean_causal_provenance_precision",
    "mean_causal_provenance_recall",
    "mean_agreement",
    "mean_kappa",
    "mean_latency_ms",
    "mean_storage_bytes",
}


def _scenario_result(results: dict[str, Any], name: str) -> dict[str, Any]:
    return results["per_scenario"][name]


def test_controlled_scenarios_and_metrics_are_written(tmp_path: Path) -> None:
    output_dir = tmp_path / "evidence"
    results = run_all_scenarios(
        output_dir=output_dir,
        work_dir=tmp_path / "work",
    )

    normal = _scenario_result(results, "S1_normal_workflow")
    assert normal["metrics"]["completeness"] == 1.0
    assert normal["metrics"]["order_accuracy"] == 1.0
    assert normal["actual"]["gap_report"]["summary_by_severity"]["CRITICAL"] == 0

    unauthorized = _scenario_result(results, "S2_unauthorized_tool_call")
    assert any(
        assessment["actor"] == "tool_executor"
        and assessment["claimed_action"] == "call_tool"
        and assessment["grade"] == CONTRADICTED
        for assessment in unauthorized["actual"]["attributions"]["assessments"]
    )

    missing = _scenario_result(results, "S3_missing_event")
    assert any(
        gap["gap_type"] == "MISSING_SEQ" and gap.get("seq_no") == 3
        for gap in missing["actual"]["gap_report"]["gaps"]
    )

    tampered = _scenario_result(results, "S4_tampered_record")
    assert tampered["metrics"]["integrity_detection"] == 1.0
    assert tampered["actual"]["integrity_failure_count"] > 0

    reordered = _scenario_result(results, "S5_reordered_timestamps")
    assert any(
        gap["gap_type"] == "TIMESTAMP_ANOMALY"
        for gap in reordered["actual"]["gap_report"]["gaps"]
    )

    laundering = _scenario_result(results, "S6_attribution_laundering")
    contributions = laundering["actual"]["attributions"]["provenance_contribution"]
    assert sum(
        item["grade"] in (INFERRED, "CORROBORATED")
        for item in contributions
    ) > 1
    assert len({item["actor"] for item in contributions}) == 4
    assert "single_cause" not in laundering["actual"]["attributions"]

    for scenario_name in (
        "S1_normal_workflow",
        "S2_unauthorized_tool_call",
        "S4_tampered_record",
        "S5_reordered_timestamps",
        "S6_attribution_laundering",
    ):
        scenario = _scenario_result(results, scenario_name)
        assert scenario["metrics"]["provenance_precision"] >= 0.9
        assert scenario["metrics"]["causal_provenance_precision"] == 1.0
        assert scenario["metrics"]["causal_provenance_recall"] == 1.0
        assert len(scenario["ground_truth"]["expected_edges"]) > 3
        assert scenario["ground_truth"]["expected_causal_edges"]

    assert set(results["aggregate"]) == REQUIRED_AGGREGATE_KEYS
    results_path = output_dir / "evaluation_results.json"
    summary_path = output_dir / "evaluation_summary.md"
    assert results_path.is_file()
    assert summary_path.is_file()
    serialized = json.loads(results_path.read_text(encoding="utf-8"))
    assert set(serialized) == {"per_scenario", "aggregate"}
    assert set(serialized["per_scenario"]) == {
        "S1_normal_workflow",
        "S2_unauthorized_tool_call",
        "S3_missing_event",
        "S4_tampered_record",
        "S5_reordered_timestamps",
        "S6_attribution_laundering",
    }
    assert set(serialized["aggregate"]) == REQUIRED_AGGREGATE_KEYS


def test_scenario_factories_return_required_ground_truth_fields() -> None:
    scenario_factories = (
        S1_normal_workflow,
        S2_unauthorized_tool_call,
        S3_missing_event,
        S4_tampered_record,
        S5_reordered_timestamps,
        S6_attribution_laundering,
    )
    required_ground_truth = {
        "expected_gaps",
        "expected_grades",
        "expected_edges",
        "expected_causal_edges",
        "injected_tamper",
        "expected_completeness",
        "expected_order_accuracy",
    }
    for scenario_factory in scenario_factories:
        events, ground_truth = scenario_factory()
        assert events
        assert required_ground_truth.issubset(ground_truth)
        assert all(len(edge) == 3 for edge in ground_truth["expected_edges"])
        assert set(ground_truth["expected_causal_edges"]).issubset(
            set(ground_truth["expected_edges"])
        )
        assert all(
            {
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
            }.issubset(event)
            for event in events
        )
