"""Run all deterministic scenarios through the Phase 2 to Phase 4 pipeline."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path
from statistics import fmean
from typing import Any

from src.analysis.attribution_engine import assess_attribution
from src.analysis.gap_detector import SEVERITIES, detect_gaps
from src.analysis.provenance_graph import build_provenance_graph
from src.analysis.timeline import build_timeline
from src.evaluation.metrics import (
    compute_attribution_consistency,
    compute_completeness,
    compute_gap_recall,
    compute_integrity_detection,
    compute_order_accuracy,
    compute_overhead,
    compute_provenance_precision_recall,
)
from src.evaluation.scenarios import SCENARIOS
from src.evidence.integrity_verifier import IntegrityResult, verify_vault
from src.evidence.vault import ingest_events


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE_DIR = PROJECT_ROOT / "evidence"
SCENARIO_METRIC_KEYS = (
    "completeness",
    "order_accuracy",
    "integrity_detection",
    "gap_recall",
    "provenance_precision",
    "provenance_recall",
    "causal_provenance_precision",
    "causal_provenance_recall",
    "agreement",
    "kappa",
    "latency_ms",
    "storage_bytes",
)


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )


def _write_jsonl(path: Path, events: list[dict[str, Any]]) -> None:
    path.write_text(
        "".join(
            json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n"
            for event in events
        ),
        encoding="utf-8",
    )


def _tamper_stored_event(
    database_path: Path,
    event_id: str,
) -> None:
    """Alter only the stored JSON payload to exercise Phase 2 verification."""
    connection = sqlite3.connect(database_path)
    try:
        row = connection.execute(
            "SELECT event_json FROM evidence_vault WHERE event_id = ?",
            (event_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Vault does not contain event_id={event_id}")
        stored_event = json.loads(row[0])
        stored_event["action"] = "tampered_payload"
        connection.execute(
            "UPDATE evidence_vault SET event_json = ? WHERE event_id = ?",
            (
                json.dumps(
                    stored_event,
                    sort_keys=True,
                    separators=(",", ":"),
                    default=str,
                ),
                event_id,
            ),
        )
        connection.commit()
    finally:
        connection.close()


def _analysis_output(
    run_id: str,
    events: list[dict[str, Any]],
    integrity_result: IntegrityResult,
) -> dict[str, Any]:
    graph = build_provenance_graph(run_id, events)
    timeline = build_timeline(events)
    gaps = detect_gaps(
        run_id,
        events,
        {"integrity_result": integrity_result},
    )
    attributions = assess_attribution(run_id, events, gaps)
    return {
        "nodes": [
            {"node_id": node_id, **attributes}
            for node_id, attributes in sorted(graph.nodes(data=True))
        ],
        "edges": [
            {"source": source, "target": target, **attributes}
            for source, target, attributes in sorted(
                graph.edges(data=True),
                key=lambda edge: (edge[0], edge[1]),
            )
        ],
        "timeline": timeline,
        "gaps": gaps,
        "attributions": attributions,
    }


def _scenario_result(
    scenario_name: str,
    events: list[dict[str, Any]],
    ground_truth: dict[str, Any],
    work_dir: Path,
) -> dict[str, Any]:
    if not events:
        raise ValueError(f"Scenario {scenario_name} has no events")
    run_id = events[0]["run_id"]
    scenario_dir = work_dir / scenario_name
    scenario_dir.mkdir(parents=True, exist_ok=True)

    vault_events = ground_truth.get("_vault_events", events)
    raw_path = scenario_dir / "vault_input.jsonl"
    database_path = scenario_dir / "vault.db"
    keys_dir = scenario_dir / "keys"
    _write_jsonl(raw_path, vault_events)
    ingest_events(raw_path, database_path, keys_dir)

    if ground_truth.get("injected_tamper"):
        tamper_event_id = ground_truth.get("tamper_event_id")
        if not isinstance(tamper_event_id, str):
            raise ValueError(
                f"Tampered scenario {scenario_name} has no tamper_event_id"
            )
        _tamper_stored_event(database_path, tamper_event_id)

    integrity_result = verify_vault(database_path, keys_dir)
    graph = build_provenance_graph(run_id, events)
    timeline = build_timeline(events)
    readiness_profile = {"integrity_result": integrity_result}
    gap_report = detect_gaps(run_id, events, readiness_profile)
    attributions = assess_attribution(run_id, events, gap_report)

    edge_metrics = compute_provenance_precision_recall(graph, ground_truth)
    grade_metrics = compute_attribution_consistency(attributions, ground_truth)
    metrics: dict[str, float | int] = {
        "completeness": compute_completeness(events, ground_truth),
        "order_accuracy": compute_order_accuracy(events, ground_truth),
        "integrity_detection": compute_integrity_detection(
            integrity_result,
            ground_truth,
        ),
        "gap_recall": compute_gap_recall(gap_report, ground_truth),
        "provenance_precision": edge_metrics["precision"],
        "provenance_recall": edge_metrics["recall"],
        "causal_provenance_precision": edge_metrics["causal_precision"],
        "causal_provenance_recall": edge_metrics["causal_recall"],
        "agreement": grade_metrics["agreement"],
        "kappa": grade_metrics["kappa"],
    }
    overhead = compute_overhead(
        _analysis_output,
        run_id,
        events,
        integrity_result,
    )
    metrics.update(overhead)

    failures = (
        len(integrity_result.broken_chain_records)
        + len(integrity_result.hash_mismatch_records)
        + len(integrity_result.invalid_signature_records)
    )
    safe_ground_truth = {
        key: value
        for key, value in ground_truth.items()
        if not key.startswith("_") and key != "tamper_event_id"
    }
    return {
        "run_id": run_id,
        "ground_truth": safe_ground_truth,
        "metrics": metrics,
        "actual": {
            "gap_report": gap_report,
            "attributions": attributions,
            "timeline_count": len(timeline),
            "graph_node_count": graph.number_of_nodes(),
            "graph_edge_count": graph.number_of_edges(),
            "integrity_failure_count": failures,
            "integrity_verified_count": integrity_result.verified_count,
        },
    }


def _aggregate(results: dict[str, dict[str, Any]]) -> dict[str, float]:
    metric_map = {
        "mean_completeness": "completeness",
        "mean_order_accuracy": "order_accuracy",
        "integrity_detection_rate": "integrity_detection",
        "gap_recall": "gap_recall",
        "mean_provenance_precision": "provenance_precision",
        "mean_provenance_recall": "provenance_recall",
        "mean_causal_provenance_precision": "causal_provenance_precision",
        "mean_causal_provenance_recall": "causal_provenance_recall",
        "mean_agreement": "agreement",
        "mean_kappa": "kappa",
        "mean_latency_ms": "latency_ms",
        "mean_storage_bytes": "storage_bytes",
    }
    aggregate: dict[str, float] = {}
    for output_name, metric_name in metric_map.items():
        values = [
            float(result["metrics"][metric_name])
            for result in results.values()
        ]
        aggregate[output_name] = fmean(values) if values else 0.0
    return aggregate


def format_summary_table(results: dict[str, Any]) -> str:
    """Format scenario and aggregate metrics as a compact Markdown table."""
    headers = (
        "Scenario",
        "Completeness",
        "Order",
        "Integrity",
        "Gap recall",
        "Full prov. precision",
        "Full prov. recall",
        "Causal prov. precision",
        "Causal prov. recall",
        "Agreement",
        "Kappa",
        "Latency ms",
        "Storage bytes",
    )
    rows = ["| " + " | ".join(headers) + " |"]
    rows.append("| " + " | ".join("---" for _ in headers) + " |")
    for name, scenario in results["per_scenario"].items():
        metrics = scenario["metrics"]
        values = (
            name,
            f"{metrics['completeness']:.3f}",
            f"{metrics['order_accuracy']:.3f}",
            f"{metrics['integrity_detection']:.3f}",
            f"{metrics['gap_recall']:.3f}",
            f"{metrics['provenance_precision']:.3f}",
            f"{metrics['provenance_recall']:.3f}",
            f"{metrics['causal_provenance_precision']:.3f}",
            f"{metrics['causal_provenance_recall']:.3f}",
            f"{metrics['agreement']:.3f}",
            f"{metrics['kappa']:.3f}",
            f"{metrics['latency_ms']:.3f}",
            str(metrics["storage_bytes"]),
        )
        rows.append("| " + " | ".join(values) + " |")

    aggregate = results["aggregate"]
    aggregate_values = (
        "MEAN",
        f"{aggregate['mean_completeness']:.3f}",
        f"{aggregate['mean_order_accuracy']:.3f}",
        f"{aggregate['integrity_detection_rate']:.3f}",
        f"{aggregate['gap_recall']:.3f}",
        f"{aggregate['mean_provenance_precision']:.3f}",
        f"{aggregate['mean_provenance_recall']:.3f}",
        f"{aggregate['mean_causal_provenance_precision']:.3f}",
        f"{aggregate['mean_causal_provenance_recall']:.3f}",
        f"{aggregate['mean_agreement']:.3f}",
        f"{aggregate['mean_kappa']:.3f}",
        f"{aggregate['mean_latency_ms']:.3f}",
        f"{aggregate['mean_storage_bytes']:.1f}",
    )
    rows.append("| " + " | ".join(aggregate_values) + " |")
    return "\n".join(rows)


def run_all_scenarios(
    *,
    output_dir: str | Path | None = None,
    work_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Execute all synthetic scenarios and persist metrics and a summary."""
    evidence_dir = (
        Path(output_dir) if output_dir is not None else DEFAULT_EVIDENCE_DIR
    )
    evidence_dir.mkdir(parents=True, exist_ok=True)

    temporary_parent: str | None = None
    if work_dir is not None:
        work_path = Path(work_dir)
        work_path.mkdir(parents=True, exist_ok=True)
        temporary_parent = str(work_path)

    with tempfile.TemporaryDirectory(
        prefix="agentforensic-evaluation-",
        dir=temporary_parent,
    ) as temporary_root:
        temp_root = Path(temporary_root)
        per_scenario = {
            scenario_name: _scenario_result(
                scenario_name,
                *scenario_factory(),
                temp_root,
            )
            for scenario_name, scenario_factory in SCENARIOS.items()
        }

    results: dict[str, Any] = {
        "per_scenario": per_scenario,
        "aggregate": _aggregate(per_scenario),
    }
    results_path = evidence_dir / "evaluation_results.json"
    summary_path = evidence_dir / "evaluation_summary.md"
    _write_json(results_path, results)
    summary = format_summary_table(results)
    summary_path.write_text(
        "# Controlled Scenario Evaluation\n\n"
        + summary
        + "\n\nIntegrity detection rate is per-scenario correct classification "
        + "of injected tampering versus clean vaults.\n",
        encoding="utf-8",
    )
    results["output_paths"] = {
        "evaluation_results": results_path,
        "evaluation_summary": summary_path,
    }
    return results
