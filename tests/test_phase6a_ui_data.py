"""Data-layer checks for the Phase 6A dashboard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.analysis.attribution_engine import DISCLAIMER, assess_attribution
from src.analysis.gap_detector import detect_gaps
from src.analysis.provenance_graph import build_provenance_graph
from src.analysis.prov_json_exporter import export_prov_json
from src.evaluation.runner import run_all_scenarios
from src.evidence.vault import ingest_events
from src.run_phase1 import run_workflow
from src.ui.views import (
    load_attribution_report,
    load_evaluation_data,
    load_gap_report,
    load_prov_json,
    load_run_ids,
    load_vault_records,
)


def test_dashboard_loaders_read_phase_outputs(tmp_path: Path) -> None:
    run_id = "ui-data-test-run"
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    events_path = tmp_path / "raw_events.jsonl"
    run_workflow(events_path, run_id=run_id)
    events: list[dict[str, Any]] = [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
    ]

    vault_path = evidence_dir / "vault.db"
    ingest_events(
        events_path,
        vault_path,
        evidence_dir / "keys",
    )
    graph = build_provenance_graph(run_id, events)
    prov_path = export_prov_json(
        graph,
        run_id,
        evidence_dir / f"prov_{run_id}.json",
    )
    gap_report = detect_gaps(run_id, events)
    gaps_path = evidence_dir / f"gaps_{run_id}.json"
    gaps_path.write_text(json.dumps(gap_report), encoding="utf-8")
    attribution = assess_attribution(run_id, events, gap_report)
    attribution_path = evidence_dir / f"attribution_{run_id}.json"
    attribution_path.write_text(json.dumps(attribution), encoding="utf-8")

    run_all_scenarios(
        output_dir=evidence_dir,
        work_dir=tmp_path / "scenario-work",
    )

    assert vault_path.is_file()
    assert list(evidence_dir.glob("prov_*.json"))
    assert list(evidence_dir.glob("gaps_*.json"))
    assert list(evidence_dir.glob("attribution_*.json"))
    results_path = evidence_dir / "evaluation_results.json"
    summary_path = evidence_dir / "evaluation_summary.md"
    assert results_path.is_file()

    assert run_id in load_run_ids(vault_path)
    vault_records = load_vault_records(vault_path, run_id)
    assert len(vault_records) == len(events)
    assert load_prov_json(prov_path)["activity"]
    assert load_gap_report(gaps_path)["run_id"] == run_id
    loaded_attribution = load_attribution_report(attribution_path)
    assert loaded_attribution["disclaimer"] == DISCLAIMER
    evaluation_results, evaluation_summary = load_evaluation_data(
        results_path,
        summary_path,
    )
    assert evaluation_results["per_scenario"]
    assert evaluation_results["aggregate"]
    assert "| Scenario |" in evaluation_summary
