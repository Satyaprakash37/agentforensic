"""Run per-run gap detection and graded attribution over captured events."""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from src.analysis.attribution_engine import DISCLAIMER, assess_attribution
from src.analysis.gap_detector import SEVERITIES, detect_gaps


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EVENTS_PATH = PROJECT_ROOT / "evidence" / "raw_events.jsonl"
DEFAULT_EVIDENCE_DIR = PROJECT_ROOT / "evidence"


def _load_events(events_path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with events_path.open("r", encoding="utf-8") as events_file:
        for line_number, line in enumerate(events_file, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON in {events_path} at line {line_number}"
                ) from error
            if not isinstance(event, dict):
                raise ValueError(
                    f"Expected an event object in {events_path} "
                    f"at line {line_number}"
                )
            events.append(event)
    return events


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def run_phase4(
    events_path: str | Path = DEFAULT_EVENTS_PATH,
    evidence_dir: str | Path = DEFAULT_EVIDENCE_DIR,
) -> dict[str, Any]:
    """Analyze each run separately and write gap/attribution summaries."""
    source_path = Path(events_path)
    output_dir = Path(evidence_dir)
    if not source_path.is_file():
        raise FileNotFoundError(
            f"Evidence file not found: {source_path}. "
            "Create it with `python -m src.run_phase1`."
        )

    grouped_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in _load_events(source_path):
        run_id = event.get("run_id")
        if not isinstance(run_id, str):
            raise ValueError("Every event must have a string run_id")
        grouped_events[run_id].append(event)

    per_run_summary: dict[str, Any] = {}
    output_paths: dict[str, Path] = {}
    for run_id in sorted(grouped_events):
        run_events = grouped_events[run_id]
        gaps = detect_gaps(run_id, run_events)
        attribution = assess_attribution(run_id, run_events, gaps)

        gaps_path = output_dir / f"gaps_{run_id}.json"
        attribution_path = output_dir / f"attribution_{run_id}.json"
        _write_json(gaps_path, gaps)
        _write_json(attribution_path, attribution)
        output_paths[f"gaps:{run_id}"] = gaps_path
        output_paths[f"attribution:{run_id}"] = attribution_path

        grades_by_actor: dict[str, list[dict[str, str]]] = defaultdict(list)
        for assessment in attribution["assessments"]:
            grades_by_actor[assessment["actor"]].append(
                {
                    "claimed_action": assessment["claimed_action"],
                    "grade": assessment["grade"],
                    "source_event_ids": assessment["source_event_ids"],
                }
            )
        summary = {
            "gap_count": gaps["gap_count"],
            "gaps_by_severity": gaps["summary_by_severity"],
            "assessments_count": len(attribution["assessments"]),
            "per_actor_grades": {
                actor: sorted(
                    grades,
                    key=lambda item: (item["claimed_action"], item["grade"]),
                )
                for actor, grades in sorted(grades_by_actor.items())
            },
            "provenance_contribution": [
                {
                    "actor": item["actor"],
                    "grade": item["grade"],
                    "source_event_ids": item["source_event_ids"],
                }
                for item in attribution["provenance_contribution"]
            ],
        }
        per_run_summary[run_id] = summary

        print(
            f"run_id={run_id} gap_count={summary['gap_count']} "
            f"assessments={summary['assessments_count']}"
        )
        print(
            "  gaps by severity: "
            + ", ".join(
                f"{severity}={summary['gaps_by_severity'][severity]}"
                for severity in SEVERITIES
            )
        )
        print(f"  per-actor grades: {summary['per_actor_grades']}")
        print(
            "  provenance contribution: "
            + ", ".join(
                f"{item['actor']}={item['grade']}"
                for item in summary["provenance_contribution"]
            )
        )
        print(f"  gaps: {gaps_path}")
        print(f"  attribution: {attribution_path}")

    summary_path = output_dir / "phase4_summary.json"
    _write_json(
        summary_path,
        {
            "runs": per_run_summary,
            "disclaimer": DISCLAIMER,
        },
    )
    output_paths["summary"] = summary_path
    print(f"Raw events: {source_path}")
    print(f"Phase 4 summary: {summary_path}")
    return {
        "run_summaries": per_run_summary,
        "output_paths": output_paths,
        "summary_path": summary_path,
    }


def main() -> None:
    """Run Phase 4 or print the Phase 1 prerequisite hint."""
    try:
        run_phase4()
    except FileNotFoundError as error:
        print(error, file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
