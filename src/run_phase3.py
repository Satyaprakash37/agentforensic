"""Build and export a provenance graph and timeline for each run."""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import networkx as nx

from src.analysis.prov_json_exporter import export_prov_json
from src.analysis.provenance_graph import build_provenance_graph
from src.analysis.timeline import build_timeline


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


def _print_graph_summary(run_id: str, graph: nx.DiGraph) -> None:
    node_counts = Counter(
        attributes["prov_type"]
        for _, attributes in graph.nodes(data=True)
    )
    edge_counts = Counter(
        attributes["edge_type"]
        for _, _, attributes in graph.edges(data=True)
    )
    print(
        f"run_id={run_id} nodes={graph.number_of_nodes()} "
        f"edges={graph.number_of_edges()}"
    )
    print(
        "  node types: "
        + ", ".join(
            f"{node_type}={node_counts.get(node_type, 0)}"
            for node_type in ("Agent", "Activity", "Entity")
        )
    )
    print(
        "  edge types: "
        + ", ".join(
            f"{edge_type}={count}"
            for edge_type, count in sorted(edge_counts.items())
        )
    )


def run_phase3(
    events_path: str | Path = DEFAULT_EVENTS_PATH,
    evidence_dir: str | Path = DEFAULT_EVIDENCE_DIR,
) -> dict[str, Path]:
    """Build per-run graphs, exports, and the combined timeline."""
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

    all_timelines: dict[str, list[dict[str, Any]]] = {}
    for run_id in sorted(grouped_events):
        run_events = grouped_events[run_id]
        graph = build_provenance_graph(run_id, run_events)
        _print_graph_summary(run_id, graph)

        graph_path = output_dir / f"prov_{run_id}.json"
        export_prov_json(graph, run_id, graph_path)
        print(f"  PROV-JSON: {graph_path}")

        timeline = build_timeline(run_events)
        all_timelines[run_id] = timeline
        print("  first timeline rows:")
        for row in timeline[:10]:
            print(f"    {json.dumps(row, sort_keys=True)}")

    timeline_path = output_dir / "timeline.json"
    output_dir.mkdir(parents=True, exist_ok=True)
    timeline_path.write_text(
        json.dumps({"runs": all_timelines}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Raw events: {source_path}")
    print(f"Timeline: {timeline_path}")
    return {
        "events_path": source_path,
        "timeline_path": timeline_path,
    }


def main() -> None:
    """Run Phase 3 or print the Phase 1 prerequisite hint."""
    try:
        run_phase3()
    except FileNotFoundError as error:
        print(error, file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
