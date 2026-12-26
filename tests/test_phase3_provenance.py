"""Tests for per-run provenance graphs, PROV JSON, and timelines."""

import json
from pathlib import Path

import networkx as nx

from src.analysis.prov_json_exporter import export_prov_json
from src.analysis.provenance_graph import build_provenance_graph
from src.analysis.timeline import build_timeline
from src.run_phase1 import run_workflow


EXPECTED_PROV_KEYS = {
    "prefix",
    "agent",
    "activity",
    "entity",
    "wasInformedBy",
    "wasAssociatedWith",
    "used",
    "wasGeneratedBy",
    "informed",
    "withPermission",
    "produced",
}


def _create_run(
    events_path: Path,
    run_id: str,
) -> list[dict[str, object]]:
    run_workflow(events_path, run_id=run_id)
    events = []
    for line in events_path.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if event["run_id"] == run_id:
            events.append(event)
    return events


def _edge_types(graph: nx.DiGraph) -> set[str]:
    return {
        attributes["edge_type"]
        for _, _, attributes in graph.edges(data=True)
    }


def test_graph_prov_export_timeline_and_run_isolation(tmp_path: Path) -> None:
    events_path = tmp_path / "raw_events.jsonl"
    first_events = _create_run(events_path, "run-one")
    second_events = _create_run(events_path, "run-two")

    first_graph = build_provenance_graph("run-one", first_events)
    second_graph = build_provenance_graph("run-two", second_events)

    assert isinstance(first_graph, nx.DiGraph)
    assert first_graph.graph == {"run_id": "run-one", "event_count": 6}
    assert {attrs["prov_type"] for _, attrs in first_graph.nodes(data=True)} == {
        "Agent",
        "Activity",
        "Entity",
    }
    assert {
        "used",
        "wasAssociatedWith",
        "wasInformedBy",
    }.issubset(_edge_types(first_graph))
    provenance_fields = {
        "event_id",
        "timestamp_utc",
        "source_boundary",
        "source_type",
    }
    assert all(
        provenance_fields.issubset(attributes)
        for _, attributes in first_graph.nodes(data=True)
    )
    assert all(
        provenance_fields.issubset(attributes)
        for _, _, attributes in first_graph.edges(data=True)
    )

    activity_nodes = {
        event["event_id"]: f"activity:{event['event_id']}"
        for event in first_events
    }
    child_event = first_events[1]
    assert first_graph.has_edge(
        activity_nodes[child_event["event_id"]],
        activity_nodes[child_event["parent_event_id"]],
    )
    assert (
        first_graph.edges[
            activity_nodes[child_event["event_id"]],
            activity_nodes[child_event["parent_event_id"]],
        ]["edge_type"]
        == "wasInformedBy"
    )

    message_event = first_events[0]
    assert first_graph.edges[
        f"agent:{message_event['actor']}",
        f"agent:{message_event['target']}",
    ]["edge_type"] == "informed"

    permission_event = next(
        event for event in first_events if event["action"] == "check_permission"
    )
    assert first_graph.edges[
        f"entity:{permission_event['target']}",
        f"entity:perm:{permission_event['permission']}",
    ]["edge_type"] == "withPermission"

    tool_event = next(
        event for event in first_events if event["action"] == "call_tool"
    )
    output_entity = f"entity:output:{tool_event['output_hash'][:12]}"
    assert first_graph.edges[
        activity_nodes[tool_event["event_id"]],
        output_entity,
    ]["edge_type"] == "produced"

    first_activity_ids = {
        node for node, attrs in first_graph.nodes(data=True)
        if attrs["prov_type"] == "Activity"
    }
    second_activity_ids = {
        node for node, attrs in second_graph.nodes(data=True)
        if attrs["prov_type"] == "Activity"
    }
    assert first_activity_ids.isdisjoint(second_activity_ids)
    assert all(
        source not in second_activity_ids and target not in second_activity_ids
        for source, target in first_graph.edges
    )
    assert all(
        source not in first_activity_ids and target not in first_activity_ids
        for source, target in second_graph.edges
    )

    export_path = tmp_path / "prov_run-one.json"
    export_prov_json(first_graph, "run-one", export_path)
    exported = json.loads(export_path.read_text(encoding="utf-8"))
    assert set(exported) == EXPECTED_PROV_KEYS

    timeline = build_timeline(first_events)
    assert [
        (row["timestamp_utc"], row["seq_no"])
        for row in timeline
    ] == sorted(
        (event["timestamp_utc"], event["seq_no"])
        for event in first_events
    )
