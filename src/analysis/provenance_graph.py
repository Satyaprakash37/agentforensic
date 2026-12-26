"""Build a per-run W3C PROV-inspired graph from boundary events."""

from __future__ import annotations

from typing import Any

import networkx as nx


EVENT_FIELDS = (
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
)
EVENT_METADATA_FIELDS = (
    "event_id",
    "timestamp_utc",
    "source_boundary",
    "source_type",
)


def _normalize(value: object) -> str:
    """Create a stable node-key component from a field value."""
    return "_".join(str(value).strip().lower().split())


def _entity_node(value: object) -> str:
    return f"entity:{_normalize(value)}"


def _add_event_metadata(
    graph: nx.DiGraph,
    node_id: str,
    event: dict[str, Any],
) -> None:
    """Add event metadata to a shared agent or entity node."""
    node = graph.nodes[node_id]
    for field in EVENT_METADATA_FIELDS:
        values = node.setdefault(field, [])
        if event[field] not in values:
            values.append(event[field])


def _add_event_edge(
    graph: nx.DiGraph,
    source: str,
    target: str,
    edge_type: str,
    event: dict[str, Any],
) -> None:
    """Add an edge and preserve metadata if a DiGraph edge is shared."""
    if graph.has_edge(source, target):
        edge = graph.edges[source, target]
        if edge["edge_type"] != edge_type:
            raise ValueError(
                f"Conflicting edge types for {source!r} -> {target!r}"
            )
    else:
        edge = graph.add_edge(source, target, edge_type=edge_type)
        edge = graph.edges[source, target]

    for field in EVENT_METADATA_FIELDS:
        values = edge.setdefault(field, [])
        if event[field] not in values:
            values.append(event[field])


def _validate_events(run_id: str, events: list[dict[str, Any]]) -> None:
    seen_event_ids: set[str] = set()
    for event in events:
        missing_fields = [field for field in EVENT_FIELDS if field not in event]
        if missing_fields:
            raise ValueError(
                "Event is missing required fields: " + ", ".join(missing_fields)
            )
        if event["run_id"] != run_id:
            raise ValueError(
                f"Event {event['event_id']} belongs to run "
                f"{event['run_id']!r}, not {run_id!r}"
            )
        event_id = event["event_id"]
        if not isinstance(event_id, str) or not event_id:
            raise ValueError("Event event_id must be a non-empty string")
        if event_id in seen_event_ids:
            raise ValueError(f"Duplicate event_id in run {run_id}: {event_id}")
        seen_event_ids.add(event_id)
        for field in (
            "timestamp_utc",
            "source_boundary",
            "source_type",
            "actor",
            "action",
            "target",
        ):
            if not isinstance(event[field], str):
                raise ValueError(f"Event field {field} must be a string")


def build_provenance_graph(
    run_id: str,
    events: list[dict[str, Any]],
) -> nx.DiGraph:
    """Build a directed provenance graph using only the run's event fields."""
    _validate_events(run_id, events)
    graph = nx.DiGraph(run_id=run_id, event_count=len(events))
    known_event_ids = {event["event_id"] for event in events}

    for event in events:
        event_id = event["event_id"]
        graph.add_node(
            f"activity:{event_id}",
            prov_type="Activity",
            event_id=event_id,
            action=event["action"],
            timestamp_utc=event["timestamp_utc"],
            source_boundary=event["source_boundary"],
            source_type=event["source_type"],
        )

    for event in events:
        actor = event["actor"]
        action = event["action"]
        event_id = event["event_id"]
        activity_id = f"activity:{event_id}"
        agent_id = f"agent:{actor}"
        target_id = _entity_node(event["target"])

        if not graph.has_node(agent_id):
            graph.add_node(agent_id, prov_type="Agent", actor=actor)
        _add_event_metadata(graph, agent_id, event)

        if not graph.has_node(target_id):
            graph.add_node(
                target_id,
                prov_type="Entity",
                normalized_target=_normalize(event["target"]),
            )
        _add_event_metadata(graph, target_id, event)

        _add_event_edge(graph, activity_id, target_id, "used", event)
        _add_event_edge(
            graph,
            activity_id,
            agent_id,
            "wasAssociatedWith",
            event,
        )
        _add_event_edge(
            graph,
            agent_id,
            activity_id,
            "wasInformedBy",
            event,
        )

        parent_event_id = event["parent_event_id"]
        if parent_event_id is not None:
            parent_activity_id = f"activity:{parent_event_id}"
            if not graph.has_node(parent_activity_id):
                graph.add_node(
                    parent_activity_id,
                    prov_type="Activity",
                    event_id=parent_event_id,
                )
            _add_event_edge(
                graph,
                activity_id,
                parent_activity_id,
                "wasInformedBy",
                event,
            )

        if action == "send_message":
            recipient_id = f"agent:{event['target']}"
            if not graph.has_node(recipient_id):
                graph.add_node(
                    recipient_id,
                    prov_type="Agent",
                    actor=event["target"],
                )
            _add_event_metadata(graph, recipient_id, event)
            _add_event_edge(
                graph,
                agent_id,
                recipient_id,
                "informed",
                event,
            )

        if action == "check_permission":
            permission_id = _entity_node(f"perm:{_normalize(event['permission'])}")
            if not graph.has_node(permission_id):
                graph.add_node(
                    permission_id,
                    prov_type="Entity",
                    normalized_target=f"perm:{_normalize(event['permission'])}",
                )
            _add_event_metadata(graph, permission_id, event)
            _add_event_edge(
                graph,
                target_id,
                permission_id,
                "withPermission",
                event,
            )

        if action == "call_tool":
            output_id = _entity_node(
                f"output:{str(event['output_hash'])[:12].lower()}"
            )
            if not graph.has_node(output_id):
                graph.add_node(
                    output_id,
                    prov_type="Entity",
                    normalized_target=f"output:{str(event['output_hash'])[:12].lower()}",
                )
            _add_event_metadata(graph, output_id, event)
            _add_event_edge(graph, activity_id, output_id, "produced", event)

    for _, attributes in graph.nodes(data=True):
        for field in EVENT_METADATA_FIELDS:
            if isinstance(attributes.get(field), list):
                attributes[field].sort()
    for _, _, attributes in graph.edges(data=True):
        for field in EVENT_METADATA_FIELDS:
            attributes[field].sort()

    graph.graph["event_count"] = len(events)
    return graph
