"""Export provenance graphs as deterministic JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import networkx as nx


PROV_TYPES = {
    "Agent": "prov:Agent",
    "Activity": "prov:Activity",
    "Entity": "prov:Entity",
}
RELATION_KEYS = (
    "wasInformedBy",
    "wasAssociatedWith",
    "used",
    "wasGeneratedBy",
    "informed",
    "withPermission",
    "produced",
)


def _node_attributes(attributes: dict[str, Any]) -> dict[str, Any]:
    result = {
        key: value
        for key, value in attributes.items()
        if key != "prov_type"
    }
    result["prov:type"] = PROV_TYPES[attributes["prov_type"]]
    return result


def _relation_attributes(
    edge_type: str,
    source: str,
    target: str,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    if edge_type == "used":
        relation = {"prov:activity": source, "prov:entity": target}
    elif edge_type == "wasAssociatedWith":
        relation = {"prov:activity": source, "prov:agent": target}
    elif edge_type == "wasInformedBy":
        relation = {"prov:informed": source, "prov:informant": target}
    elif edge_type == "informed":
        relation = {"informed": source, "recipient": target}
    elif edge_type == "withPermission":
        relation = {"entity": source, "permission": target}
    elif edge_type == "produced":
        relation = {"activity": source, "entity": target}
    else:
        raise ValueError(f"Unsupported provenance edge type: {edge_type}")

    relation.update(metadata)
    return relation


def export_prov_json(
    graph: nx.DiGraph,
    run_id: str,
    out_path: str | Path,
) -> Path:
    """Write a deterministic PROV-oriented JSON export and return its path."""
    if graph.graph.get("run_id") != run_id:
        raise ValueError(
            f"Graph belongs to run {graph.graph.get('run_id')!r}, not {run_id!r}"
        )

    document: dict[str, Any] = {
        "prefix": {
            "prov": "http://www.w3.org/ns/prov#",
            "agent": "https://agentforensic.local/agent/",
            "activity": "https://agentforensic.local/activity/",
            "entity": "https://agentforensic.local/entity/",
        },
        "agent": {},
        "activity": {},
        "entity": {},
        **{relation: {} for relation in RELATION_KEYS},
    }
    type_keys = {
        "Agent": "agent",
        "Activity": "activity",
        "Entity": "entity",
    }

    for node_id in sorted(graph.nodes):
        attributes = graph.nodes[node_id]
        document[type_keys[attributes["prov_type"]]][node_id] = (
            _node_attributes(attributes)
        )

    relation_edges = sorted(
        (
            source,
            target,
            attributes["edge_type"],
            attributes,
        )
        for source, target, attributes in graph.edges(data=True)
    )
    relation_counts = {relation: 0 for relation in RELATION_KEYS}
    for source, target, edge_type, attributes in relation_edges:
        relation_counts[edge_type] += 1
        relation_id = f"_{edge_type}{relation_counts[edge_type]:06d}"
        metadata = {
            field: attributes[field]
            for field in ("event_id", "timestamp_utc", "source_boundary", "source_type")
        }
        document[edge_type][relation_id] = _relation_attributes(
            edge_type,
            source,
            target,
            metadata,
        )

        if edge_type == "produced":
            generated_id = f"_wasGeneratedBy{relation_counts['wasGeneratedBy'] + 1:06d}"
            relation_counts["wasGeneratedBy"] += 1
            document["wasGeneratedBy"][generated_id] = {
                "prov:entity": target,
                "prov:activity": source,
                **metadata,
            }

    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return path
