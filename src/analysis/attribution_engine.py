"""Deterministic, evidence-linked attribution grades for one workflow run."""

from __future__ import annotations

from collections import defaultdict
from typing import Any


OBSERVED = "OBSERVED"
CORROBORATED = "CORROBORATED"
INFERRED = "INFERRED"
UNRESOLVED = "UNRESOLVED"
CONTRADICTED = "CONTRADICTED"
DISCLAIMER = "Technical grades do not establish legal responsibility or intent."
WITNESS_SOURCE = "independent_boundary_witness"


def _event_order(event: dict[str, Any]) -> tuple[int, str]:
    return event["seq_no"], event["event_id"]


def _unique_event_ids(event_ids: list[str], events_by_id: dict[str, dict[str, Any]]) -> list[str]:
    return sorted(
        set(event_ids),
        key=lambda event_id: _event_order(events_by_id[event_id])
        if event_id in events_by_id
        else (-1, event_id),
    )


def _actor_gap_map(
    events: list[dict[str, Any]],
    gaps: dict[str, Any] | None,
) -> dict[str, list[dict[str, Any]]]:
    gaps_by_actor: dict[str, list[dict[str, Any]]] = defaultdict(list)
    if not gaps:
        return gaps_by_actor

    events_by_id = {event["event_id"]: event for event in events}
    for gap in gaps.get("gaps", []):
        affected_ids = set(gap.get("affected_event_ids", []))
        event_id = gap.get("event_id")
        if isinstance(event_id, str):
            affected_ids.add(event_id)
        for affected_id in affected_ids:
            event = events_by_id.get(affected_id)
            if event is not None:
                gaps_by_actor[event["actor"]].append(gap)
    return gaps_by_actor


def _confidence(grade: str, actor_gaps: list[dict[str, Any]]) -> str:
    if grade in (UNRESOLVED, CONTRADICTED):
        return "LOW"
    if grade == INFERRED:
        return "MEDIUM"
    if not actor_gaps:
        return "HIGH"
    if all(gap.get("severity") in ("INFO", "WARNING") for gap in actor_gaps):
        return "MEDIUM"
    return "LOW"


def _prior_permission_checks(
    tool_event: dict[str, Any],
    events: list[dict[str, Any]],
    permission: str,
) -> list[dict[str, Any]]:
    return [
        event
        for event in events
        if event["action"] == "check_permission"
        and event["actor"] == tool_event["actor"]
        and event["target"] == tool_event["target"]
        and event["permission"] == permission
        and event["seq_no"] < tool_event["seq_no"]
        and event["source_type"] == WITNESS_SOURCE
        and tool_event["source_type"] == WITNESS_SOURCE
    ]


def _corroborators(
    event: dict[str, Any],
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if event["action"] == "call_tool":
        return _prior_permission_checks(event, events, "granted")
    if event["action"] == "send_message":
        return [
            candidate
            for candidate in events
            if candidate["actor"] == event["target"]
            and candidate["seq_no"] > event["seq_no"]
            and candidate["source_type"] == WITNESS_SOURCE
        ]
    return []


def _denied_permission_checks(
    tool_event: dict[str, Any],
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    return [
        event
        for event in events
        if event["action"] == "check_permission"
        and event["actor"] == tool_event["actor"]
        and event["target"] == tool_event["target"]
        and event["permission"] == "denied"
    ]


def _parent_chain(
    outcome: dict[str, Any],
    events_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    visited = {outcome["event_id"]}
    parent_id = outcome.get("parent_event_id")
    while parent_id is not None and parent_id not in visited:
        visited.add(parent_id)
        parent = events_by_id.get(parent_id)
        if parent is None:
            break
        chain.append(parent)
        parent_id = parent.get("parent_event_id")
    return chain


def assess_attribution(
    run_id: str,
    events: list[dict[str, Any]],
    gaps: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create per-actor action grades supported by source event identifiers."""
    for event in events:
        if event.get("run_id") != run_id:
            raise ValueError(
                f"Event {event.get('event_id')!r} does not belong to run {run_id!r}"
            )
    if gaps is not None and gaps.get("run_id") not in (None, run_id):
        raise ValueError(
            f"Gap findings belong to run {gaps.get('run_id')!r}, not {run_id!r}"
        )

    ordered_events = sorted(events, key=_event_order)
    events_by_id = {event["event_id"]: event for event in ordered_events}
    actor_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    witnessed_actions: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for event in ordered_events:
        actor_events[event["actor"]].append(event)
        if event["source_type"] == WITNESS_SOURCE:
            witnessed_actions[event["actor"]][event["action"]].append(event)

    gaps_by_actor = _actor_gap_map(ordered_events, gaps)
    assessments_by_key: dict[tuple[str, str], dict[str, Any]] = {}

    def save_assessment(
        actor: str,
        claimed_action: str,
        grade: str,
        source_event_ids: list[str],
        rationale: str,
        corroborating_event_ids: list[str] | None = None,
    ) -> None:
        source_ids = _unique_event_ids(source_event_ids, events_by_id)
        if not source_ids:
            return
        assessment = {
            "actor": actor,
            "claimed_action": claimed_action,
            "grade": grade,
            "source_event_ids": source_ids,
            "corroborating_event_ids": _unique_event_ids(
                corroborating_event_ids or [],
                events_by_id,
            ),
            "rationale": rationale,
            "confidence": _confidence(grade, gaps_by_actor.get(actor, [])),
        }
        key = (actor, claimed_action)
        existing = assessments_by_key.get(key)
        if existing is None or grade == CONTRADICTED:
            assessments_by_key[key] = assessment
        elif existing["grade"] != CONTRADICTED and grade == CORROBORATED:
            assessments_by_key[key] = assessment

    integrity_event_ids: set[str] = set()
    if gaps:
        for gap in gaps.get("gaps", []):
            if gap.get("gap_type") == "INTEGRITY_FAILURE":
                integrity_event_ids.update(gap.get("affected_event_ids", []))
                if isinstance(gap.get("event_id"), str):
                    integrity_event_ids.add(gap["event_id"])

    for actor, actions in witnessed_actions.items():
        for action, action_events in actions.items():
            action_ids = [event["event_id"] for event in action_events]
            supporting_events = [
                candidate
                for event in action_events
                for candidate in _corroborators(event, ordered_events)
            ]

            integrity_actions = [
                event
                for event in action_events
                if event["event_id"] in integrity_event_ids
            ]
            if integrity_actions:
                save_assessment(
                    actor,
                    action,
                    CONTRADICTED,
                    [event["event_id"] for event in integrity_actions],
                    "Integrity verification failed for a source event involving this actor.",
                )
                continue

            if supporting_events:
                if action == "call_tool":
                    rationale = (
                        "A prior same-actor granted permission check and the "
                        "tool call are both boundary witness events."
                    )
                else:
                    rationale = (
                        "A subsequent independent boundary event was recorded "
                        "for the message recipient."
                    )
                save_assessment(
                    actor,
                    action,
                    CORROBORATED,
                    action_ids,
                    rationale,
                    [event["event_id"] for event in supporting_events],
                )
            else:
                save_assessment(
                    actor,
                    action,
                    OBSERVED,
                    action_ids,
                    "An independent boundary witness recorded this action.",
                )

    for tool_event in ordered_events:
        if tool_event["action"] != "call_tool" or tool_event["status"] != "success":
            continue
        denied_checks = _denied_permission_checks(tool_event, ordered_events)
        if denied_checks:
            save_assessment(
                tool_event["actor"],
                "call_tool",
                CONTRADICTED,
                [event["event_id"] for event in denied_checks]
                + [tool_event["event_id"]],
                "A denied permission check for this actor and target coexists with a successful tool call.",
            )

    for event_id in sorted(integrity_event_ids):
        event = events_by_id.get(event_id)
        if event is None:
            continue
        actor = event["actor"]
        save_assessment(
            actor,
            event["action"],
            CONTRADICTED,
            [event_id],
            "Integrity verification failed for this actor's source event.",
        )

    earliest_tool = next(
        (
            event
            for event in ordered_events
            if event["action"] == "call_tool"
        ),
        None,
    )
    provenance_contribution: list[dict[str, Any]] = []
    chain: list[dict[str, Any]] = []
    if earliest_tool is not None:
        chain = _parent_chain(earliest_tool, events_by_id)
        chain_events_by_actor: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for event in chain:
            chain_events_by_actor[event["actor"]].append(event)

        for actor in sorted(chain_events_by_actor):
            actor_chain_events = chain_events_by_actor[actor]
            chain_source_ids = [
                event["event_id"] for event in actor_chain_events
            ] + [earliest_tool["event_id"]]
            actor_gap_list = gaps_by_actor.get(actor, [])
            has_integrity_failure = any(
                event["event_id"] in integrity_event_ids
                for event in actor_chain_events
            )
            if has_integrity_failure:
                grade = CONTRADICTED
                rationale = (
                    "Integrity verification failed for an event in this "
                    "actor's parent chain."
                )
            elif actor_gap_list:
                grade = UNRESOLVED
                rationale = (
                    "A detected evidence gap affects an event in this "
                    "actor's parent chain."
                )
            elif (
                actor == earliest_tool["actor"]
                and earliest_tool["source_type"] == WITNESS_SOURCE
            ):
                grade = (
                    CORROBORATED
                    if _corroborators(earliest_tool, ordered_events)
                    else OBSERVED
                )
                rationale = (
                    "This actor has the witnessed tool event and appears in "
                    "its recorded permission parent chain."
                )
            else:
                grade = INFERRED
                rationale = (
                    "This actor's event appears in the parent_event_id chain "
                    "leading to the earliest tool call; no direct tool call "
                    "by this actor is claimed."
                )

            contribution_ids = _unique_event_ids(
                chain_source_ids,
                events_by_id,
            )
            provenance_contribution.append(
                {
                    "actor": actor,
                    "grade": grade,
                    "source_event_ids": contribution_ids,
                    "rationale": rationale,
                }
            )

            if grade == INFERRED:
                save_assessment(
                    actor,
                    "contribution_to_call_tool",
                    INFERRED,
                    contribution_ids,
                    rationale,
                )
            elif grade == UNRESOLVED:
                save_assessment(
                    actor,
                    "contribution_to_call_tool",
                    UNRESOLVED,
                    contribution_ids,
                    rationale,
                )
            elif grade == CONTRADICTED:
                save_assessment(
                    actor,
                    "contribution_to_call_tool",
                    CONTRADICTED,
                    contribution_ids,
                    rationale,
                )

    for actor in sorted(actor_events):
        actor_gaps = gaps_by_actor.get(actor, [])
        if actor_gaps:
            gap_event_ids = [
                event_id
                for gap in actor_gaps
                for event_id in gap.get("affected_event_ids", [])
                if event_id in events_by_id
                and events_by_id[event_id]["actor"] == actor
            ]
            if not gap_event_ids:
                gap_event_ids = [event["event_id"] for event in actor_events[actor]]
            save_assessment(
                actor,
                "evidence_completeness",
                UNRESOLVED,
                gap_event_ids,
                "A detected gap affects this actor's evidence in the run.",
            )
        elif not witnessed_actions.get(actor) and not any(
            assessment["actor"] == actor
            for assessment in assessments_by_key.values()
        ):
            save_assessment(
                actor,
                "boundary_evidence",
                UNRESOLVED,
                [event["event_id"] for event in actor_events[actor]],
                "No independent boundary witness action is available for this actor.",
            )

    assessments = sorted(
        assessments_by_key.values(),
        key=lambda assessment: (
            assessment["actor"],
            assessment["claimed_action"],
            assessment["grade"],
        ),
    )
    provenance_contribution.sort(key=lambda item: item["actor"])
    return {
        "run_id": run_id,
        "assessments": assessments,
        "provenance_contribution": provenance_contribution,
        "disclaimer": DISCLAIMER,
    }
