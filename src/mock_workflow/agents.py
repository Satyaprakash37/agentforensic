"""Deterministic mock agents that use workflow gateways for all interactions."""

from __future__ import annotations

import json

from src.mock_workflow.gateways import (
    GatewayResult,
    OrchestratorBus,
    PermissionService,
    ToolGateway,
)


def planner_agent(
    bus: OrchestratorBus,
    *,
    run_id: str,
    correlation_id: str,
) -> GatewayResult[str]:
    """Send a fixed research plan to the retriever agent."""
    plan = "Find a deterministic mock result about forensic readiness."
    return bus.send_message(
        sender="planner",
        recipient="retriever",
        message=plan,
        run_id=run_id,
        correlation_id=correlation_id,
    )


def retriever_agent(
    bus: OrchestratorBus,
    plan: str,
    *,
    run_id: str,
    correlation_id: str,
    parent_event_id: str,
) -> GatewayResult[str]:
    """Produce fixed mock retrieval output and send it to the executor."""
    retrieval = f"Retrieved mock context for plan: {plan}"
    return bus.send_message(
        sender="retriever",
        recipient="tool_executor",
        message=retrieval,
        run_id=run_id,
        correlation_id=correlation_id,
        parent_event_id=parent_event_id,
    )


def tool_executor_agent(
    permission_service: PermissionService,
    tool_gateway: ToolGateway,
    bus: OrchestratorBus,
    query: str,
    *,
    run_id: str,
    correlation_id: str,
    parent_event_id: str,
) -> tuple[dict[str, object], str]:
    """Check permission, call a mock tool, and deliver its result to review."""
    permission_result = permission_service.check(
        actor="tool_executor",
        action="search",
        target="mock_search",
        run_id=run_id,
        correlation_id=correlation_id,
        parent_event_id=parent_event_id,
    )
    if not permission_result.output:
        raise PermissionError("Permission denied for mock_search")

    tool_result = tool_gateway.call_tool(
        tool_name="mock_search",
        arguments={"query": query},
        actor="tool_executor",
        run_id=run_id,
        correlation_id=correlation_id,
        parent_event_id=permission_result.event_id,
        permission_granted=permission_result.output,
    )
    delivered_result = json.dumps(
        tool_result.output,
        sort_keys=True,
        separators=(",", ":"),
    )
    delivery = bus.send_message(
        sender="tool_executor",
        recipient="reviewer",
        message=delivered_result,
        run_id=run_id,
        correlation_id=correlation_id,
        parent_event_id=tool_result.event_id,
    )
    return tool_result.output, delivery.event_id


def reviewer_agent(
    bus: OrchestratorBus,
    tool_output: dict[str, object],
    *,
    run_id: str,
    correlation_id: str,
    parent_event_id: str,
) -> GatewayResult[str]:
    """Review the mock tool result and send a deterministic conclusion."""
    review = f"Reviewed mock tool output: {tool_output.get('result', '')}"
    return bus.send_message(
        sender="reviewer",
        recipient="planner",
        message=review,
        run_id=run_id,
        correlation_id=correlation_id,
        parent_event_id=parent_event_id,
    )
