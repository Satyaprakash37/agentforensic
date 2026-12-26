"""Run one deterministic mock workflow with Phase 1 evidence capture."""

from __future__ import annotations

import uuid
from pathlib import Path

from src.mock_workflow.agents import (
    planner_agent,
    retriever_agent,
    reviewer_agent,
    tool_executor_agent,
)
from src.mock_workflow.gateways import (
    OrchestratorBus,
    PermissionService,
    ToolGateway,
)
from src.witness.boundary_logger import BoundaryLogger


def run_workflow(
    events_path: str | Path | None = None,
    *,
    run_id: str | None = None,
) -> dict[str, str]:
    """Run planner, retriever, executor, and reviewer in sequence."""
    logger = BoundaryLogger(events_path)
    bus = OrchestratorBus(logger)
    permission_service = PermissionService(logger)
    tool_gateway = ToolGateway(logger)

    workflow_run_id = run_id or str(uuid.uuid4())
    correlation_id = str(uuid.uuid4())

    plan = planner_agent(
        bus,
        run_id=workflow_run_id,
        correlation_id=correlation_id,
    )
    retrieval = retriever_agent(
        bus,
        plan.output,
        run_id=workflow_run_id,
        correlation_id=correlation_id,
        parent_event_id=plan.event_id,
    )
    tool_output, delivery_event_id = tool_executor_agent(
        permission_service,
        tool_gateway,
        bus,
        retrieval.output,
        run_id=workflow_run_id,
        correlation_id=correlation_id,
        parent_event_id=retrieval.event_id,
    )
    review = reviewer_agent(
        bus,
        tool_output,
        run_id=workflow_run_id,
        correlation_id=correlation_id,
        parent_event_id=delivery_event_id,
    )

    return {
        "run_id": workflow_run_id,
        "summary": review.output,
        "events_path": str(logger.events_path),
    }


def main() -> None:
    """Run the workflow and print its summary and evidence location."""
    result = run_workflow()
    print(f"Workflow summary: {result['summary']}")
    print(f"Evidence: {result['events_path']}")


if __name__ == "__main__":
    main()
