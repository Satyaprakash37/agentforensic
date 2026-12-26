"""Workflow gateways that capture independent boundary witness events."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Generic, TypeVar

from src.witness.boundary_logger import BoundaryLogger, boundary_witness


T = TypeVar("T")


@dataclass(frozen=True)
class GatewayResult(Generic[T]):
    """A gateway result paired with its witness event identifier."""

    output: T
    event_id: str


class OrchestratorBus:
    """Deliver deterministic messages between mock agents."""

    def __init__(self, logger: BoundaryLogger) -> None:
        self._logger = logger

    def send_message(
        self,
        sender: str,
        recipient: str,
        message: str,
        *,
        run_id: str,
        correlation_id: str,
        parent_event_id: str | None = None,
    ) -> GatewayResult[str]:
        """Record and deliver a message through the orchestration boundary."""
        input_data = {
            "sender": sender,
            "recipient": recipient,
            "message": message,
        }
        event = boundary_witness(
            self._logger,
            run_id=run_id,
            correlation_id=correlation_id,
            parent_event_id=parent_event_id,
            source_boundary="OrchestratorBus.send_message",
            actor=sender,
            action="send_message",
            target=recipient,
            permission="not_applicable",
            input_data=input_data,
            output_data={"delivered": True, "message": message},
            status="success",
        )
        return GatewayResult(output=message, event_id=str(event["event_id"]))


class PermissionService:
    """Apply a small deterministic permission policy for the mock workflow."""

    def __init__(self, logger: BoundaryLogger) -> None:
        self._logger = logger

    def check(
        self,
        actor: str,
        action: str,
        target: str,
        *,
        run_id: str,
        correlation_id: str,
        parent_event_id: str | None = None,
    ) -> GatewayResult[bool]:
        """Allow mock searches and capture the decision at the boundary."""
        allowed = action == "search"
        decision = "granted" if allowed else "denied"
        event = boundary_witness(
            self._logger,
            run_id=run_id,
            correlation_id=correlation_id,
            parent_event_id=parent_event_id,
            source_boundary="PermissionService.check",
            actor=actor,
            action="check_permission",
            target=target,
            permission=decision,
            input_data={"actor": actor, "action": action, "target": target},
            output_data={"allowed": allowed},
            status="success",
        )
        return GatewayResult(output=allowed, event_id=str(event["event_id"]))


class ToolGateway:
    """Execute deterministic mock tools and capture the boundary call."""

    def __init__(self, logger: BoundaryLogger) -> None:
        self._logger = logger

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, object],
        *,
        actor: str,
        run_id: str,
        correlation_id: str,
        parent_event_id: str | None = None,
        permission_granted: bool,
    ) -> GatewayResult[dict[str, object]]:
        """Record and execute a tool call when permission has been granted."""
        permission = "granted" if permission_granted else "denied"
        output: dict[str, object] = (
            {
                "tool": tool_name,
                "result": f"Deterministic mock result for "
                f"{arguments.get('query', '')}",
            }
            if permission_granted
            else {"tool": tool_name, "result": "not executed"}
        )
        status = "success" if permission_granted else "denied"
        event = boundary_witness(
            self._logger,
            run_id=run_id,
            correlation_id=correlation_id,
            parent_event_id=parent_event_id,
            source_boundary="ToolGateway.call_tool",
            actor=actor,
            action="call_tool",
            target=tool_name,
            permission=permission,
            input_data={
                "tool": tool_name,
                "arguments": arguments,
                "permission_granted": permission_granted,
            },
            output_data=output,
            status=status,
        )
        if not permission_granted:
            raise PermissionError(f"Permission denied for tool {tool_name}")
        return GatewayResult(output=output, event_id=str(event["event_id"]))
