import json

from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from lics.security.decisions import Decision
from lics.security.actions import ActionType


@dataclass(frozen=True)
class ExecutionEvent:
    timestamp: str
    action_type: ActionType
    target: str
    success: bool
    outcome: str
    destination: str | None = None

    @classmethod
    def create(
        cls,
        action_type: ActionType,
        target: str,
        success: bool,
        outcome: str,
        destination: str | None = None,
    ) -> "ExecutionEvent":
        return cls(
            timestamp=datetime.now(timezone.utc).isoformat(),
            action_type=action_type,
            target=target,
            destination=destination,
            success=success,
            outcome=outcome,
        )


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    action_type: ActionType
    target: str
    decision: Decision
    approved: bool | None
    outcome: str
    destination: str | None = None

    @classmethod
    def create(
        cls,
        action_type: ActionType,
        target: str,
        decision: Decision,
        approved: bool | None,
        outcome: str,
        destination: str | None = None,
    ) -> "AuditEvent":
        return cls(
            timestamp=datetime.now(timezone.utc).isoformat(),
            action_type=action_type,
            target=target,
            destination=destination,
            decision=decision,
            approved=approved,
            outcome=outcome,
        )


def record_audit_event(event: AuditEvent, log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if event.destination is not None:
        payload: dict[str, str | bool | None] = {
            "event": "Authorization",
            "timestamp": event.timestamp,
            "action_type": event.action_type.value,
            "target": event.target,
            "destination": event.destination,
            "decision": event.decision.value,
            "approved": event.approved,
            "outcome": event.outcome,
        }
    else:
        payload: dict[str, str | bool | None] = {
            "event": "Authorization",
            "timestamp": event.timestamp,
            "action_type": event.action_type.value,
            "target": event.target,
            "decision": event.decision.value,
            "approved": event.approved,
            "outcome": event.outcome,
        }

    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(payload) + "\n")


def record_execution_event(event: ExecutionEvent, log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if event.destination is not None:
        payload: dict[str, str | bool] = {
            "event": "Execution",
            "timestamp": event.timestamp,
            "action_type": event.action_type.value,
            "target": event.target,
            "destination": event.destination,
            "success": event.success,
            "outcome": event.outcome,
        }
    else:
        payload: dict[str, str | bool] = {
            "event": "Execution",
            "timestamp": event.timestamp,
            "action_type": event.action_type.value,
            "target": event.target,
            "success": event.success,
            "outcome": event.outcome,
        }

    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(payload) + "\n")
