from collections.abc import Sequence, Callable
from pathlib import Path
from lics.security.decisions import Decision
from lics.security.actions import ActionProposal, ActionType
from lics.security.paths import validate_path
from lics.security.audit import AuditEvent, record_audit_event
from lics.security.confirmation import request_confirmation
from lics.security.policies import evaluate_policy


PATH_ACTION: frozenset[ActionType] = frozenset(
    {
        ActionType.LIST_DIRECTORY,
        ActionType.READ_FILE,
        ActionType.DELETE_FILE,
        ActionType.RENAME_FILE
    }
)


def authorize_action(
    proposal: ActionProposal,
    allowed_roots: Sequence[Path],
    protected_paths: Sequence[Path],
    log_file: Path,
    policies: dict[ActionType, Decision] | None = None,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print,
) -> bool:

    def _log(decision: Decision, approved: bool | None, outcome: str) -> None:
        log_event = AuditEvent.create(
            action_type=proposal.action_type,
            target=proposal.target,
            destination=proposal.destination,
            decision=decision,
            approved=approved,
            outcome=outcome
        )
        record_audit_event(event=log_event, log_path=log_file)

    if proposal.action_type in PATH_ACTION:
        path_result = validate_path(
            target=proposal.target,
            allowed_roots=allowed_roots,
            protected_paths=protected_paths,
        )
        if path_result.decision is Decision.DENY:
            output_function(path_result.reason)
            _log(
                decision=path_result.decision,
                approved=None,
                outcome="Denied by invalid path."
            )
            return False

    policy_result = evaluate_policy(
        proposal=proposal,
        policies=policies
    )
    if policy_result.decision is Decision.DENY:
        output_function(policy_result.reason)
        _log(
            decision=policy_result.decision,
            approved=None,
            outcome="Denied according to policy."
        )
        return False

    elif policy_result.decision is Decision.CONFIRM:
        approved = request_confirmation(
            proposal=proposal,
            input_function=input_function,
            output_function=output_function
        )
        
        if not approved:
            _log(
                decision=policy_result.decision,
                approved=approved,
                outcome="Denied by user confirmation."
            )
            return False
        
        else:
            _log(
                decision=policy_result.decision,
                approved=approved,
                outcome="Approved by user confirmation."
            )
            return True

    if policy_result.decision is Decision.ALLOW:
        output_function(policy_result.reason)
        _log(
            decision=policy_result.decision,
            approved=None,
            outcome="Allowed according to policy."
        )
        return True

    _log(
        decision=Decision.DENY,
        approved=None,
        outcome=f"Unhandled policy result: {policy_result.decision}."
    )
    return False
