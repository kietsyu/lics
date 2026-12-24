import subprocess

from pathlib import Path
from collections.abc import Callable, Mapping
from lics.config import SecurityConfig
from lics.security.gate import authorize_action
from lics.security.actions import ActionProposal, ActionType
from lics.security.decisions import Decision
from lics.security.audit import AuditEvent, record_audit_event, ExecutionEvent, record_execution_event


DEFAULT_ALLOWED_APPS = {
    "firefox": ["firefox"],
    "brave": ["brave-origin"],
    "chromium": ["chromium"],
    "terminal": ["foot"]
}


def _authorize(
    proposal: ActionProposal,
    config: SecurityConfig,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> bool:
    if authorize_action(
        proposal=proposal,
        allowed_roots=(Path(),),
        protected_paths=(Path(),),
        log_file=config.log_file,
        policies=config.policies,
        input_function=input_function,
        output_function=output_function
    ):
        return True
    return False


def _log_execution(
    action_type: ActionType,
    target: str,
    config: SecurityConfig,
    success: bool,
    outcome: str,
    destination: str | None = None
) -> None:
    execution_event = ExecutionEvent.create(
        action_type=action_type,
        target=target,
        destination=destination,
        success=success,
        outcome=outcome
    )
    record_execution_event(execution_event, config.log_file)


def launch_application(
    app_name: str,
    reason: str,
    config: SecurityConfig,
    allowed_apps: Mapping[str, list[str]] = DEFAULT_ALLOWED_APPS,
    launcher: Callable[[list[str]], None] | None = None,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> bool:
    app = app_name.strip().lower()
    if app not in allowed_apps:
        error = "Cannot open app: app not allowed."
        output_function(error)
        event = AuditEvent.create(
            action_type=ActionType.LAUNCH_APPLICATION,
            target=app_name,
            decision=Decision.DENY,
            approved=None,
            outcome=error
        )
        record_audit_event(event, config.log_file)
        return False

    proposal = ActionProposal(
        action_type=ActionType.LAUNCH_APPLICATION,
        target=app_name,
        reason=reason
    )
    if not _authorize(
        proposal=proposal,
        config=config,
        input_function=input_function,
        output_function=output_function
    ):
        output_function("Cannot open app: authorization failed.")
        return False

    try:
        if launcher is not None:
            launcher(allowed_apps[app])
        else:
            subprocess.Popen(allowed_apps[app], start_new_session=True)
    except OSError as oserror:
        error = f"Cannot open app: {str(oserror)}."
        output_function(error)
        _log_execution(
            action_type=ActionType.LAUNCH_APPLICATION,
            target=app_name,
            config=config,
            success=False,
            outcome=error
        )
        return False
    successful = f"Launched {app}."
    output_function(successful)
    _log_execution(
        action_type=ActionType.LAUNCH_APPLICATION,
        target=app_name,
        config=config,
        success=True,
        outcome=successful
    )
    return True


def show_command(
    command: str,
    reason: str,
    config: SecurityConfig,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> bool:
    resolved_command = command.strip()
    proposal = ActionProposal(
        action_type=ActionType.SHOW_COMMANDS, 
        target=resolved_command,
        reason=reason
    )
    if not _authorize(
        proposal=proposal,
        config=config,
        input_function=input_function,
        output_function=output_function
    ):
        output_function("Show command denied: authorization failed.")
        return False

    output_function(f"{resolved_command}")
    _log_execution(
        action_type=ActionType.SHOW_COMMANDS,
        target=resolved_command,
        config=config,
        success=True,
        outcome=resolved_command
    )
    return True
