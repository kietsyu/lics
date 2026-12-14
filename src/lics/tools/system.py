import subprocess

from pathlib import Path
from collections.abc import Callable, Mapping
from lics.config import SecurityConfig
from lics.security.gate import authorize_action
from lics.security.actions import ActionProposal, ActionType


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
        output_function("Cannot open app: app not allowed.")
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
    except FileNotFoundError:
        output_function("Cannot open app: launcher not found.")
        return False
    output_function(f"Launched {app}.")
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
    return True
