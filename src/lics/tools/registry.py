import lics.tools.files as filetool
import lics.tools.system as systemtool

from dataclasses import dataclass
from collections.abc import Callable
from lics.security.actions import ActionProposal, ActionType
from lics.security.audit import ExecutionEvent, record_execution_event
from lics.config import SecurityConfig


@dataclass(frozen=True)
class ToolResult:
    success: bool
    output: str | list[str] | None

Launcher = Callable[[list[str]], None]


def _handler_list_directory(
    proposal: ActionProposal,
    config: SecurityConfig,
    input_function: Callable[[str], str],
    output_function: Callable[[str], None],
    launcher: Launcher | None = None
) -> ToolResult:
    list_result = filetool.list_directory(
        target=proposal.target,
        reason=proposal.reason,
        config=config,
        input_function=input_function,
        output_function=output_function
    )
    return ToolResult(success=list_result is not None, output=list_result)


def _handler_read_file(
    proposal: ActionProposal,
    config: SecurityConfig,
    input_function: Callable[[str], str],
    output_function: Callable[[str], None],
    launcher: Launcher | None = None
) -> ToolResult:
    reading_result = filetool.read_file(
        target=proposal.target.strip(),
        reason=proposal.reason,
        config=config,
        input_function=input_function,
        output_function=output_function
    )
    return ToolResult(success=reading_result is not None, output=reading_result)


def _handler_delete_file(
    proposal: ActionProposal,
    config: SecurityConfig,
    input_function: Callable[[str], str],
    output_function: Callable[[str], None],
    launcher: Launcher | None = None
) -> ToolResult:
    delete_result = filetool.delete_file(
        target=proposal.target,
        reason=proposal.reason,
        config=config,
        input_function=input_function,
        output_function=output_function
    )
    return ToolResult(success=delete_result, output=None)


def _handler_rename_file(
    proposal: ActionProposal,
    config: SecurityConfig,
    input_function: Callable[[str], str],
    output_function: Callable[[str], None],
    launcher: Launcher | None = None
) -> ToolResult:
    rename_result = filetool.rename_file(
        source=proposal.target,
        destination=proposal.destination if proposal.destination else "",
        reason=proposal.reason,
        config=config,
        input_function=input_function,
        output_function=output_function
    )
    return ToolResult(success=rename_result, output=None)


def _handler_show_command(
    proposal: ActionProposal,
    config: SecurityConfig,
    input_function: Callable[[str], str],
    output_function: Callable[[str], None],
    launcher: Launcher | None = None
) -> ToolResult:
    show_result = systemtool.show_command(
        command=proposal.target,
        reason=proposal.reason,
        config=config,
        input_function=input_function,
        output_function=output_function
    )
    return ToolResult(success=show_result, output=proposal.target.strip() if show_result else None)


def _handler_launch_app(
    proposal: ActionProposal,
    config: SecurityConfig,
    input_function: Callable[[str], str],
    output_function: Callable[[str], None],
    launcher: Launcher | None = None
) -> ToolResult:
    launch_result = systemtool.launch_application(
        app_name=proposal.target,
        reason=proposal.reason,
        config=config,
        launcher=launcher,
        input_function=input_function,
        output_function=output_function
    )
    return ToolResult(success=launch_result, output=None)


ToolHandler = Callable[[ActionProposal, SecurityConfig, Callable[[str], str], Callable[[str], None], Launcher | None], ToolResult]

TOOL_HANDLER: dict[ActionType, ToolHandler] = {
    ActionType.READ_FILE: _handler_read_file,
    ActionType.DELETE_FILE: _handler_delete_file,
    ActionType.LIST_DIRECTORY: _handler_list_directory,
    ActionType.RENAME_FILE: _handler_rename_file,
    ActionType.SHOW_COMMANDS: _handler_show_command,
    ActionType.LAUNCH_APPLICATION: _handler_launch_app,
}


def execute_proposal(
    proposal: ActionProposal,
    config: SecurityConfig,
    launcher: Launcher | None = None,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print,
) -> ToolResult:
    handler = TOOL_HANDLER.get(proposal.action_type)
    if handler is None:
        output = f"No tool registered for action: {proposal.action_type.value}."
        event = ExecutionEvent.create(
            action_type=proposal.action_type,
            target=proposal.target,
            destination=proposal.destination,
            success=False,
            outcome=output
        )
        output_function(output)
        record_execution_event(event, config.log_file)
        return ToolResult(success=False, output=None)

    return handler(proposal, config, input_function, output_function, launcher)
