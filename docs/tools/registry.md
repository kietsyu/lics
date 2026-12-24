# Tool Registry (`src/lics/tools/registry.py`)

## Purpose
The tool registry routes a structured request (`ActionProposal`) to the relevant execution module (`files.py` or `system.py`) and returns a uniform `ToolResult`. The local LLM that is intended to produce these proposals is not implemented yet.

## Core Components

### `ToolResult`
A frozen dataclass (`@dataclass(frozen=True)`) that standardizes all tool outputs:
- `success: bool`: `True` when the handler completes successfully; `False` otherwise. For `show_command`, success means the command was authorized and displayed, not executed.
- `output: str | list[str] | None`: Holds file text (`read_file`), sorted filenames (`list_directory`), the approved command string (`show_command`), or `None` for boolean-only actions (`delete_file`, `rename_file`, `launch_application`) and failures.

### Adapter Functions (`_handler_*`)
Each tool function has a distinct signature (`target`, `app_name`, `command`, or `source` plus `destination`). Private adapters normalize those arguments into a common `ToolHandler` signature:
- `_handler_read_file` & `_handler_list_directory`: Treat any non-`None` return (`""` or `[]` included) as `success=True`.
- `_handler_rename_file`: Passes `proposal.destination` (or `""` if `None`) to `filetool.rename_file`, which validates and logs missing destinations.
- `_handler_show_command`: Maps `proposal.target` to the command.
- `_handler_launch_app`: Maps `proposal.target` to the application name and forwards the optional `launcher` for testability.

### `execute_proposal()`
Looks up `proposal.action_type` in `TOOL_HANDLER`:
- If registered, invokes the matching adapter and returns its `ToolResult`.
- If unregistered (e.g., `ActionType.SYSTEM_POWER`), emits a clear message via `output_function`, records an `ExecutionEvent` with `success=False`, and fails closed (`ToolResult(success=False, output=None)`).
