# Tool Registry (`src/lics/tools/registry.py`)

## Purpose
The Tool Registry acts as LICS's central switchboard between the LLM's structured intent (`ActionProposal`) and the individual execution modules (`files.py` and `system.py`), returning a uniform `ToolResult` regardless of which tool ran.

## Core Components

### `ToolResult`
A frozen dataclass (`@dataclass(frozen=True)`) that standardizes all tool outputs:
- `success: bool`: `True` when the action was authorized and executed cleanly; `False` otherwise.
- `output: str | list[str] | None`: Holds file text (`read_file`), sorted filenames (`list_directory`), the approved command string (`show_command`), or `None` for boolean-only actions (`delete_file`, `rename_file`, `launch_application`) and failures.

### Adapter Functions (`_handler_*`)
Each tool function has a distinct signature (`target`, `app_name`, `command`, or `source` + `destination`). Lightweight private adapters normalize those arguments into a single `ToolHandler` signature:
- `_handler_read_file` & `_handler_list_directory`: Treat any non-`None` return (`""` or `[]` included) as `success=True`.
- `_handler_rename_file`: Fails closed immediately if `proposal.destination` is missing or whitespace before calling `filetool.rename_file`.
- `_handler_show_command` & `_handler_launch_app`: Map `proposal.target` to `command` and `app_name`, forwarding `launcher` for testability.

### `execute_proposal()`
Looks up `proposal.action_type` in `TOOL_HANDLER`:
- If registered, invokes the matching adapter and returns its `ToolResult`.
- If unregistered (e.g., `ActionType.SYSTEM_POWER`), emits a clear message via `output_function` and fails closed (`ToolResult(success=False, output=None)`).
