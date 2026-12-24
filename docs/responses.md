# Response Validation & Dispatch (`src/lics/responses.py`)

## Purpose
`responses.py` is the boundary between untrusted model output (raw JSON text) and the trusted execution pipeline (`execute_proposal` -> `authorize_action`).

## Data Structures
- `ResponseError(ValueError)`: Raised when raw model output fails JSON parsing or schema validation.
- `ValidatedResponse(frozen=True)`: Holds `text: str` and `proposal: ActionProposal | None`.
- `FinalResponse(frozen=True)`: Holds `text: str`, `tool_executed: bool | None` (`None` when no proposal was present), and `tool_output: str | list[str] | None` (`None` on failure, denial, or boolean-only tools).

## `process_raw_response(raw_response: str) -> ValidatedResponse`
Parses `raw_response` as JSON and validates its structure before any tool or security gate runs:
- The root value must be a JSON object (`dict`) containing `"text"` and `"proposal"`.
- `"text"` must be a non-blank `str`.
- `"proposal"` must be `None` or a JSON object (`dict`) with:
  - `"action_type"`: A valid `ActionType` value (e.g., `"file.read"`).
  - `"target"`: A non-blank `str`.
  - `"reason"`: A non-blank `str`.
  - `"destination"`: Required to be a non-blank `str` when `action_type` is `ActionType.RENAME_FILE`; set to `None` for all other actions.
- Any missing key, invalid type, or blank required field raises `ResponseError`.

## `response_handler(response, config, input_function=input, output_function=print) -> FinalResponse`
Dispatches a `ValidatedResponse`:
- If `response.proposal is None`, no tool runs and it returns `FinalResponse(text=response.text, tool_executed=None, tool_output=None)`.
- If `response.proposal` is present, it delegates directly to `execute_proposal()` (ensuring every proposal goes through `authorize_action()` and audit logging) and returns `FinalResponse(text=response.text, tool_executed=tool_run.success, tool_output=tool_run.output)`.
