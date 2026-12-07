# Filesystem Tools

## Security Contract (`_authorize`)
- Every tool builds an `ActionProposal` with a hardcoded `ActionType` and runs `authorize_action()` (checking path boundaries, action policy, user confirmation if needed, and writing an `AuditEvent`) before touching disk.

## Tools

### `list_directory()`
- Validates `.is_dir()` and returns deterministically sorted entry names (`list[str] | None`).

### `read_file()`
- Validates `.is_file()`, caps reads at `max_bytes` (32 KiB default) to protect LLM context limits, and decodes UTF-8 with `errors="replace"` so binary files never crash the process.

### `delete_file()`
- Validates `.is_file()` (refuses directories—no recursive deletion) and calls `Path.unlink()` before reporting success.

### `rename_file()`
- Takes 2 paths: `source` and `destination`.
- Source: Validates `.is_file()`
- Destination: Validates `.exists()`, `validate_path()` and add log if deny, `.parent.is_dir()` checks if the folder contained the destination exists.
- If authorization and source/destination validations pass, call `source.rename(destination)` before reporting success.
