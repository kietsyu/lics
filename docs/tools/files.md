# Filesystem Tools

## Security Contract (`_authorize`)
- Each tool creates an `ActionProposal` and uses `authorize_action()` to check path boundaries, action policy, and any required user confirmation. Tools may perform non-mutating validation before authorization; the requested filesystem change occurs only after authorization succeeds.

## Tools

### `list_directory()`
- Validates `.is_dir()` and returns deterministically sorted entry names (`list[str] | None`).

### `read_file()`
- Requires a file, reads at most `max_bytes` (32 KiB by default), and decodes UTF-8 with `errors="replace"` so invalid UTF-8 bytes are replaced rather than raising a decoding error.
- Requires `max_bytes` to be at least 1; zero or negative values are rejected with an error and logged as failed executions.

### `delete_file()`
- Refuses directory targets; it does not perform recursive deletion. For a symlink, it removes the link itself without following it, leaving the target untouched. Path validation checks both the link and its resolved target.

### `rename_file()`
- Takes a `source` path and a `destination` path.
- The source must pass path validation and refer to a file or symlink. A symlink is renamed as a link; its target is not renamed. Relative symlinks cannot be moved to a different directory because that could change their meaning.
- The destination must be allowed, unoccupied, and have an existing parent directory. Existing files, directories, and symlinks are rejected.
- The operation requires authorization and any confirmation specified by policy. On success, the source is renamed to the destination.
