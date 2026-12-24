# System Tools

## Launch Apps (`launch_application()`)
- Trims whitespace and converts the requested application name to lowercase before checking it against the application allowlist.
- Non-allowlisted applications are denied, printed via `output_function`, and recorded as a `Decision.DENY` `AuditEvent`.
- Launches only allowlisted applications. After authorization succeeds, it records an `ExecutionEvent` indicating whether the launch attempt succeeded or failed.

## Show Command (`show_command()`)
- Trims whitespace from the command, requests authorization according to policy, displays the command after authorization succeeds, and records an `ExecutionEvent`.
- Displays the command only; it does not execute it.
