# System Tools

## Launch Apps (`launch_application()`)
- Trims whitespace and converts the requested application name to lowercase before checking it against the application allowlist.
- Launches only allowlisted applications. After authorization succeeds, it records whether the launch attempt succeeded or failed.

## Show Command (`show_command()`)
- Trims whitespace from the command, requests authorization according to policy, and displays the command after authorization succeeds.
- Displays the command only; it does not execute it.
