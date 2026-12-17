# Configuration

## Example configuration

The example file, [policy.example.toml](../config/policy.example.toml), has three sections:

- `[paths]` defines `allowed_roots`, `protected_paths`, and `log_file`.
- `[god_mode_paths]` defines a broader set of allowed roots and protected paths. The loader continues to use `log_file` from `[paths]`.
- `[policies]` maps action types to decisions such as `allow`, `confirm`, and `deny`. Actions without a configured policy are denied.

## Configuration loader

[`load_security_config()`](../src/lics/config.py) returns a `SecurityConfig` containing the allowed roots, protected paths, audit-log path, and action policies. These settings are used by
[`authorize_action()`](../src/lics/security/gate.py). Set `god_mode=True` to load the broader paths from `[god_mode_paths]`.
