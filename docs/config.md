# Configuration (`config/policy.example.toml` & `src/lics/config.py`)

## The Configuration file (`policy.example.toml`)
- Has 3 sections: `[paths]`, `[god_mode_paths]`, `[policies]`
- `[paths]` defines `allowed_roots`, `protected_paths`, and `log_file`.
- `[god_mode_paths]` defines broader `allowed_roots` (`~`) and `protected_paths` while sharing `log_file` from `[paths]`.
- `[policies]` is the policy table of Action types: Decisions.

## The Configuration loader (`config.py`)
- `load_security_config` returns a `SecurityConfig` that provides the `allowed_roots`, `protected_paths`, `log_file`, and `policies` to `authorize_action` in `gate.py`.