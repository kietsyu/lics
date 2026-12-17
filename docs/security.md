# Security Architecture

## Planned Security and Execution Model

This diagram shows the intended architecture, including local LLM integration that is not implemented yet. The Python security gate and tool registry are implemented, but no LLM or conversation-to-tool orchestration connects them. The conversational loop is currently a simple echo loop.

```text
  [ UNTRUSTED ZONE ]                                      [ TRUSTED ZONE ]
  (Future local LLM)                                    (Deterministic Python)

  ┌────────────────┐
  │  User Request  │  "Delete temp.txt in Downloads"
  └───────┬────────┘
          │
          ▼
  ┌────────────────┐
  │   Local LLM    │  (Planned: interprets intent, cannot touch OS)
  └───────┬────────┘
          │ creates
          ▼
  ┌──────────────────────────────────────────────────────┐
  │ ActionProposal (frozen=True)                         │  ◀── Paperwork (actions.py)
  │ • action_type: ActionType.DELETE_FILE                │
  │ • target: "/home/username/Downloads/temp.txt"        │
  │ • reason: "User requested cleanup"                   │
  │ • destination: None (used for RENAME_FILE)           │
  └───────────────────┬──────────────────────────────────┘
                      │ passed into
                      ▼
  ┌──────────────────────────────────────────────────────┐
  │ Tool Registry: execute_proposal(proposal, config)    │  ◀── Switchboard (registry.py)
  │ • Uses SecurityConfig (config.py)                    │
  │ • Routes to matching adapter (_handler_*)            │
  │ • Fails closed if action_type is unregistered        │
  └───────────────────┬──────────────────────────────────┘
                      │ calls
                      ▼
  ┌──────────────────────────────────────────────────────┐
  │ Security Gate: authorize_action(...) -> bool         │  ◀── Central Hub (gate.py)
  │                                                      │
  │  Step 1: Path Validation (if in PATH_ACTION)         │
  │  ├─ Non-path actions (LAUNCH/SHOW/POWER) ──▶ Skip    │
  │  ├─ Empty / Protected / Outside roots ─────▶ DENY    │  ◀── Path Guard (paths.py)
  │  └─ Validated path(s) inside allowed roots ─▶ Pass   │
  │                                                      │
  │  Step 2: Policy Engine: evaluate_policy(...)         │  ◀── Law Book (policies.py)
  │  ├─ Empty target ──────────────────────────▶ DENY    │
  │  ├─ READ / LIST / LAUNCH ──────────────────▶ ALLOW   │
  │  ├─ RENAME / DELETE / SHOW / POWER ────────▶ CONFIRM │
  │  └─ Missing from policy table ─────────────▶ DENY    │
  │                                                      │
  │  Step 3: User Confirmation (if Decision.CONFIRM)     │  ◀── Prompt (confirmation.py)
  │  └─ Ask User [y/N] ──(No / Empty)──────────▶ DENY    │
  │                                                      │
  │  Step 4: Authorization audit event                   │  ◀── Audit Log (audit.py)
  │  └─ Append a UTC JSONL event                         │
  └───────────────────┬──────────────────────────────────┘
                      │ returns bool
        ┌─────────────┴─────────────┐
        ▼ (False)                   ▼ (True)
  ┌──────────────────┐      ┌────────────────────────────┐
  │  Abort & Return  │      │ Tool Execution             │  ◀── OS Layer (tools/)
  │ ToolResult(False)│      │ • files.py (read/list/     │
  └──────────────────┘      │   delete/rename)           │
                            │ • system.py (launch/show)  │
                            └─────────────┬──────────────┘
                                          │ returns
                                          ▼
                            ┌────────────────────────────┐
                            │ ToolResult (frozen=True)   │  ◀── Uniform Output (registry.py)
                            │ • success: True            │
                            │ • output: str | list | None│
                            └────────────────────────────┘
```

## Action Proposal (`actions.py`)
An `ActionProposal` describes a requested operation:
- `action_type`: The specific category of operation (defined in `ActionType`).
- `target`: The target file, app, or command.
- `reason`: Why the operation is being requested.
- `destination`: An optional destination path, currently used by rename actions.

## Policy Engine (`policies.py`)
The policy engine checks the proposal against the configured policy table and returns a `PolicyResult`:
- Read, list, and application-launch actions are allowed by default.
- Rename, delete, command-display, and system-power actions require confirmation by default.
- Blank targets and actions without a configured policy are denied.

### Path Validation (`validate_path(target, allowed_roots, protected_paths)` in `paths.py`)
The security gate runs path validation before evaluating the action policy. Path validation returns `ALLOW` or `DENY`; an `ALLOW` result means the path passed this check, not that the requested action is authorized. The action policy may still require confirmation.

- Empty targets are denied.
- A target inside a protected path is denied.
- A regular target must be inside an allowed root.
- For a symlink, both the link entry and its resolved target must be inside allowed roots; either being inside a protected path causes denial.
- Targets outside all allowed roots are denied.

### Path Validation Flow
```
target: str
    │
    ▼
1. Empty check ────────────────────────────────────────────(Yes)───────────▶ DENY
    │ (No)
    ▼
2. Resolve the target
   For symlinks, inspect both the link entry and resolved target
    │
    ▼
3. Protected-path check
   Is the target or symlink entry/target protected? ─────────(Yes)────────▶ DENY
    │ (No)
    ▼
4. Allowed-root check
   Is the regular target allowed, or are both symlink paths allowed?
   ──────────────────────────────────────────────────────────(Yes)────────▶ ALLOW
    │ (No)
    ▼
5. Default deny ──────────────────────────────────────────────────────────▶ DENY
```

## Decisions (`decisions.py`)
`Decision` defines `ALLOW`, `DENY`, and `CONFIRM`. `PolicyResult` pairs a decision with a human-readable reason.

## Audit Log (`audit.py`)
Authorization and execution outcomes are written as separate JSON Lines events. Timestamps use ISO 8601 with the UTC offset.

Example authorization event:

```json
{"event":"Authorization","timestamp":"2026-12-17T13:00:00+00:00","action_type":"file.delete","target":"/home/user/Downloads/example.txt","decision":"confirm","approved":true,"outcome":"Approved by user confirmation."}
```

Example execution event:

```json
{"event":"Execution","timestamp":"2026-12-17T13:00:01+00:00","action_type":"file.delete","target":"/home/user/Downloads/example.txt","success":true,"outcome":"Deleted /home/user/Downloads/example.txt."}
```

Rename events also include a `destination`. For authorization events, `approved` is `true` or `false` when confirmation was requested, and `null` otherwise. Execution events record whether the operation succeeded and its outcome.

## Gate Coordinator (`gate.py`)
Coordinates path validation, policy evaluation, user confirmation, and authorization audit logging.