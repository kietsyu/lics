# Security Architecture (`src/lics/security`)

# Visualising the Security & Execution Model

```text
  [ UNTRUSTED ZONE ]                                      [ TRUSTED ZONE ]
  (Probabilistic AI)                                   (Deterministic Python)

  ┌────────────────┐
  │  User Request  │  "Delete temp.txt in Downloads"
  └───────┬────────┘
          │
          ▼
  ┌────────────────┐
  │   Local LLM    │  (Interprets intent, CANNOT touch OS)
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
  │ • Loads SecurityConfig (config.py / policy.toml)     │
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
  │  └─ Canonicalized & inside allowed_roots ──▶ Pass    │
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
  │  Step 4: Mandatory Audit Log (EVERY exit branch)     │  ◀── Black Box (audit.py)
  │  └─ Append UTC JSONL entry to audit.jsonl            │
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
Like paperwork the model has to fill out at a security station, containing:
- `action_type`: The specific category of operation (defined in `ActionType`).
- `target`: The target file, app, or command.
- `reason`: Why the model wants to perform the action.
- `destination`: The destination for future actions that need both a target/source and a destination (like rename, move, copy,...).

## Policy Engine (`policies.py` — The Law Book)
The paperwork (`ActionProposal`) is checked against the policy table (`DEFAULT_POLICIES`), and the Policy Engine returns a `PolicyResult` with one of three decisions to guide the executor:
- Read-only actions (e.g., `READ_FILE`) -> `ALLOW`
- Blank or invalid target -> `DENY`
- Mutating or sensitive actions (e.g., `DELETE_FILE`) -> `CONFIRM`

### Path Validation (`validate_path(target, allowed_roots, protected_paths)` in `paths.py`)
Architecturally, this is a part of the Policy Engine, but it's the Law Book of system paths (protected paths, allowed paths) - basically what can the `target` be.
- If `target` is within allowed paths, approval is granted, return a `PolicyResult` with `decision=Decision.ALLOW`.
- But if `target` is invalid (symlink to protected paths, file path manipulation attacks, empty,...), `validate_path()` will return a `PolicyResult` with `decision=Decision.DENY`.
The path validation's PolicyResult will not override the Engine Policy. Both of them need to pass in order to grant `Decision.ALLOW` or `Decision.CONFIRM`.

### Visualising Path Validation Module
```
target: str
    │
    ▼
1. Empty Check: not target.strip() ────────────────────────(Yes)───────────▶ DENY
    │ (No)
    ▼
2. Canonicalize: Path(target).expanduser().resolve()
                 (Also canonicalize protected_paths & allowed_roots)
    │
    ▼
3. Blacklist Check (protected_paths — MUST run first)
   Is resolved_target inside /etc, /boot, ~/.ssh, etc.? ──────(Yes)────────▶ DENY
    │ (No)
    ▼
4. Whitelist Check (allowed_roots)
   Is resolved_target inside ~/Downloads, ~/Documents, etc.? ─────(Yes)───▶ ALLOW
    │ (No)
    ▼
5. Default Deny (Outside all allowed roots) ───────────────────────────────▶ DENY
```

## Decisions (`decisions.py`)
Defines the three possible stamps (`Decision`: `ALLOW`, `DENY`, and `CONFIRM`) and the stamped slip (`PolicyResult`) that pairs a decision with a human-readable reason.

## Audit Log (`audit.py`)
- Log template example: `{"timestamp": "2026-12-02T09:39:59.419239+00:00", "action_type": "file.delete", "target": "/home/user/Downloads/deletethis.txt", "decision": "confirm", "approved": true, "outcome": "Target deleted."}`
- Including:
    Time: UTC timezone - Y/M/D -> Time -> Timezone (as in template)
    Action Type: Action Proposal's action type.
    Target: The Action Proposal's target.
    Decision: deny/allow/confirm
    Approved: If Decision is confirm, `approved` is True/False depends on the user confirmation. Else, `approved=None`.
    Outcome: Description of the action.

## Gate Coordinator (`gate.py`)
- The central coordinator that runs every security module in sequence (path validation, policy evaluation, user confirmation, and audit logging) before an action is authorized.
- In other words, this is the connector of every security module.