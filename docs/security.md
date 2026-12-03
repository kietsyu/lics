#Visualising the security model 
```
  [ UNTRUSTED ZONE ]                                      [ TRUSTED ZONE ]
  (Probabilistic AI)                                   (Deterministic Python)

  ┌────────────────┐
  │  User Request  │  "Delete old.zip in Downloads"
  └───────┬────────┘
          │
          ▼
  ┌────────────────┐
  │   Local LLM    │  (Interprets intent, CANNOT touch OS)
  └───────┬────────┘
          │ creates
          ▼
  ┌─────────────────────────────────────────────┐
  │ ActionProposal (frozen=True)                │  ◀── Laminated Paperwork (actions.py)
  │ • action_type: ActionType.DELETE_FILE       │
  │ • target: "/home/username/Downloads/old.zip"│
  │ • reason: "User requested cleanup"          │
  └───────────────────┬─────────────────────────┘
                      │ passed into
                      ▼
  ┌─────────────────────────────────────────────────────────┐
  │ Policy Engine: evaluate(proposal) -> PolicyResult       │  
  │                                                         │
  │  Step 1: Input Validation                               │
  │  └─ Is target empty or whitespace? ──(Yes)──▶ DENY      │
  │                                                         │
  │  Step 2: Path Validation                                │
  │  ├─ target in allowed_roots ──────────────────▶ ALLOW   │
  │  ├─ target in protected_paths/outside paths ──▶ DENY    │  ◀── Security Guard (policies.py)
  │  └─ Path manipulation attacks ────────────────▶ DENY    │
  │                                                         │
  │  Step 3: Rule Table Lookup (dict[ActionType, Decision]) │
  │  ├─ READ_FILE / LIST_DIRECTORY ───────────────▶ ALLOW   │
  │  ├─ RENAME / DELETE / LAUNCH / POWER / SHOW ──▶ CONFIRM │
  │  └─ Not found in table (Default Deny) ────────▶ DENY    │
  └───────────────────┬─────────────────────────────────────┘
                      │ outputs
                      ▼
  ┌─────────────────────────────────────────────────────────┐
  │ PolicyResult (frozen=True)                              │  ◀── Stamped Slip (decisions.py)
  │ • decision: Decision.CONFIRM  (ALLOW | CONFIRM | DENY)  │
  │ • reason: "Deleting files requires user confirmation."  │
  └───────────────────┬─────────────────────────────────────┘
                      │
        ┌─────────────┼─────────────┐
        ▼             ▼             ▼
  [Decision.ALLOW] [Decision.CONFIRM] [Decision.DENY]
        │             │             │
        │             ▼             ▼
        │      Ask User [y/N]   Stop & Report
        │         │       │     Reason to User
        │       (Yes)    (No)
        ▼         ▼       │
  ┌──────────────────┐    ▼
  │  Tool Executor   │  Abort
  │ (Runs real code) │
  └──────────────────┘
```

# Security Architecture

## Action Proposal (`actions.py`)
Like paperwork the model has to fill out at a security station, containing:
- `action_type`: The specific category of operation (defined in `ActionType`).
- `target`: The target file, app, or command.
- `reason`: Why the model wants to perform the action.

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