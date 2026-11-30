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
  │ Policy Engine: evaluate(proposal) -> PolicyResult       │  ◀── Security Guard (policies.py)
  │                                                         │
  │  Step 1: Input Validation                               │
  │  └─ Is target empty or whitespace? ──(Yes)──▶ DENY      │
  │                                                         │
  │  Step 2: Rule Table Lookup (dict[ActionType, Decision]) │
  │  ├─ READ_FILE / LIST_DIRECTORY ─────────────▶ ALLOW     │
  │  ├─ RENAME / DELETE / LAUNCH / POWER / SHOW ▶ CONFIRM   │
  │  └─ Not found in table (Default Deny) ──────▶ DENY      │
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

## Decisions (`decisions.py`)
Defines the three possible stamps (`Decision`: `ALLOW`, `DENY`, and `CONFIRM`) and the stamped slip (`PolicyResult`) that pairs a decision with a human-readable reason.
