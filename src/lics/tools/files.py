from pathlib import Path
from collections.abc import Callable
from lics.config import SecurityConfig
from lics.security.gate import authorize_action
from lics.security.actions import ActionProposal, ActionType
from lics.security.decisions import Decision
from lics.security.audit import AuditEvent, record_audit_event
from lics.security.paths import validate_path


def _authorize(
    action_type: ActionType,
    target: str,
    reason: str,
    config: SecurityConfig,
    destination: str | None = None,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> bool:
    proposal = ActionProposal(
        action_type=action_type,
        target=target,
        reason=reason,
        destination=destination
    )
    return authorize_action(
        proposal=proposal,
        allowed_roots=config.allowed_roots,
        protected_paths=config.protected_paths,
        log_file=config.log_file,
        policies=config.policies,
        input_function=input_function,
        output_function=output_function
    )


def list_directory(
    target: str,
    reason: str,
    config: SecurityConfig,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> list[str] | None:
    authorization = _authorize(
        action_type=ActionType.LIST_DIRECTORY,
        target=target,
        reason=reason,
        config=config,
        input_function=input_function,
        output_function=output_function
    )
    if not authorization:
        output_function("Unable to list: authorization failed.")
        return None
    
    resolved_target = Path(target.strip()).expanduser().resolve()
    if not resolved_target.is_dir():
        output_function(f"Unable to list {resolved_target}: target is not a directory.")
        return None
    
    return sorted(item.name for item in resolved_target.iterdir())


def read_file(
    target: str,
    reason: str,
    config: SecurityConfig,
    max_bytes: int = 32_768,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> str | None:
    authorization = _authorize(
        action_type=ActionType.READ_FILE,
        target=target,
        reason=reason,
        config=config,
        input_function=input_function,
        output_function=output_function
    )
    if not authorization:
        output_function("Unable to read: authorization failed.")
        return None
    
    resolved_target = Path(target.strip()).expanduser().resolve()
    if not resolved_target.is_file():
        output_function(f"Unable to read {resolved_target}: target is not a file.")
        return None

    with resolved_target.open("rb") as file:
        raw_content = file.read(max_bytes)
        content = raw_content.decode(encoding="utf-8", errors="replace")
    return content


def delete_file(
    target: str,
    reason: str,
    config: SecurityConfig,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> bool:
    authorization = _authorize(
        action_type=ActionType.DELETE_FILE,
        target=target,
        reason=reason,
        config=config,
        input_function=input_function,
        output_function=output_function
    )
    if not authorization:
        output_function("Unable to delete: authorization failed.")
        return False
    
    resolved_target = Path(target.strip()).expanduser().resolve()
    if not resolved_target.is_file():
        output_function(f"Unable to delete {resolved_target}: target is not a file.")
        return False

    resolved_target.unlink()
    output_function(f"Deleted {resolved_target}.")
    return True


def rename_file(
    source: str,
    destination: str,
    reason: str,
    config: SecurityConfig,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> bool:

    destination_path_validation = validate_path(
        target=destination,
        allowed_roots=config.allowed_roots,
        protected_paths=config.protected_paths
    )
    if destination_path_validation.decision is Decision.DENY:
        event = AuditEvent.create(
            action_type=ActionType.RENAME_FILE,
            target=source,
            decision=Decision.DENY,
            approved=None,
            outcome="Denied by invalid destination path."
        )
        record_audit_event(event=event, log_path=config.log_file)
        output_function(destination_path_validation.reason)
        output_function("Unable to rename: invalid destination.")
        return False

    output_function(f"Destination: {destination}")
    authorization = _authorize(
        action_type=ActionType.RENAME_FILE,
        target=source,
        reason=reason,
        config=config,
        destination=destination,
        input_function=input_function,
        output_function=output_function
    )
    if not authorization:
        output_function("Unable to rename: authorization failed.")
        return False

    resolved_source = Path(source.strip()).expanduser().resolve()
    if not resolved_source.is_file():
        output_function(f"Unable to rename {resolved_source}: source target is not a file.")
        return False
    
    resolved_destination = Path(destination.strip()).expanduser().resolve()
    if resolved_destination.exists():
        output_function("Unable to rename: destination target already exists.")
        return False
    if not resolved_destination.parent.is_dir():
        output_function("Unable to rename: destination target's directory does not exist.")
        return False

    resolved_source.rename(resolved_destination)
    output_function(f"Renamed {resolved_source} to {resolved_destination}.")
    return True
