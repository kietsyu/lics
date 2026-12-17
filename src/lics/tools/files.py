from pathlib import Path
from collections.abc import Callable
from lics.config import SecurityConfig
from lics.security.gate import authorize_action
from lics.security.actions import ActionProposal, ActionType
from lics.security.decisions import Decision
from lics.security.audit import AuditEvent, record_audit_event, ExecutionEvent, record_execution_event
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


def _log_execution(
        action_type: ActionType,
        target: str,
        config: SecurityConfig,
        success: bool,
        outcome: str,
        destination: str | None = None
    ) -> None:
    execution_event = ExecutionEvent.create(
        action_type=action_type,
        target=target,
        destination=destination,
        success=success,
        outcome=outcome
    )
    record_execution_event(execution_event, config.log_file)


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
        error = f"Unable to list {resolved_target}: target is not a directory."
        output_function(error)
        _log_execution(
            action_type=ActionType.LIST_DIRECTORY,
            target=target,
            config=config,
            success=False,
            outcome=error
        )
        return None

    try:
        listing = sorted(item.name for item in resolved_target.iterdir())
    except OSError as oserror:
        error = f"Unable to list: {str(oserror)}."
        output_function(error)
        _log_execution(
            action_type=ActionType.LIST_DIRECTORY,
            target=target,
            config=config,
            success=False,
            outcome=error
        )
        return None
    successful = "Listed successfully"
    output_function(successful)
    _log_execution(
        action_type=ActionType.LIST_DIRECTORY,
        target=target,
        config=config,
        success=True,
        outcome=successful
    )
    return listing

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
        error = f"Unable to read {resolved_target}: target is not a file."
        output_function(error)
        _log_execution(
            action_type=ActionType.READ_FILE,
            target=target,
            config=config,
            success=False,
            outcome=error
        )
        return None

    if max_bytes <= 0:
        error = "Unable to read: read size must be larger than zero."
        _log_execution(
            action_type=ActionType.READ_FILE,
            target=target,
            config=config,
            success=False,
            outcome=error
        )
        output_function(error)
        return None

    try:
        with resolved_target.open("rb") as file:
            raw_content = file.read(max_bytes)
            content = raw_content.decode(encoding="utf-8", errors="replace")
    except OSError as oserror:
        error = f"Unable to read: {str(oserror)}."
        output_function(error)
        _log_execution(
            action_type=ActionType.READ_FILE,
            target=target,
            config=config,
            success=False,
            outcome=error
        )
        return None
    successful = "Read successfully."
    output_function(successful)
    _log_execution(
        action_type=ActionType.READ_FILE,
        target=target,
        config=config,
        success=True,
        outcome=successful
    )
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

    if not Path(target.strip()).expanduser().is_symlink():
        resolved_target = Path(target.strip()).expanduser().resolve()
        if not resolved_target.is_file():
            error = f"Unable to delete {resolved_target}: target is not a file."
            output_function(error)
            _log_execution(action_type=ActionType.DELETE_FILE, target=target, config=config, success=False, outcome=error)
            return False

        try:
            resolved_target.unlink()
        except OSError as oserror:
            error = f"Unable to delete: {str(oserror)}."
            output_function(error)
            _log_execution(action_type=ActionType.DELETE_FILE, target=target, config=config, success=False, outcome=error)
            return False
        successful = f"Deleted {resolved_target}."
        output_function(successful)
        _log_execution(action_type=ActionType.DELETE_FILE, target=target, config=config, success=True, outcome=successful)
        return True

    processed_target = Path(target.strip()).expanduser()
    try:
        processed_target.unlink()
    except OSError as oserror:
        error = f"Unable to delete: {str(oserror)}."
        output_function(error)
        _log_execution(action_type=ActionType.DELETE_FILE, target=target, config=config, success=False, outcome=error)
        return False
    successful = f"Deleted {processed_target}."
    output_function(successful)
    _log_execution(action_type=ActionType.DELETE_FILE, target=target, config=config, success=True, outcome=successful)
    return True


def rename_file(
    source: str,
    destination: str,
    reason: str,
    config: SecurityConfig,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> bool:

    source_path = Path(source.strip()).expanduser()
    destination_path = Path(destination.strip()).expanduser()

    def _log_fail_before_authorization(outcome: str) -> bool:
        event = AuditEvent.create(
            action_type=ActionType.RENAME_FILE,
            target=source,
            destination=destination,
            decision=Decision.DENY,
            approved=None,
            outcome=outcome
        )
        record_audit_event(event, config.log_file)
        output_function(outcome)
        return False

    def _log_fail_execution(outcome: str) -> bool:
        output_function(outcome)
        _log_execution(
            action_type=ActionType.RENAME_FILE,
            target=source,
            destination=destination,
            config=config,
            success=False,
            outcome=outcome
        )
        return False

    if not source.strip():
        return _log_fail_before_authorization("Unable to rename: source cannot be empty.")
    if not destination.strip():
        return _log_fail_before_authorization("Unable to rename: destination cannot be empty.")

    if destination_path.is_symlink() or destination_path.exists():
        return _log_fail_before_authorization("Unable to rename: destination path is already occupied.")

    try:
        destination_path_validation = validate_path(
            destination,
            config.allowed_roots,
            config.protected_paths
        )
        destination_entry = destination_path.parent.resolve() / destination_path.name
    except (OSError, RuntimeError) as error:
        return _log_fail_before_authorization(f"Unable to rename: {error}.")

    if destination_path_validation.decision is Decision.DENY:
        return _log_fail_before_authorization(f"Unable to rename: invalid destination.")

    if not destination_entry.parent.is_dir():
        return _log_fail_before_authorization(f"Unable to rename: destination's directory does not exist.")

    source_is_symlink = source_path.is_symlink()
    if source_is_symlink:
        try:
            symlink_target = source_path.readlink()
            source_parent = source_path.parent.resolve()
        except (OSError, RuntimeError) as error:
            return _log_fail_before_authorization(f"Unable to inspect source symlink: {error}.")

        if not symlink_target.is_absolute() and destination_entry.parent != source_parent:
            return _log_fail_before_authorization("Unable to rename: cannot move a relative symlink's location.")
    else:
        if not source_path.exists():
            return _log_fail_before_authorization("Unable to rename: source target does not exist.")

    output_function(f"Destination: {destination}")
    authorization = _authorize(
        action_type=ActionType.RENAME_FILE,
        target=source,
        destination=destination,
        reason=reason,
        config=config,
        input_function=input_function,
        output_function=output_function
    )
    if not authorization:
        output_function("Unable to rename: authorization failed.")
        return False

    if destination_path.is_symlink() or destination_path.exists():
        return _log_fail_execution("Unable to rename: destination became occupied.")

    try:
        source_validation = validate_path(
            target=source,
            allowed_roots=config.allowed_roots,
            protected_paths=config.protected_paths
        )
    except (OSError, RuntimeError) as error:
        return _log_fail_execution(f"Unable to revalidate source: {error}.")

    if source_validation.decision is Decision.DENY:
        return _log_fail_execution("Unable to rename: source path is no longer allowed.")

    source_is_symlink = source_path.is_symlink()
    if source_is_symlink:
        try:
            symlink_target = source_path.readlink()
            source_parent = source_path.parent.resolve()
        except (OSError, RuntimeError) as error:
            return  _log_fail_execution(f"Unable to inspect source symlink: {error}.")

        if not symlink_target.is_absolute() and source_parent != destination_entry.parent:
            return _log_fail_execution("Unable to rename: cannot move a relative symlink source to another location.")

        source_entry = source_path
    else:
        try:
            source_entry = source_path.resolve()
        except (OSError, RuntimeError) as error:
            return _log_fail_execution(f"Unable to rename: {error}.")

        if not source_entry.is_file():
            return _log_fail_execution(f"Unable to rename {source_entry}: source target is not a file.")

    if not destination_entry.parent.is_dir():
        return _log_fail_execution(f"Unable to rename: destination target's directory does not exist.")

    try:
        source_entry.rename(destination_entry)
    except (OSError, RuntimeError) as error:
        return _log_fail_execution(f"Unable to rename: {error}.")

    successful = f"Renamed {source_entry} to {destination_entry}."
    _log_execution(
        action_type=ActionType.RENAME_FILE,
        target=source,
        destination=destination,
        config=config,
        success=True,
        outcome=successful
    )
    output_function(successful)
    return True
