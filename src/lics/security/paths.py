from pathlib import Path
from collections.abc import Sequence
from lics.security.decisions import Decision, PolicyResult


def validate_path(
    target: str,
    allowed_roots: Sequence[Path],
    protected_paths: Sequence[Path]
) -> PolicyResult:
    
    if not target.strip():
        return PolicyResult(Decision.DENY, "Target cannot be empty.")

    if Path(target.strip()).expanduser().is_symlink():
        processed_target = Path(target.strip()).expanduser()
        resolved_symlink_path = processed_target.parent.resolve() / processed_target.name
        for path in protected_paths:
            resolved_protected_path = path.expanduser().resolve()
            if resolved_symlink_path.is_relative_to(resolved_protected_path) or processed_target.resolve().is_relative_to(resolved_protected_path):
                return PolicyResult(Decision.DENY, f"Target '{processed_target}' or '{processed_target.resolve()}' is inside protected path '{resolved_protected_path}'.")

        symlink_allowed = any(
            resolved_symlink_path.is_relative_to(root.expanduser().resolve())
            for root in allowed_roots
        )
        target_allowed = any(
            processed_target.resolve().is_relative_to(root.expanduser().resolve())
            for root in allowed_roots
        )
        if symlink_allowed and target_allowed:
            return PolicyResult(Decision.ALLOW, f"Target '{processed_target}' and '{processed_target.resolve()}' are within allowed roots.")

        return PolicyResult(Decision.DENY, f"Target '{processed_target}' or '{processed_target.resolve()}' is outside all allowed roots.")

    else:
        resolved_target = Path(target.strip()).expanduser().resolve()
        for path in protected_paths:
            resolved_protected_path = path.expanduser().resolve()
            if resolved_target.is_relative_to(resolved_protected_path):
                return PolicyResult(Decision.DENY, f"Target '{resolved_target}' is inside protected path '{resolved_protected_path}'.")

        for root in allowed_roots:
            resolved_root = root.expanduser().resolve()
            if resolved_target.is_relative_to(resolved_root):
                return PolicyResult(Decision.ALLOW, f"Target '{resolved_target}' is within allowed root '{resolved_root}'.")

        return PolicyResult(Decision.DENY, f"Target '{resolved_target}' is outside all allowed roots.")
