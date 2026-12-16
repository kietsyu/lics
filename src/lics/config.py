import tomllib

from dataclasses import dataclass
from pathlib import Path
from lics.security.decisions import Decision
from lics.security.actions import ActionType


@dataclass(frozen=True)
class SecurityConfig:
    allowed_roots: tuple[Path, ...]
    protected_paths: tuple[Path, ...]
    log_file: Path
    policies: dict[ActionType, Decision]


def load_security_config(config_file: Path, god_mode: bool = False) -> SecurityConfig:
    with config_file.open("rb") as f:
        data = tomllib.load(f)

    path_section = data["god_mode_paths"] if god_mode else data["paths"]
    policies_section = data["policies"]

    log_file = Path(data["paths"]["log_file"]).expanduser()
    allowed_roots = tuple(Path(allowed) for allowed in path_section["allowed_roots"])
    protected_paths = tuple(Path(protected) for protected in path_section["protected_paths"])
    policies = {
        ActionType(action_type): Decision(decision)
        for action_type, decision in policies_section.items()
    }

    return SecurityConfig(
        allowed_roots=allowed_roots,
        protected_paths=protected_paths,
        log_file=log_file,
        policies=policies
    )
