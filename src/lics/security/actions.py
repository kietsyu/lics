from enum import StrEnum
from dataclasses import dataclass


class ActionType(StrEnum):
    READ_FILE = "file.read"
    LIST_DIRECTORY = "file.list"
    RENAME_FILE = "file.rename"
    DELETE_FILE = "file.delete"
    LAUNCH_APPLICATION = "application.launch"
    SHOW_COMMANDS = "command.show"
    SYSTEM_POWER = "system.power"


@dataclass(frozen=True)
class ActionProposal:
    action_type: ActionType
    target: str
    reason: str
    destination: str | None = None
