import json

from typing import cast
from json import JSONDecodeError
from dataclasses import dataclass
from collections.abc import Callable
from lics.security.actions import ActionType, ActionProposal
from lics.tools.registry import execute_proposal
from lics.config import SecurityConfig


class ResponseError(ValueError):
    pass


@dataclass(frozen=True)
class ValidatedResponse:
    text: str
    proposal: ActionProposal | None


@dataclass(frozen=True)
class FinalResponse:
    text: str
    tool_executed: bool | None
    tool_output: str | list[str] | None  


def process_raw_response(raw_response: str) -> ValidatedResponse:
    # Validate response structure
    try:
        response: object = json.loads(raw_response)
    except JSONDecodeError as error:
        raise ResponseError("invalid response's structure") from error

    if not isinstance(response, dict):
        raise ResponseError("invalid response's structure")

    response = cast(dict[str, object], response)
    # Validate "text" key in response
    try:
        text: object = response["text"]
    except KeyError as error:
        raise ResponseError("missing 'text' key in response") from error

    if not isinstance(text, str) or not text.strip():
        raise ResponseError("invalid 'text' field in response")

    # Validate "proposal" key in response
    try:
        raw_proposal: object = response["proposal"]
    except KeyError as error:
        raise ResponseError("missing 'proposal' key in response") from error

    if not isinstance(raw_proposal, dict) and raw_proposal is not None:
        raise ResponseError("invalid 'proposal' field in response")

    if raw_proposal is not None:
        raw_proposal = cast(dict[str, object], raw_proposal)
        # Validate "action_type" field in response["proposal"]
        try:
            action_type = ActionType(raw_proposal["action_type"])
        except (ValueError, TypeError) as error:
            raise ResponseError("invalid 'action_type' field in response['proposal']") from error
        except KeyError as error:
            raise ResponseError("missing 'action_type' key in response['proposal]") from error

        # Validate "target" field in response["proposal"]
        try:
            target: object = raw_proposal["target"]
        except KeyError as error:
            raise ResponseError("missing 'target' key in response['proposal]") from error

        if not isinstance(target, str) or not target.strip():
            raise ResponseError("invalid 'target' field in response['proposal']")

        # Validate "reason" field in response["proposal"]
        try:
            reason: object = raw_proposal["reason"]
        except KeyError as error:
            raise ResponseError("missing 'reason' key in response['proposal]") from error

        if not isinstance(reason, str) or not reason.strip():
            raise ResponseError("invalid 'reason' field in response['proposal']")

        # Validate "destination" field in response["proposal"] for rename file action
        if action_type is ActionType.RENAME_FILE:
            try:
                destination: object = raw_proposal["destination"]
            except KeyError as error:
                raise ResponseError(f"{action_type} requires a non-blank destination string") from error

            if not isinstance(destination, str) or not destination.strip():
                raise ResponseError(f"{action_type} requires a non-blank destination string")
        else:
            destination = None

        proposal = ActionProposal(
            action_type=action_type,
            target=target,
            reason=reason,
            destination=destination
        )
    else:
        proposal = None

    return ValidatedResponse(text=text, proposal=proposal)


def response_handler(
    response: ValidatedResponse,
    config: SecurityConfig,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> FinalResponse:

    if response.proposal is not None:
        tool_run = execute_proposal(
            proposal=response.proposal,
            config=config,
            input_function=input_function,
            output_function=output_function
        )
        tool_executed, tool_output = tool_run.success, tool_run.output
    else:
        tool_executed = None
        tool_output = None

    return FinalResponse(
        text=response.text,
        tool_executed=tool_executed,
        tool_output=tool_output
    )
