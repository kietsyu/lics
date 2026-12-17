from collections.abc import Callable
from lics.security.actions import ActionProposal


def request_confirmation(
    proposal: ActionProposal,
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> bool:

    if proposal.destination is None:
        output_function(f"""Action type: {proposal.action_type.value}
Target: {proposal.target}
Reason: {proposal.reason}""")
    else:
        output_function(f"""Action type: {proposal.action_type.value}
Target: {proposal.target}
Destination: {proposal.destination}
Reason: {proposal.reason}""")

    try:
        user_confirmation: str = input_function("Approve this action? (This CANNOT be undone) [y/N]: ").lower().strip()
        return True if user_confirmation in {"y", "yes"} else False
    except (KeyboardInterrupt, EOFError):
        return False
