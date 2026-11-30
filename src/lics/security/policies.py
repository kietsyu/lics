from lics.security.actions import ActionType, ActionProposal
from lics.security.decisions import Decision, PolicyResult


DEFAULT_POLICIES: dict[ActionType, Decision] = {
    #ALLOW
    ActionType.READ_FILE: Decision.ALLOW,
    ActionType.LIST_DIRECTORY: Decision.ALLOW,
    ActionType.LAUNCH_APPLICATION: Decision.ALLOW,

    #CONFIRM
    ActionType.DELETE_FILE: Decision.CONFIRM,
    ActionType.SYSTEM_POWER: Decision.CONFIRM,
    ActionType.RENAME_FILE: Decision.CONFIRM,
    ActionType.SHOW_COMMANDS: Decision.CONFIRM,
}


def evaluate_policy(proposal: ActionProposal, policies: dict[ActionType, Decision] | None = None) -> PolicyResult:
    active_policies = DEFAULT_POLICIES if policies is None else policies
    
    if not proposal.target.strip():
        return PolicyResult(Decision.DENY, "Target cannot be empty.")
    else:
        decision = active_policies.get(proposal.action_type, Decision.DENY)
        return PolicyResult(decision, f"Policy for {proposal.action_type.value} is {decision.value}")
