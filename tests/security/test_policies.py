import unittest

from lics.security.decisions import Decision
from lics.security.actions import ActionType, ActionProposal
from lics.security.policies import evaluate_policy


class TestPolicies(unittest.TestCase):
    def test_allows_configured_read_action(self) -> None:
        proposal = ActionProposal(
            action_type=ActionType.READ_FILE,
            target="/home/user/Downloads/readthis.txt",
            reason="User needs to look into this file quickly."
        )
        policy_result = evaluate_policy(proposal, None)

        self.assertEqual(policy_result.decision, Decision.ALLOW)
        self.assertEqual(policy_result.reason, f"Policy for {proposal.action_type.value} is {policy_result.decision.value}")

    def test_requires_confirmation_for_sensitive_actions(self) -> None:
        proposal = ActionProposal(
                action_type=ActionType.DELETE_FILE,
                target="/home/user/Downloads/deletethis.txt",
                reason="User needs to cleanup unused files."
            )
        policy_result = evaluate_policy(proposal, None)

        self.assertEqual(policy_result.decision, Decision.CONFIRM)
        self.assertEqual(policy_result.reason, f"Policy for {proposal.action_type.value} is {policy_result.decision.value}")

    def test_denies_empty_or_blank_targets(self) -> None:
        proposal = ActionProposal(
            action_type=ActionType.RENAME_FILE,
            target="        ",
            reason="User asks to rename the file."
        )
        policy_result = evaluate_policy(proposal, None)

        self.assertEqual(policy_result.decision, Decision.DENY)
        self.assertEqual(policy_result.reason, "Target cannot be empty.")

    def test_default_denies_unmapped_action(self) -> None:
        proposal = ActionProposal(
            action_type=ActionType.RENAME_FILE,
            target="/home/user/Downloads/renamethis.txt",
            reason="User asks to rename the file."
        )
        policy_result = evaluate_policy(proposal, policies={})

        self.assertEqual(policy_result.decision, Decision.DENY)
        self.assertEqual(policy_result.reason, f"Policy for {proposal.action_type.value} is {policy_result.decision.value}")


if __name__ == '__main__':
    unittest.main()
