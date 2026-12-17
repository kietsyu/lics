import unittest

from dataclasses import FrozenInstanceError
from lics.security.decisions import Decision, PolicyResult
from lics.security.actions import ActionType, ActionProposal


class TestSecurityModels(unittest.TestCase):
    def test_action_proposal_stores_fields(self) -> None:
        proposal = ActionProposal(
            action_type=ActionType.READ_FILE,
            target="/home/user/Downloads/test.txt",
            reason="User asked to summarize last notes."
        )

        self.assertEqual(proposal.action_type, ActionType.READ_FILE)
        self.assertEqual(proposal.target, "/home/user/Downloads/test.txt")
        self.assertEqual(proposal.reason, "User asked to summarize last notes.")

    def test_action_proposal_is_immutable(self) -> None:
        proposal = ActionProposal(
            action_type=ActionType.DELETE_FILE,
            target="/home/user/Downloads/test_delete.txt",
            reason="Clean up unused file."
        )

        with self.assertRaises(FrozenInstanceError):
            proposal.target = "/home/user/.ssh/id_rsa" # type: ignore

    def test_policy_result_is_immutable(self) -> None:
        result = PolicyResult(
            decision=Decision.DENY,
            reason="Cannot delete system file."
            )

        with self.assertRaises(FrozenInstanceError):
            result.decision = Decision.ALLOW # type: ignore


if __name__ == '__main__':
    unittest.main()
