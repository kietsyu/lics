import unittest

from lics.security.actions import ActionProposal, ActionType
from lics.security.confirmation import request_confirmation


class TestConfirmation(unittest.TestCase):
    def _sample_proposal(self) -> ActionProposal:
        return ActionProposal(
            action_type=ActionType.DELETE_FILE,
            target="/home/user/Downloads/deletethis.txt",
            reason="User clean up unused files."
        )

    def test_approved_and_proposal_summary(self) -> None:
        proposal = self._sample_proposal()

        for approval in ["y", "YEs", " y ", " yeS "]:
            with self.subTest(answer=approval):
                output: list[str] = []
                confirmation = request_confirmation(
                    proposal=proposal,
                    input_function=lambda _user_approval: approval,
                    output_function=output.append
                )

                self.assertTrue(confirmation)
                self.assertEqual(
                    output,
                    [
                        "Action type: file.delete\n"
                        "Target: /home/user/Downloads/deletethis.txt\n"
                        "Reason: User clean up unused files."
                    ]
                )

    def test_denies_no_and_invalid_inputs(self) -> None:
        proposal = self._sample_proposal()
        
        for denial in ["n", "No", "", " ", "abc"]:
            with self.subTest(answer=denial):
                confirmation = request_confirmation(
                    proposal=proposal,
                    input_function=lambda _user_denial: denial,
                    output_function=lambda _msg: None
                )
                self.assertFalse(confirmation)

    def test_denies_exceptions(self) -> None:
        proposal = self._sample_proposal()

        for error in (KeyboardInterrupt, EOFError):
            with self.subTest(answer=error):
                def raise_error(_user_error: str) -> str:
                    raise error
                confirmation = request_confirmation(
                    proposal=proposal,
                    input_function=raise_error,
                    output_function=lambda _msg: None
                )
                self.assertFalse(confirmation)


if __name__ == '__main__':
    unittest.main()
