import unittest
import tempfile
import json

from pathlib import Path
from lics.security.gate import authorize_action
from lics.security.decisions import Decision
from lics.security.actions import ActionProposal, ActionType


class TestGate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.base = Path(self._tmp_dir.name)
        self.allowed_roots = self.base / "allowed"
        self.protected_paths = self.base / "protected"
        self.log_file = self.base / "audit.jsonl"

        self.allowed_roots.mkdir()
        self.protected_paths.mkdir()

    def _check_log_file(self, decision: Decision, approved: bool | None, outcome: str) -> None:
        logs = self.log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(logs), 1)
        log = json.loads(logs[0])
        self.assertEqual(log["decision"], decision.value)
        self.assertEqual(log["approved"], approved)
        self.assertEqual(log["outcome"], outcome)
    
    def test_path_denial(self) -> None:
        output: list[str] = []
        proposal = ActionProposal(
            action_type=ActionType.DELETE_FILE,
            target=str(self.protected_paths / "DONOTDELETE.txt"),
            reason="User told to delete some txt files."
        )
        authorization = authorize_action(
            proposal=proposal,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.log_file,
            output_function=output.append
        )
        self.assertFalse(authorization)
        self.assertEqual(len(output), 1)
        self._check_log_file(
            decision=Decision.DENY,
            approved=None,
            outcome="Denied by invalid path."
        )

    def test_policy_denial(self) -> None:
        output: list[str] = []
        proposal = ActionProposal(
            action_type=ActionType.READ_FILE,
            target=str(self.allowed_roots / "readthis.txt"),
            reason="User needs to read the file."
        )
        authorization = authorize_action(
            proposal=proposal,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.log_file,
            policies={ActionType.READ_FILE: Decision.DENY},
            output_function=output.append
        )
        self.assertFalse(authorization)
        self.assertEqual(len(output), 1)
        self._check_log_file(
            decision=Decision.DENY,
            approved=None,
            outcome="Denied according to policy."
        )

    def test_policy_confirm_not_approved(self) -> None:
        output: list[str] = []
        proposal = ActionProposal(
            action_type=ActionType.DELETE_FILE,
            target=str(self.allowed_roots / "DONOTDELETE.txt"),
            reason="User told to delete some txt files."
        )
        authorization = authorize_action(
            proposal=proposal,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.log_file,
            input_function=lambda fake_input: "No",
            output_function=output.append
        )
        self.assertFalse(authorization)
        self.assertEqual(len(output), 1)
        self._check_log_file(
            decision=Decision.CONFIRM,
            approved=False,
            outcome="Denied by user confirmation."
        )

    def test_policy_confirm_approved(self) -> None:
        output: list[str] = []
        proposal = ActionProposal(
            action_type=ActionType.DELETE_FILE,
            target=str(self.allowed_roots / "deletethis.txt"),
            reason="User told to delete some txt files."
        )
        authorization = authorize_action(
            proposal=proposal,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.log_file,
            input_function=lambda fake_input: "yEs",
            output_function=output.append
        )
        self.assertTrue(authorization)
        self.assertEqual(len(output), 1)
        self._check_log_file(
            decision=Decision.CONFIRM,
            approved=True,
            outcome="Approved by user confirmation."
        )

    def test_auto_allow(self) -> None:
        output: list[str] = []
        proposal = ActionProposal(
            action_type=ActionType.LIST_DIRECTORY,
            target=str(self.allowed_roots),
            reason=f"User needs to see all of the objects in {self.allowed_roots}."
        )
        authorization = authorize_action(
            proposal=proposal,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.log_file,
            output_function=output.append
        )
        self.assertTrue(authorization)
        self.assertEqual(len(output), 1)
        self._check_log_file(
            decision=Decision.ALLOW,
            approved=None,
            outcome="Allowed according to policy."
        )

    def test_non_path_action(self) -> None:
        output: list[str] = []
        proposal = ActionProposal(
            action_type=ActionType.SHOW_COMMANDS,
            target="sudo pacman -Syu",
            reason="User want to fully upgrade the system."
        )
        authorization = authorize_action(
            proposal=proposal,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.log_file,
            input_function=lambda fake_input: "Yes",
            output_function=output.append
        )
        self.assertTrue(authorization)
        self.assertEqual(len(output), 1)
        self._check_log_file(
            decision=Decision.CONFIRM,
            approved=True,
            outcome="Approved by user confirmation."
        )

    def test_gate_writes_destination_in_log(self) -> None:
        output: list[str] = []
        proposal = ActionProposal(
            action_type=ActionType.RENAME_FILE,
            target=str(self.allowed_roots / "renamethis.txt"),
            destination=str(self.allowed_roots / "tothis.txt"),
            reason="User needs to rename this file."
        )
        authorization = authorize_action(
            proposal=proposal,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.log_file,
            input_function=lambda fake_input: "Yes",
            output_function=output.append
        )
        self.assertTrue(authorization)
        self.assertEqual(len(output), 1)
        logs = self.log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(logs), 1)
        log = json.loads(logs[0])
        self.assertEqual(log["destination"], str(self.allowed_roots / "tothis.txt"))
        self.assertEqual(log["decision"], Decision.CONFIRM)
        self.assertEqual(log["approved"], True)
        self.assertEqual(log["outcome"], "Approved by user confirmation.")


if __name__ == '__main__':
    unittest.main()
