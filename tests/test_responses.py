import unittest
import json

from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from lics.responses import ResponseError, ValidatedResponse, FinalResponse, process_raw_response, response_handler
from lics.security.actions import ActionProposal, ActionType
from lics.security.decisions import Decision
from lics.config import SecurityConfig
from lics.security.policies import DEFAULT_POLICIES


class TestResponses(unittest.TestCase):
    # Raw responses processing tests
    # Successful
    def test_text_only(self) -> None:
        raw_response = '{"text": "Hello, how can I help you?", "proposal": null}'
        response = process_raw_response(raw_response)
        self.assertEqual(response.text, "Hello, how can I help you?")
        self.assertIsNone(response.proposal)

    def test_text_and_proposal_no_destination(self) -> None:
        raw_response = '{"text": "I will check the home folder.",' \
                        '"proposal": {"action_type": "file.list",' \
                                    '"target": "/home/kiet",' \
                                    '"reason": "User needs to check his home dir.",' \
                                    '"destination": null}}'
        response = process_raw_response(raw_response)
        self.assertEqual(response.text, "I will check the home folder.")
        self.assertEqual(
            response.proposal,
            ActionProposal(
                action_type=ActionType.LIST_DIRECTORY,
                target="/home/kiet",
                reason="User needs to check his home dir.",
                destination=None
            )
        )

    def test_text_and_proposal_requires_destination(self) -> None:
        raw_response = '{"text": "Renaming renamethis.txt...",' \
                        '"proposal": {"action_type": "file.rename",' \
                                    '"target": "/home/kiet/renamethis.txt",' \
                                    '"reason": "User needs to rename a file.",' \
                                    '"destination": "/home/kiet/tothis.txt"}}'
        response = process_raw_response(raw_response)
        self.assertEqual(response.text, "Renaming renamethis.txt...")
        self.assertEqual(
            response.proposal,
            ActionProposal(
                action_type=ActionType.RENAME_FILE,
                target="/home/kiet/renamethis.txt",
                reason="User needs to rename a file.",
                destination="/home/kiet/tothis.txt"
            )
        )

    # Unsuccessful
    def test_error(self) -> None:
        fake_pairs: list[tuple[str, str]] = [
            # Malformed, invalid JSON
            ('{this is not good..', "invalid response's structure"),
            ('["abc", 123]', "invalid response's structure",),
            ('null', "invalid response's structure"),
            # Missing, invalid "text"
            ('{"proposal": null}', "missing 'text' key in response"),
            ('{"text": 123, "proposal": null}', "invalid 'text' field in response"),
            ('{"text": "    ", "proposal": null}', "invalid 'text' field in response"),
            # Missing, invalid "proposal"
            ('{"text": "Hello"}', "missing 'proposal' key in response"),
            ('{"text": "Hello", "proposal": [123, "abc"]}', "invalid 'proposal' field in response"),
            # Missing, invalid "action_type"
            ('{"text": "Hi", "proposal": {"target": "a.txt", "reason": "User request."}}', "missing 'action_type' key in response['proposal]"),
            ('{"text": "Hi", "proposal": {"action_type": null, "target": "a.txt", "reason": "User request."}}', "invalid 'action_type' field in response['proposal']"),
            ('{"text": "Hi", "proposal": {"action_type": 123, "target": "a.txt", "reason": "User request."}}', "invalid 'action_type' field in response['proposal']"),
            ('{"text": "Hi", "proposal": {"action_type": "ActionType.DELETE_FILE", "target": "a.txt", "reason": "User request."}}', "invalid 'action_type' field in response['proposal']"),
            # Missing, invalid "target"
            ('{"text": "Hi", "proposal": {"action_type": "file.read", "reason": "User request."}}', "missing 'target' key in response['proposal]",),
            ('{"text": "Hi", "proposal": {"action_type": "file.read", "target": 123, "reason": "User request."}}', "invalid 'target' field in response['proposal']"),
            ('{"text": "Hi", "proposal": {"action_type": "file.read", "target": null, "reason": "User request."}}', "invalid 'target' field in response['proposal']"),
            # Missing, invalid "reason"
            ('{"text": "Hi", "proposal": {"action_type": "file.read", "target": "a.txt"}}', "missing 'reason' key in response['proposal]"),
            ('{"text": "Hi", "proposal": {"action_type": "file.read", "target": "a.txt", "reason": null}}', "invalid 'reason' field in response['proposal']"),
            ('{"text": "Hi", "proposal": {"action_type": "file.read", "target": "a.txt", "reason": 123}}', "invalid 'reason' field in response['proposal']"),
            # Missing, invalid "destination"
            ('{"text": "Hi", "proposal": {"action_type": "file.rename", "target": "a.txt", "reason": "User request."}}', "file.rename requires a non-blank destination string"),
            ('{"text": "Hi", "proposal": {"action_type": "file.rename", "target": "a.txt", "reason": "User request.", "destination": 123}}', "file.rename requires a non-blank destination string"),
            ('{"text": "Hi", "proposal": {"action_type": "file.rename", "target": "a.txt", "reason": "User request.", "destination": "   "}}', "file.rename requires a non-blank destination string"),
        ]
        for fake_pair in fake_pairs:
            with self.subTest(fake_pair=fake_pair):
                with self.assertRaises(ResponseError) as error:
                    process_raw_response(fake_pair[0])
                self.assertEqual(str(error.exception), fake_pair[1])

    # Response handler tests
    # Successful
    def setUp(self) -> None:
        # Temporary files set up
        self._tmp_dir = TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.base = Path(self._tmp_dir.name)
        self.allowed_roots = self.base / "allowed"
        self.protected_paths = self.base / "protected"
        self.allowed_roots.mkdir()
        self.protected_paths.mkdir()

        self.file_read = self.allowed_roots / "a.txt"
        self.file_read.write_text("abcdefgh")
        self.file_read_protected = self.protected_paths / "b.txt"
        self.file_read_protected.write_text("abc")

        self.file_rename = self.allowed_roots / "c.txt"
        self.rename_destination = self.allowed_roots / "renamedc.txt"
        self.file_rename.touch()

        self.file_delete = self.allowed_roots / "d.txt"
        self.file_delete.touch()

        # Config
        self.log_file = self.base / "audit.jsonl"
        self.config = SecurityConfig(
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.log_file,
            policies=DEFAULT_POLICIES
        )

    def _check_authorization_log(
        self,
        exec_log: bool,
        decision: Decision,
        approved: bool | None,
        destination: str | None = None,
        log_number: int | None = None
    ) -> None:
        logs = self.log_file.read_text(encoding="utf-8").splitlines()

        if log_number is None:
            if exec_log:
                self.assertEqual(len(logs), 2)
                authorization_log = json.loads(logs[-2])
            else:
                self.assertEqual(len(logs), 1)
                authorization_log = json.loads(logs[-1])
        else:
            if exec_log:
                self.assertEqual(len(logs), log_number*2)
                authorization_log = json.loads(logs[-2])
            else:
                self.assertEqual(len(logs), log_number)
                authorization_log = json.loads(logs[-1])

        self.assertEqual(authorization_log["event"], "Authorization")
        self.assertEqual(authorization_log["decision"], decision.value)
        self.assertEqual(authorization_log["approved"], approved)

        if destination is not None:
            self.assertEqual(authorization_log["destination"], destination)

    def _check_execution_log(self, success: bool, outcome: str) -> None:
        logs = self.log_file.read_text(encoding="utf-8").splitlines()
        execution_log = json.loads(logs[-1])
        self.assertEqual(execution_log["event"], "Execution")
        self.assertEqual(execution_log["success"], success)
        self.assertEqual(execution_log["outcome"], outcome)

    def _handler(
        self,
        response: ValidatedResponse,
        input_function: Callable[[str], str] = input,
        output_function: Callable[[str], None] = print
    ) -> FinalResponse:
        return response_handler(
            response=response,
            config=self.config,
            input_function=input_function,
            output_function=output_function
        )

    def test_response_handler_success(self) -> None:
        outputs: list[str] = []
        final_response = self._handler(
            response=ValidatedResponse(
                text="This is the file's content:",
                proposal=ActionProposal(
                    action_type=ActionType.READ_FILE,
                    target=str(self.file_read),
                    reason="User wants to view this file."
                )
            ),
            output_function=outputs.append
        )
        self.assertEqual(final_response.text, "This is the file's content:")
        self.assertTrue(final_response.tool_executed)
        self.assertEqual(final_response.tool_output, "abcdefgh")
        self._check_authorization_log(
            exec_log=True,
            decision=Decision.ALLOW,
            approved=None
        )
        self._check_execution_log(success=True, outcome=outputs[-1])

    def test_response_handler_no_proposal(self) -> None:
        final_response = self._handler(response=ValidatedResponse(text="Hi", proposal=None))
        self.assertEqual(final_response.text, "Hi")
        self.assertIsNone(final_response.tool_executed)
        self.assertIsNone(final_response.tool_output)
        self.assertFalse(self.log_file.exists())

    def test_response_handler_failed_path(self) -> None:
        outputs: list[str] = []
        final_response = self._handler(
            response=ValidatedResponse(
                text="This is the file's content:",
                proposal=ActionProposal(
                    action_type=ActionType.READ_FILE,
                    target=str(self.file_read_protected),
                    reason="User wants to view this file."
                )
            ),
            output_function=outputs.append
        )
        self.assertEqual(final_response.text, "This is the file's content:")
        self.assertFalse(final_response.tool_executed)
        self.assertIsNone(final_response.tool_output)
        self._check_authorization_log(
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )

    def test_response_handler_user_approved(self) -> None:
        outputs: list[str] = []
        final_response = self._handler(
            response=ValidatedResponse(
                text="Deleting...",
                proposal=ActionProposal(
                    action_type=ActionType.DELETE_FILE,
                    target=str(self.file_delete),
                    reason="User wants to delete this file.",
                )
            ),
            input_function=lambda fake_input: "Yes   ",
            output_function=outputs.append
        )
        self.assertEqual(final_response.text, "Deleting...")
        self.assertTrue(final_response.tool_executed)
        self.assertIsNone(final_response.tool_output)
        self._check_authorization_log(
            exec_log=True,
            decision=Decision.CONFIRM,
            approved=True
        )
        self._check_execution_log(success=True, outcome=f"Deleted {str(self.file_delete)}.")
        self.assertFalse(self.file_delete.exists())

    def test_response_handler_user_rejected(self) -> None:
        outputs: list[str] = []
        final_response = self._handler(
            response=ValidatedResponse(
                text="Renaming...",
                proposal=ActionProposal(
                    action_type=ActionType.RENAME_FILE,
                    target=str(self.file_rename),
                    destination=str(self.rename_destination),
                    reason="User wants to rename this file.",
                )
            ),
            input_function=lambda fake_input: "No",
            output_function=outputs.append
        )
        self.assertEqual(final_response.text, "Renaming...")
        self.assertFalse(final_response.tool_executed)
        self.assertIsNone(final_response.tool_output)
        self._check_authorization_log(
            destination=str(self.rename_destination),
            exec_log=False,
            decision=Decision.CONFIRM,
            approved=False
        )
        self.assertTrue(self.file_rename.exists())
        self.assertFalse(self.rename_destination.exists())
