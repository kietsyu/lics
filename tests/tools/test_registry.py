import unittest
import tempfile

from pathlib import Path
from collections.abc import Callable
from lics.config import SecurityConfig
from lics.tools.registry import ToolResult, execute_proposal
from lics.security.actions import ActionType, ActionProposal
from lics.security.policies import DEFAULT_POLICIES


Launcher = Callable[[list[str]], None] | None

class TestRegistry(unittest.TestCase):
    def setUp(self) -> None:
        # Temporary files set up
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.base = Path(self._tmp_dir.name)
        self.allowed_roots = self.base / "allowed"
        self.protected_paths = self.base / "protected"
        self.allowed_roots.mkdir()
        self.protected_paths.mkdir()

        self.tmp_read_success = self.allowed_roots / "ReadTestSuccess.txt"
        self.tmp_empty_file = self.allowed_roots / "Empty.txt"
        self.tmp_read_unsuccessful = self.protected_paths / "CantRead.txt"
        self.tmp_read_success.write_text(
            """This is for testing
More lines for testing."""
        )
        self.tmp_empty_file.touch()
        self.tmp_read_unsuccessful.touch()

        self.tmp_list_success = self.allowed_roots / "ListSuccess"
        self.tmp_empty_dir = self.allowed_roots / "Empty"
        self.tmp_list_unsuccessful = self.protected_paths / "CantList"
        self.tmp_list_1 = self.tmp_list_success / "b.txt"
        self.tmp_list_2 = self.tmp_list_success / "a.txt"
        self.tmp_list_success.mkdir()
        self.tmp_empty_dir.mkdir()
        self.tmp_list_unsuccessful.mkdir()
        self.tmp_list_1.touch()
        self.tmp_list_2.touch()

        self.tmp_delete_success = self.allowed_roots / "DeleteThis.txt"
        self.tmp_delete_unsuccessful = self.protected_paths / "CantDelete.txt"
        self.tmp_delete_success.touch()
        self.tmp_delete_unsuccessful.touch()

        self.tmp_source_success = self.allowed_roots / "RenameThis.txt"
        self.tmp_destination_success = self.allowed_roots / "ToThis.txt"
        self.tmp_source_unsuccessful = self.protected_paths / "CantRenameThis.txt"
        self.tmp_source_unsuccessful_1 = self.protected_paths / "CantRenameThis.txt"
        self.tmp_destination_unsuccessful = self.protected_paths / "CantToThis.txt"
        self.tmp_source_success.touch()
        self.tmp_source_unsuccessful.touch()
        self.tmp_source_unsuccessful_1.touch()

        # Config
        self.config_file = self.base / "audit.jsonl"
        self.config = SecurityConfig(
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.config_file,
            policies=DEFAULT_POLICIES
        )

    def _propose_execute(
        self,
        action_type: ActionType,
        target: str,
        reason: str,
        destination: str | None = None,
        launcher: Launcher = None,
        input_function: Callable[[str], str] = input,
        output_function: Callable[[str], None] = print,
    ) -> ToolResult:
        proposal = ActionProposal(
            action_type=action_type,
            target=target,
            reason=reason,
            destination=destination
        )
        return execute_proposal(
            proposal=proposal,
            config=self.config,
            launcher=launcher,
            input_function=input_function,
            output_function=output_function
        )

    def test_read_success(self) -> None:
        output_msg: list[str] = []
        read_result = self._propose_execute(
            action_type=ActionType.READ_FILE,
            target=str(self.tmp_read_success),
            reason="User needs to see inside this file.",
            output_function=output_msg.append
        )
        self.assertTrue(read_result.success)
        self.assertEqual(
            read_result.output,
            """This is for testing
More lines for testing."""
        )

    def test_read_empty_file_success(self) -> None:
        output_msg: list[str] = []
        read_result = self._propose_execute(
            action_type=ActionType.READ_FILE,
            target=str(self.tmp_empty_file),
            reason="User needs to see inside this file.",
            output_function=output_msg.append
        )
        self.assertTrue(read_result.success)
        self.assertEqual(read_result.output, "")

    def test_read_unsuccessful(self) -> None:
        output_msg: list[str] = []
        read_result = self._propose_execute(
            action_type=ActionType.READ_FILE,
            target=str(self.tmp_read_unsuccessful),
            reason="User needs to see inside this file.",
            output_function=output_msg.append
        )
        self.assertFalse(read_result.success)
        self.assertIsNone(read_result.output)

    def test_list_success(self) -> None:
        output_msg: list[str] = []
        list_result = self._propose_execute(
            action_type=ActionType.LIST_DIRECTORY,
            target=str(self.tmp_list_success),
            reason="User needs to view the directory.",
            output_function=output_msg.append
        )
        self.assertTrue(list_result.success)
        self.assertEqual(
            list_result.output, ["a.txt", "b.txt"]
        )

    def test_list_empty_success(self) -> None:
        output_msg: list[str] = []
        list_result = self._propose_execute(
            action_type=ActionType.LIST_DIRECTORY,
            target=str(self.tmp_empty_dir),
            reason="User needs to view the directory.",
            output_function=output_msg.append
        )
        self.assertTrue(list_result.success)
        self.assertEqual(list_result.output, [])

    def test_list_unsuccessful(self) -> None:
        output_msg: list[str] = []
        list_result = self._propose_execute(
            action_type=ActionType.LIST_DIRECTORY,
            target=str(self.tmp_list_unsuccessful),
            reason="User needs to view the directory.",
            output_function=output_msg.append
        )
        self.assertFalse(list_result.success)
        self.assertIsNone(list_result.output)

    def test_delete_success(self) -> None:
        output_msg: list[str] = []
        delete_result = self._propose_execute(
            action_type=ActionType.DELETE_FILE,
            target=str(self.tmp_delete_success),
            reason="User needs to clean up an unused file.",
            input_function=lambda fake_input: "Yes",
            output_function=output_msg.append
        )
        self.assertTrue(delete_result.success)
        self.assertFalse(Path(self.tmp_delete_success).exists())
        self.assertIsNone(delete_result.output)

    def test_delete_unsuccessful(self) -> None:
        output_msg: list[str] = []
        delete_result = self._propose_execute(
            action_type=ActionType.DELETE_FILE,
            target=str(self.tmp_delete_unsuccessful),
            reason="User needs to clean up an unused file.",
            output_function=output_msg.append
        )
        self.assertFalse(delete_result.success)
        self.assertTrue(Path(self.tmp_delete_unsuccessful).exists())
        self.assertIsNone(delete_result.output)

    def test_rename_success(self) -> None:
        output_msg: list[str] = []
        rename_result = self._propose_execute(
            action_type=ActionType.RENAME_FILE,
            target=str(self.tmp_source_success),
            reason="User needs to rename this file.",
            destination=str(self.tmp_destination_success),
            input_function=lambda fake_input: "Yes",
            output_function=output_msg.append
        )
        self.assertTrue(rename_result.success)
        self.assertFalse(Path(self.tmp_source_success).exists())
        self.assertTrue(Path(self.tmp_destination_success).exists())
        self.assertIsNone(rename_result.output)

    def test_rename_unsuccessful(self) -> None:
        output_msg: list[str] = []
        rename_result = self._propose_execute(
            action_type=ActionType.RENAME_FILE,
            target=str(self.tmp_source_unsuccessful),
            reason="User needs to rename this file.",
            destination=str(self.tmp_destination_unsuccessful),
            output_function=output_msg.append
        )
        self.assertFalse(rename_result.success)
        self.assertTrue(Path(self.tmp_source_success).exists())
        self.assertIsNone(rename_result.output)

    def test_rename_unsuccessful_no_destination(self) -> None:
        output_msg: list[str] = []
        rename_result = self._propose_execute(
            action_type=ActionType.RENAME_FILE,
            target=str(self.tmp_source_unsuccessful_1),
            reason="User needs to rename this file.",
            destination=None,
            output_function=output_msg.append
        )
        self.assertFalse(rename_result.success)
        self.assertTrue(Path(self.tmp_source_success).exists())
        self.assertFalse(Path(self.tmp_destination_success).exists())
        self.assertIsNone(rename_result.output)
        self.assertEqual(output_msg, ["Unable to rename: destination required."])

    def test_show_command_success(self) -> None:
        output_msg: list[str] = []
        show_result = self._propose_execute(
            action_type=ActionType.SHOW_COMMANDS,
            target="uname -a",
            reason="Show command to user before pasting.",
            input_function=lambda fake_input: "Yes",
            output_function=output_msg.append
        )
        self.assertTrue(show_result.success)
        self.assertEqual(show_result.output, "uname -a")

    def test_show_command_unsuccessful(self) -> None:
        output_msg: list[str] = []
        show_result = self._propose_execute(
            action_type=ActionType.SHOW_COMMANDS,
            target="uname -a",
            reason="Show command to user before pasting.",
            input_function=lambda fake_input: "No",
            output_function=output_msg.append
        )
        self.assertFalse(show_result.success)
        self.assertIsNone(show_result.output)

    def test_launch_app_success(self) -> None:
        output_msg: list[str] = []
        launched_commands: list[list[str]] = []
        launch_result = self._propose_execute(
            action_type=ActionType.LAUNCH_APPLICATION,
            target="firefox",
            reason="User wants to open firefox.",
            launcher=launched_commands.append,
            output_function=output_msg.append
        )
        self.assertTrue(launch_result.success)
        self.assertIsNone(launch_result.output)
        self.assertEqual(launched_commands, [["firefox"]])

    def test_launch_app_unsuccessful(self) -> None:
        output_msg: list[str] = []
        launch_result = self._propose_execute(
            action_type=ActionType.LAUNCH_APPLICATION,
            target="selfdestruct",
            reason="User wants to open selfdestruct.",
            output_function=output_msg.append
        )
        self.assertFalse(launch_result.success)
        self.assertIsNone(launch_result.output)

    def test_unregistered_action(self) -> None:
        output_msg: list[str] = []
        action_result = self._propose_execute(
            action_type=ActionType.SYSTEM_POWER,
            target="",
            reason="Test unregistered action.",
            output_function=output_msg.append
        )
        self.assertFalse(action_result.success)
        self.assertIsNone(action_result.output)
        self.assertEqual(output_msg, [f"No tool registered for action: {ActionType.SYSTEM_POWER.value}."])


if __name__ == '__main__':
    unittest.main()
