import unittest
import tempfile
import json

from pathlib import Path
from lics.config import SecurityConfig
from lics.security.policies import DEFAULT_POLICIES
from lics.tools.system import launch_application, show_command


class TestSystemTools(unittest.TestCase):
    def setUp(self) -> None:
        # Temporary files set up
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.base = Path(self._tmp_dir.name)

        # Config
        self.log_file = self.base / "audit.jsonl"
        self.config = SecurityConfig(
            allowed_roots=(Path(),),
            protected_paths=(Path(),),
            log_file=self.log_file,
            policies=DEFAULT_POLICIES
        )

    def _check_authorization_log(self, exec_log: bool, destination: str | None = None) -> None:
        logs = self.log_file.read_text(encoding="utf-8").splitlines()

        if exec_log:
            authorization_log = json.loads(logs[-2])
        else:
            authorization_log = json.loads(logs[-1])

        self.assertEqual(authorization_log["event"], "Authorization")

        if destination:
            self.assertEqual(authorization_log["destination"], destination)

    def _check_execution_log(self, success: bool, outcome: str) -> None:
        logs = self.log_file.read_text(encoding="utf-8").splitlines()
        execution_log = json.loads(logs[-1])
        self.assertEqual(execution_log["event"], "Execution")
        self.assertEqual(execution_log["success"], success)
        self.assertEqual(execution_log["outcome"], outcome)
    
    def test_launch_app_successful(self) -> None:
        launched_commands: list[list[str]] = []
        output: list[str] = []
        fake_app_names: list[str] = ["terminal", "TerMiNal     "]
        for fake_app_name in fake_app_names:
            with self.subTest(fake_app_name=fake_app_name):
                launching_result = launch_application(
                    app_name=fake_app_name,
                    reason="User wants to open the console.",
                    config=self.config,
                    # Default allowed_apps
                    launcher=launched_commands.append,
                    output_function=output.append
                )
                successful = f"Launched {str(fake_app_name).strip().lower()}."
                self.assertTrue(launching_result)
                self.assertEqual(launched_commands[-1], ["foot"])
                self.assertEqual(output[-1], successful)
                self._check_authorization_log(exec_log=True)
                self._check_execution_log(success=launching_result, outcome=successful)

    def test_launch_app_failed_not_allowed(self) -> None:
        launched_commands: list[list[str]] = []
        output: list[str] = []
        launching_result = launch_application(
            app_name="cantopenthis",
            reason="User want to open the console.",
            config=self.config,
            # Default allowed_apps
            launcher=launched_commands.append,
            output_function=output.append
        )
        self.assertFalse(launching_result)
        self.assertEqual(output[-1], "Cannot open app: app not allowed.")

    def test_launch_app_failed_empty_app_name(self) -> None:
        launched_commands: list[list[str]] = []
        output: list[str] = []
        launching_result = launch_application(
            app_name="           ",
            reason="User want to open the console.",
            config=self.config,
            # Default allowed_apps
            launcher=launched_commands.append,
            output_function=output.append
        )
        self.assertFalse(launching_result)
        self.assertEqual(output[-1], "Cannot open app: app not allowed.")

    def test_launch_app_failed_OSError(self) -> None:
        def nonexist_launcher(_cmd: list[str]) -> None:
            raise FileNotFoundError("launcher not found")

        def permission_error(_cmd: list[str]) -> None:
            raise PermissionError("simulated permission failure")

        output: list[str] = []
        fake_output: list[str] = [f"Cannot open app: launcher not found.", f"Cannot open app: simulated permission failure."]
        fake_launcher_injection = [nonexist_launcher, permission_error]
        sub = 0
        for fake_launcher in fake_launcher_injection:
            with self.subTest(fake_launcher=fake_launcher):
                launching_result = launch_application(
                    app_name="terminal",
                    reason="User wants to open the console.",
                    config=self.config,
                    # Default allowed_apps
                    launcher=fake_launcher,
                    output_function=output.append
                )
                error = fake_output[sub]
                sub += 1
                self.assertFalse(launching_result)
                self.assertEqual(output[-1], error)
                self._check_authorization_log(exec_log=True)
                self._check_execution_log(success=launching_result, outcome=str(error))

    def test_show_commands_successful(self) -> None:
        output: list[str] = []
        showing_result = show_command(
            command="uname -a",
            reason="User wants to review the command before applying it.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=output.append
        )
        self.assertTrue(showing_result)
        self.assertEqual(output[-1], "uname -a")

    def test_show_commands_failed_not_approved(self) -> None:
        output: list[str] = []
        showing_result = show_command(
            command="uname -a",
            reason="User wants to review the command before applying it.",
            config=self.config,
            input_function=lambda fake_input: "No",
            output_function=output.append
        )
        self.assertFalse(showing_result)
        self.assertEqual(output[-1], "Show command denied: authorization failed.")


if __name__ == '__main__':
    unittest.main()
