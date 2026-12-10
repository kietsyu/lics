import unittest
import tempfile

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
        self.config_file = self.base / "audit.jsonl"
        self.config = SecurityConfig(
            allowed_roots=(Path(),),
            protected_paths=(Path(),),
            log_file=self.config_file,
            policies=DEFAULT_POLICIES
        )
    
    def test_launch_app_successful(self) -> None:
        launched_commands: list[list[str]] = []
        output: list[str] = []
        fake_app_names: list[str] = ["terminal", "TerMiNal     "]
        for fake_app_name in fake_app_names:
            with self.subTest(fake_app_name=fake_app_name):
                launching_result = launch_application(
                    app_name=fake_app_name,
                    reason="User want to open the console.",
                    config=self.config,
                    # Default allowed_apps
                    launcher=launched_commands.append,
                    output_function=output.append
                )
                self.assertTrue(launching_result)
                self.assertEqual(launched_commands[-1], ["foot"])
                self.assertEqual(output[-1], "Launched terminal.")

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

    def test_launch_app_failed_launcher_not_found(self) -> None:
        def nonexist_launcher(_cmd: list[str]) -> None:
            raise FileNotFoundError("app not found")
        output: list[str] = []
        launching_result = launch_application(
            app_name="terminal",
            reason="User wants to open the console.",
            config=self.config,
            # Default allowed_apps
            launcher=nonexist_launcher,
            output_function=output.append
        )
        self.assertFalse(launching_result)
        self.assertEqual(output[-1], "Cannot open app: launcher not found.")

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
