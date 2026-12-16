import unittest
import tempfile

from pathlib import Path
from lics.config import load_security_config
from lics.security.decisions import Decision
from lics.security.actions import ActionType


class TestConfig(unittest.TestCase):
    def setUp(self) -> None:
        self.config_file = Path(__file__).resolve().parents[1] / "config" / "policy.example.toml"
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.base = Path(self._tmp_dir.name)

        self.invalid_action_toml = self.base / "invalid_action.toml"
        self.invalid_action_toml.write_text(
            """[paths]
allowed_roots = ["~/Downloads", "~/Documents", "~/Desktop", "~/Pictures", "~/Videos", "~/Wallpapers", "~/Work", "~/Microsoft", "~/Projects", "~/Music"]
protected_paths = ["/etc", "/boot", "/usr", "/var", "/sys", "/proc", "~/.ssh", "~/.gnupg"]
log_file = "~/.local/share/lics/audit.jsonl"

[god_mode_paths]
allowed_roots = ["~"]
protected_paths = ["/etc", "/boot", "/usr", "/var", "/sys", "/proc"]

[policies]
"file.send" = "allow"
"file.read" = "allow"
"file.list" = "allow"
"application.launch" = "allow"
"file.rename" = "confirm"
"file.delete" = "confirm"
"command.show" = "confirm"
"system.power" = "confirm"
""",
            encoding="utf-8"
        )

        self.invalid_decision_toml = self.base / "invalid_decision.toml"
        self.invalid_decision_toml.write_text(
            """[paths]
allowed_roots = ["~/Downloads", "~/Documents", "~/Desktop", "~/Pictures", "~/Videos", "~/Wallpapers", "~/Work", "~/Microsoft", "~/Projects", "~/Music"]
protected_paths = ["/etc", "/boot", "/usr", "/var", "/sys", "/proc", "~/.ssh", "~/.gnupg"]
log_file = "~/.local/share/lics/audit.jsonl"

[god_mode_paths]
allowed_roots = ["~"]
protected_paths = ["/etc", "/boot", "/usr", "/var", "/sys", "/proc"]

[policies]
"file.read" = "whatever"
"file.list" = "allow"
"application.launch" = "allow"
"file.rename" = "confirm"
"file.delete" = "confirm"
"command.show" = "confirm"
"system.power" = "confirm"
""",
            encoding="utf-8"
        )

        self.missing_section_toml = self.base / "missing_section.toml"
        self.missing_section_toml.write_text(
            """[paths]
allowed_roots = ["~/Downloads", "~/Documents", "~/Desktop", "~/Pictures", "~/Videos", "~/Wallpapers", "~/Work", "~/Microsoft", "~/Projects", "~/Music"]
protected_paths = ["/etc", "/boot", "/usr", "/var", "/sys", "/proc", "~/.ssh", "~/.gnupg"]
log_file = "~/.local/share/lics/audit.jsonl"

[god_mode_paths]
allowed_roots = ["~"]
protected_paths = ["/etc", "/boot", "/usr", "/var", "/sys", "/proc"]
""",
            encoding="utf-8"
        )

    def test_normal_mode(self) -> None:
        security_config = load_security_config(config_file=self.config_file,)

        self.assertEqual(security_config.log_file, Path.home() / ".local/share/lics/audit.jsonl")
        self.assertIn(Path("~/Downloads"), security_config.allowed_roots)
        self.assertIs(security_config.policies[ActionType.DELETE_FILE], Decision.CONFIRM)

    def test_god_mode(self) -> None:
        security_config = load_security_config(config_file=self.config_file, god_mode=True)

        self.assertEqual(security_config.log_file, Path.home() / ".local/share/lics/audit.jsonl")
        self.assertEqual(security_config.allowed_roots, (Path("~"),))
        self.assertIn(Path("~/.ssh"), security_config.protected_paths)
        self.assertIn(Path("~/.gnupg"), security_config.protected_paths)

    def test_invalid_action_type_or_decision_toml(self) -> None:
        fake_config_files = [self.invalid_action_toml, self.invalid_decision_toml]
        for fake_config_file in fake_config_files:
            with self.subTest(fake_config_file=fake_config_file):
                with self.assertRaises(ValueError):
                    load_security_config(config_file=fake_config_file)

    def test_missing_required_section_toml(self) -> None:
        with self.assertRaises(KeyError):
            load_security_config(config_file=self.missing_section_toml)


if __name__ == '__main__':
    unittest.main()
