import unittest
import tempfile

from pathlib import Path
from lics.security.decisions import Decision
from lics.security.paths import validate_path


class TestPathValidation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.base = Path(self._tmp_dir.name)
        self.allowed_roots = self.base / "allowed"
        self.protected_paths = self.base / "protected"
        self.outside_dir = self.base / "outside"

        self.allowed_roots.mkdir()
        self.protected_paths.mkdir()
        (self.protected_paths / ".secret").mkdir()
        self.outside_dir.mkdir()

    def test_allows_whitelisted_targets(self) -> None:
        target = str(self.allowed_roots / "notes.txt")
        validation = validate_path(
            target=target,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,)
        )
        self.assertEqual(validation.decision, Decision.ALLOW)

    def test_denies_empty_targets(self) -> None:
        fake_targets: list[str] = ["", "  "]
        for target in fake_targets:
            with self.subTest(target=target):
                validation = validate_path(
                    target=target,
                    allowed_roots=(self.allowed_roots,),
                    protected_paths=(self.protected_paths,)
                )
                
                self.assertEqual(validation.decision, Decision.DENY)
                self.assertEqual(validation.reason, "Target cannot be empty.")

    def test_denies_outside_roots_and_prefix_collision_targets(self) -> None:
        fake_targets: list[str] = [
            str(self.outside_dir / "notes.txt"),
            str(self.allowed_roots.parent / f"{self.allowed_roots.name}-evil" / "key.txt")
        ]

        for target in fake_targets:
            with self.subTest(target=target):
                validation = validate_path(
                    target=target,
                    allowed_roots=(self.allowed_roots,),
                    protected_paths=(self.protected_paths,)
                )
                self.assertEqual(validation.decision, Decision.DENY)

    def test_denies_parent_traversal_attack(self) -> None:
        target = str(self.allowed_roots / ".." / ".." / "secrets" / "key.txt")
        validation = validate_path(
            target=target,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,)
        )
        self.assertEqual(validation.decision, Decision.DENY)

    def test_denies_protected_overrides_allowed(self) -> None:
        target = str(self.allowed_roots / ".secret" / "key.txt")
        validation = validate_path(
            target=target,
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths, self.allowed_roots / ".secret")
        )
        self.assertEqual(validation.decision, Decision.DENY)

    def test_symlink_and_target_both_allowed(self) -> None:
        symlink = self.allowed_roots / "symlink"
        (self.allowed_roots / "temp").mkdir()
        (self.allowed_roots / "temp" / "linktothis.txt").touch()
        symlink.symlink_to(self.allowed_roots / "temp" / "linktothis.txt")
        validation = validate_path(
            target=str(symlink),
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,)
        )
        self.assertEqual(validation.decision, Decision.ALLOW)

    def test_symlink_protected_target_allowed(self) -> None:
        symlink = self.protected_paths / "symlink"
        (self.allowed_roots / "linktothis.txt").touch()
        symlink.symlink_to(self.allowed_roots / "linktothis.txt")
        validation = validate_path(
            target=str(symlink),
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,)
        )
        self.assertEqual(validation.decision, Decision.DENY)

    def test_symlink_outside_allowed_target_allowed(self) -> None:
        symlink = self.outside_dir / "symlink"
        (self.allowed_roots / "linktothis.txt").touch()
        symlink.symlink_to(self.allowed_roots / "linktothis.txt")
        validation = validate_path(
            target=str(symlink),
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,)
        )
        self.assertEqual(validation.decision, Decision.DENY)

    def test_symlink_allowed_target_protected(self) -> None:
        symlink = self.allowed_roots / "public_folder"
        symlink.symlink_to(self.protected_paths / ".secret")
        validation = validate_path(
            target=str(symlink),
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,)
        )
        self.assertEqual(validation.decision, Decision.DENY)

    def test_symlink_allowed_target_outside_allowed(self) -> None:
        symlink = self.allowed_roots / "public_folder"
        (self.base / "keys").mkdir()
        symlink.symlink_to(self.outside_dir / "keys")
        validation = validate_path(
            target=str(symlink),
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,)
        )
        self.assertEqual(validation.decision, Decision.DENY)

    def test_broken_symlink(self) -> None:
        symlink = self.allowed_roots / "public"
        symlink.symlink_to(self.outside_dir / "keys")
        validation = validate_path(
            target=str(symlink),
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,)
        )
        self.assertEqual(validation.decision, Decision.DENY)

    def test_symlink_and_target_different_allowed_roots(self) -> None:
        symlink = self.allowed_roots / "symlink"
        self.another_allowed = self.base / "another_allowed"
        self.another_allowed.mkdir()
        (self.another_allowed / "temp").mkdir()
        (self.another_allowed / "temp" / "linktothis.txt").touch()
        symlink.symlink_to(self.another_allowed / "temp" / "linktothis.txt")
        validation = validate_path(
            target=str(symlink),
            allowed_roots=(self.allowed_roots, self.another_allowed),
            protected_paths=(self.protected_paths,)
        )
        self.assertEqual(validation.decision, Decision.ALLOW)



if __name__ == '__main__':
    unittest.main()
