import unittest
import tempfile
import json
import lics.tools.files as filetool

from unittest.mock import patch
from pathlib import Path
from lics.config import SecurityConfig
from lics.security.decisions import Decision
from lics.security.policies import DEFAULT_POLICIES


class TestFileTools(unittest.TestCase):
    def setUp(self) -> None:
        # Temp file/dir for all the file tools
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.base = Path(self._tmp_dir.name)
        self.allowed_roots = self.base / "allowed"
        self.protected_paths = self.base / "protected"
        self.another_allowed = self.base / "another_allowed"
        self.tmp_protected_paths_file = self.protected_paths / "DoNotTouch1.txt"
        self.tmp_outside_allowed_roots_file = self.base / "DoNotTouch2.txt"
        self.allowed_roots.mkdir()
        self.protected_paths.mkdir()
        self.another_allowed.mkdir()
        self.tmp_protected_paths_file.touch()
        self.tmp_outside_allowed_roots_file.touch()

        # Temp file/dir for list directory tool
        self.tmp_allowed_list_dir = self.allowed_roots / "ListThis"
        self.tmp_protected_list_dir = self.protected_paths / "DontListThis"
        self.tmp_outside_list_dir = self.base / "DontListThis"
        self.tmp_list_file_1 = self.tmp_allowed_list_dir / "c.txt"
        self.tmp_list_file_2 = self.tmp_allowed_list_dir / "a.txt"
        self.tmp_allowed_list_dir.mkdir()
        self.tmp_protected_list_dir.mkdir()
        self.tmp_outside_list_dir.mkdir()
        self.tmp_list_file_1.touch()
        self.tmp_list_file_2.touch()

        # Temp file/dir for read file tool
        self.tmp_read_file_successful = self.allowed_roots / "ReadThis.txt"
        self.tmp_read_file_successful.write_text(
            """This is a temporary file.
Use to test the read_file tool."""
        )
        self.tmp_read_file_oversize = self.allowed_roots / "Oversize.txt"
        self.tmp_read_file_oversize.write_text("ThisIsAnOversizeFile")
        self.tmp_read_binary_file = self.allowed_roots / "BinaryFile.txt"
        self.tmp_read_binary_file.write_bytes(b"\xff\xfeH\x00i\x00")
        self.tmp_dir_to_read = self.allowed_roots / "CannotReadDir"
        self.tmp_dir_to_read.mkdir()

        # Temp file/dir for delete file tool
        self.tmp_delete_file_successful = self.allowed_roots / "DeleteThis.txt"
        self.tmp_symlink_delete = self.another_allowed / "SymlinkDelete"
        self.tmp_delete_file_unsuccessful = self.allowed_roots / "DoNotDeleteThis.txt"
        self.tmp_delete_file_failed_dir_target = self.allowed_roots / "CannotDeleteDirWithDeleteFile"
        self.tmp_delete_file_failed_dir_target.mkdir()
        self.tmp_delete_file_successful.touch()
        self.tmp_delete_file_unsuccessful.touch()

        # Temp file/dir for rename file tool
        self.tmp_source_successful = self.allowed_roots / "RenameThis.txt"
        self.tmp_source_unsuccessful = self.allowed_roots / "DontRenameThis.txt"
        self.tmp_destination_successful = self.allowed_roots / "RenameToThis.txt"
        self.tmp_destination_unsuccessful = self.allowed_roots / "CantRenameToThis.txt"
        self.tmp_protected_source_rename_source = self.protected_paths / "CannotRename1.txt"
        self.tmp_outside_allowed_roots_rename_source = self.base / "CannotRename2.txt"
        self.tmp_dir_to_rename = self.allowed_roots / "CannotRenameDirByRenameFile"
        self.tmp_destination_protected = self.protected_paths / "CannotBeADestination1.txt"
        self.tmp_destination_outside_allowed = self.base / "CannotBeADestination2.txt"
        self.tmp_destination_is_dir = self.allowed_roots / "DestinationExisted"
        self.tmp_destination_is_file = self.allowed_roots / "DestinationFileExisted.txt"
        self.tmp_destination_parent_not_exist = self.allowed_roots / "NotExist" / "CantBeADestination3.txt"
        self.tmp_symlink_source = self.allowed_roots / "SourceSymlink"
        self.tmp_symlink_destination = self.allowed_roots / "DestinationSymlink"
        self.tmp_source_successful.touch()
        self.tmp_source_unsuccessful.touch()
        self.tmp_protected_source_rename_source.touch()
        self.tmp_outside_allowed_roots_rename_source.touch()
        self.tmp_dir_to_rename.mkdir()
        self.tmp_destination_is_dir.mkdir()
        self.tmp_destination_is_file.touch()

        # Config
        self.log_file = self.base / "audit.jsonl"
        self.config = SecurityConfig(
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.log_file,
            policies=DEFAULT_POLICIES
        )
        self.config_another_allowed = SecurityConfig(
            allowed_roots=(self.allowed_roots, self.another_allowed),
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

        if not log_number:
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

        if destination:
            self.assertEqual(authorization_log["destination"], destination)

    def _check_execution_log(self, success: bool, outcome: str) -> None:
        logs = self.log_file.read_text(encoding="utf-8").splitlines()
        execution_log = json.loads(logs[-1])
        self.assertEqual(execution_log["event"], "Execution")
        self.assertEqual(execution_log["success"], success)
        self.assertEqual(execution_log["outcome"], outcome)

    def test_list_allowed_dir_returns_sorted(self) -> None:
        output: list[str] = []
        listing_result = filetool.list_directory(
            target=str(self.tmp_allowed_list_dir),
            reason="User needs view the content of this directory.",
            config=self.config,
            output_function=output.append
        )
        self.assertEqual(listing_result, ["a.txt", "c.txt"])
        self._check_authorization_log(exec_log=True, decision=Decision.ALLOW, approved=None)
        self._check_execution_log(success=True, outcome="Listed successfully")

    def test_failed_authorization_list_protected_dir_and_dir_outside_allowed_roots(self) -> None:
        outputs: list[str] = []
        for log_number, fake_dir in enumerate(
            [str(self.tmp_protected_list_dir), str(self.tmp_outside_list_dir)],
            start=1
        ):
            with self.subTest(fake_dir=fake_dir):
                listing_result = filetool.list_directory(
                    target=fake_dir,
                    reason="User needs view the content of this directory.",
                    config=self.config,
                    output_function=outputs.append
                )
                self.assertIsNone(listing_result)
                self.assertEqual(outputs[-1], "Unable to list: authorization failed.")
                self._check_authorization_log(
                    exec_log=False,
                    decision=Decision.DENY,
                    approved=None,
                    log_number=log_number
                )

    def test_list_dir_failed_target_is_a_file(self) -> None:
        output: list[str] = []
        listing_result = filetool.list_directory(
            target=str(self.tmp_list_file_1),
            reason="User needs view the content of this directory.",
            config=self.config,
            output_function=output.append
        )
        self.assertIsNone(listing_result)
        self.assertEqual(output[-1], f"Unable to list {str(self.tmp_list_file_1)}: target is not a directory.")
        self._check_authorization_log(exec_log=True, decision=Decision.ALLOW, approved=None)
        self._check_execution_log(
            success=False,
            outcome=f"Unable to list {self.tmp_list_file_1.resolve()}: target is not a directory."
        )

    def test_list_dir_failed_OSError(self) -> None:
        output: list[str] = []
        oserror = PermissionError("simulated permission failure")
        with patch.object(Path, "iterdir", side_effect=oserror):
            listing_result = filetool.list_directory(
                target=str(self.tmp_allowed_list_dir),
                reason="User needs to view the directory.",
                config=self.config,
                output_function=output.append
            )
        error = f"Unable to list: {str(oserror)}."
        self.assertIsNone(listing_result)
        self.assertEqual(output[-1], error)
        self._check_authorization_log(exec_log=True, decision=Decision.ALLOW, approved=None)
        self._check_execution_log(success=False, outcome=error)

    def test_read_file_successful(self) -> None:
        output: list[str] = []
        reading_result = filetool.read_file(
            target=str(self.tmp_read_file_successful),
            reason="User needs to view this file's content.",
            config=self.config,
            output_function=output.append
        )
        successful = "Read successfully."
        self.assertEqual(
            reading_result,
            """This is a temporary file.
Use to test the read_file tool."""
        )
        self.assertEqual(output[-1], successful)
        self._check_authorization_log(exec_log=True, decision=Decision.ALLOW, approved=None)
        self._check_execution_log(success=True, outcome=successful)

    def test_read_binary_file_decodes_to_utf_8(self) -> None:
        reading_result = filetool.read_file(
            target=str(self.tmp_read_binary_file),
            reason="User needs to view this file's content.",
            config=self.config,
            output_function=lambda _msg: None
        )
        assert reading_result is not None
        self.assertIn("\ufffd", reading_result)
        self._check_authorization_log(exec_log=True, decision=Decision.ALLOW, approved=None)
        self._check_execution_log(success=True, outcome="Read successfully.")

    def test_read_failed_size_below_1(self) -> None:
        output: list[str] = []
        fake_max_bytes_list = [0, -1]
        log_number = 1
        for fake_max_bytes in fake_max_bytes_list:
            with self.subTest(fake_max_bytes=fake_max_bytes):
                reading_result = filetool.read_file(
                    target=str(self.tmp_read_file_oversize),
                    reason="User needs to view this file's content.",
                    config=self.config,
                    max_bytes=fake_max_bytes,
                    output_function=output.append
                )
                error = "Unable to read: read size must be larger than zero."
                self.assertIsNone(reading_result)
                self.assertEqual(output[-1], error)
                self._check_authorization_log(
                    exec_log=True,
                    decision=Decision.ALLOW,
                    approved=None,
                    log_number=log_number
                )
                self._check_execution_log(success=False, outcome=error)
                log_number += 1

    def test_read_check_byte_limit(self) -> None:
        reading_result = filetool.read_file(
            target=str(self.tmp_read_file_oversize),
            reason="User needs to view this file's content.",
            config=self.config,
            max_bytes=1,
            output_function=lambda _msg: None
        )
        self.assertEqual(reading_result, "T")
        self._check_authorization_log(exec_log=True, decision=Decision.ALLOW, approved=None)
        self._check_execution_log(success=True, outcome="Read successfully.")

    def test_read_failed_unauthorized_path(self) -> None:
        outputs: list[str] = []
        for log_number, fake_read_file in enumerate([
            str(self.tmp_protected_paths_file),
            str(self.tmp_outside_allowed_roots_file),
            "  ",
        ], start=1):
            with self.subTest(fake_read_file=fake_read_file):
                reading_result = filetool.read_file(
                    target=fake_read_file,
                    reason="User needs to view this file's content.",
                    config=self.config,
                    output_function=outputs.append
                )
                self.assertIsNone(reading_result)
                self.assertEqual(outputs[-1], "Unable to read: authorization failed.")
                self._check_authorization_log(
                    exec_log=False,
                    decision=Decision.DENY,
                    approved=None,
                    log_number=log_number
                )

    def test_read_failed_target_is_not_a_file(self) -> None:
        output: list[str] = []
        reading_result = filetool.read_file(
            target=str(self.tmp_dir_to_read),
            reason="User needs to view this file's content.",
            config=self.config,
            output_function=output.append
        )
        error = f"Unable to read {str(self.tmp_dir_to_read)}: target is not a file."
        self.assertIsNone(reading_result)
        self.assertEqual(output[-1], error)
        self._check_authorization_log(exec_log=True, decision=Decision.ALLOW, approved=None)
        self._check_execution_log(success=False, outcome=error)

    def test_read_file_failed_OSError(self) -> None:
        output: list[str] = []
        oserror = PermissionError("simulated permission failure")
        read_path = self.tmp_read_file_successful.expanduser().resolve()
        original_open = Path.open

        def open_with_error(path: Path, *args, **kwargs): # type: ignore
            if path == read_path:
                raise oserror
            return original_open(path, *args, **kwargs) # type: ignore

        with patch.object(Path, "open", autospec=True, side_effect=open_with_error):
            reading_result = filetool.read_file(
                target=str(self.tmp_read_file_successful),
                reason="User needs to view the file content.",
                config=self.config,
                output_function=output.append
            )
        error = f"Unable to read: {str(oserror)}."
        self.assertIsNone(reading_result)
        self.assertEqual(output[-1], error)
        self._check_authorization_log(exec_log=True, decision=Decision.ALLOW, approved=None)
        self._check_execution_log(success=False, outcome=error)

    def test_delete_file_successful(self) -> None:
        output: list[str] = []
        deleting_result = filetool.delete_file(
            target=str(self.tmp_delete_file_successful),
            reason="User needs to delete this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=output.append
        )
        self.assertTrue(deleting_result)
        self.assertEqual(output[-1], f"Deleted {str(self.tmp_delete_file_successful)}.")
        self.assertFalse(self.tmp_delete_file_successful.exists())
        self._check_authorization_log(exec_log=True, decision=Decision.CONFIRM, approved=True)
        self._check_execution_log(
            success=deleting_result,
            outcome=f"Deleted {str(self.tmp_delete_file_successful)}."
        )

    def test_delete_symlink_successful(self) -> None:
        output: list[str] = []
        (self.allowed_roots / "SymlinkDeleteTarget").touch()
        target = self.tmp_symlink_delete
        target.symlink_to(self.allowed_roots / "SymlinkDeleteTarget")
        self.assertTrue(target.is_symlink())
        deleting_result = filetool.delete_file(
            target=str(target),
            reason="User needs to delete this file.",
            config=self.config_another_allowed,
            input_function=lambda fake_input: "Yes",
            output_function=output.append
        )
        self.assertTrue(deleting_result)
        self.assertEqual(output[-1], f"Deleted {str(target)}.")
        self.assertFalse(target.is_symlink())
        self.assertTrue((self.allowed_roots / "SymlinkDeleteTarget").exists())
        self._check_authorization_log(exec_log=True, decision=Decision.CONFIRM, approved=True)
        self._check_execution_log(
            success=deleting_result,
            outcome=f"Deleted {str(target)}."
        )

    def test_delete_file_failed_not_approved(self) -> None:
        output: list[str] = []
        deleting_result = filetool.delete_file(
            target=str(self.tmp_delete_file_unsuccessful),
            reason="User needs to delete this file.",
            config=self.config,
            input_function=lambda fake_input: "No",
            output_function=output.append
        )
        self.assertFalse(deleting_result)
        self.assertEqual(output[-1], "Unable to delete: authorization failed.")
        self.assertTrue(self.tmp_delete_file_unsuccessful.exists())
        self._check_authorization_log(exec_log=False, decision=Decision.CONFIRM, approved=False)

    def test_delete_file_failed_unauthorized_path(self) -> None:
        outputs: list[str] = []
        log_number = 1
        for fake_delete_file in [
            str(self.tmp_protected_paths_file),
            str(self.tmp_outside_allowed_roots_file),
            "  "
        ]:
            with self.subTest(fake_delete_file=fake_delete_file):
                deleting_result = filetool.delete_file(
                    target=fake_delete_file,
                    reason="User needs to delete this file.",
                    config=self.config,
                    input_function=lambda fake_input: "Yes",
                    output_function=outputs.append
                )
                self.assertFalse(deleting_result)
                self.assertEqual(outputs[-1], "Unable to delete: authorization failed.")
                if fake_delete_file.strip() != "":
                    self.assertTrue(Path(fake_delete_file).exists())
                self._check_authorization_log(
                    exec_log=False,
                    decision=Decision.DENY,
                    approved=None,
                    log_number=log_number
                )
                log_number += 1

    def test_delete_symlink_unsuccessful_points_outside_allowed(self) -> None:
        output: list[str] = []
        (self.base / "SymlinkDeleteTarget").touch()
        target = self.tmp_symlink_delete
        target.symlink_to(self.base / "SymlinkDeleteTarget")
        self.assertTrue(target.is_symlink())
        deleting_result = filetool.delete_file(
            target=str(target),
            reason="User needs to delete this file.",
            config=self.config_another_allowed,
            input_function=lambda fake_input: "Yes",
            output_function=output.append
        )
        self.assertFalse(deleting_result)
        self.assertEqual(output[-1], "Unable to delete: authorization failed.")
        self.assertTrue(target.exists())
        self.assertTrue(target.is_symlink())
        self.assertTrue((self.base / "SymlinkDeleteTarget").exists())
        self._check_authorization_log(exec_log=False, decision=Decision.DENY, approved=None)

    def test_delete_file_failed_directory_target(self) -> None:
        output: list[str] = []
        deleting_result = filetool.delete_file(
            target=str(self.tmp_delete_file_failed_dir_target),
            reason="User needs to delete this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=output.append
        )
        self.assertFalse(deleting_result)
        self.assertEqual(
            output[-1],
            f"Unable to delete {str(self.tmp_delete_file_failed_dir_target)}: target is not a file."
        )
        self.assertTrue(self.tmp_delete_file_failed_dir_target.exists())
        self._check_authorization_log(exec_log=True, decision=Decision.CONFIRM, approved=True)
        self._check_execution_log(
            success=deleting_result,
            outcome=f"Unable to delete {str(self.tmp_delete_file_failed_dir_target)}: target is not a file."
        )

    def test_delete_file_failed_OSError(self) -> None:
        output: list[str] = []
        oserror = PermissionError("simulated permission failure")
        with patch.object(Path, "unlink", side_effect=oserror):
            deleting_result = filetool.delete_file(
                target=str(self.tmp_delete_file_successful),
                reason="User needs to delete this file.",
                config=self.config,
                input_function=lambda fake_input: "Yes",
                output_function=output.append
            )
        error = f"Unable to delete: {str(oserror)}."
        self.assertFalse(deleting_result)
        self.assertEqual(output[-1], error)
        self.assertTrue(self.tmp_delete_file_successful.exists())
        self._check_authorization_log(exec_log=True, decision=Decision.CONFIRM, approved=True)
        self._check_execution_log(success=deleting_result, outcome=error)

    def test_normal_rename_successful(self) -> None:
        outputs: list[str] = []
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_successful),
            destination=str(self.tmp_destination_successful),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertEqual(
            outputs[-1],
            f"Renamed {self.tmp_source_successful} to {self.tmp_destination_successful}."
        )
        self.assertEqual(outputs[-3], f"Destination: {self.tmp_destination_successful}")
        self.assertTrue(renaming_result)
        self.assertFalse(self.tmp_source_successful.exists())
        self.assertTrue(self.tmp_destination_successful.exists())
        self._check_authorization_log(
            destination=str(self.tmp_destination_successful),
            exec_log=True,
            decision=Decision.CONFIRM,
            approved=True
        )
        self._check_execution_log(
            success=renaming_result,
            outcome=f"Renamed {self.tmp_source_successful} to {self.tmp_destination_successful}."
        )

    def test_rename_symlink_successful(self) -> None:
        outputs: list[str] = []
        source = self.tmp_symlink_source
        (self.another_allowed / "TargetSourceSymlink").touch()
        source.symlink_to(self.another_allowed / "TargetSourceSymlink")
        destination = self.allowed_roots / "DestinationOfASymlinkSource"
        renaming_result = filetool.rename_file(
            source=str(source),
            destination=str(destination),
            reason="User needs to rename this file.",
            config=self.config_another_allowed,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], f"Renamed {str(source)} to {str(destination)}.")
        self.assertEqual(outputs[-3], f"Destination: {str(destination)}")
        self.assertTrue(renaming_result)
        self.assertFalse(source.is_symlink())
        self.assertTrue(destination.exists())
        self.assertTrue(destination.is_symlink())
        self._check_authorization_log(
            destination=str(destination),
            exec_log=True,
            decision=Decision.CONFIRM,
            approved=True
        )
        self._check_execution_log(
            success=renaming_result,
            outcome=f"Renamed {str(source)} to {str(destination)}."
        )

    def test_rename_failed_symlink_source_points_outside_allowed(self) -> None:
        outputs: list[str] = []
        source = self.tmp_symlink_source
        (self.base / "outside").touch()
        source.symlink_to(self.base / "outside")
        renaming_result = filetool.rename_file(
            source=str(source),
            destination=str(self.tmp_symlink_destination),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertFalse(renaming_result)
        self.assertEqual(outputs[-3], f"Destination: {str(self.tmp_symlink_destination)}")
        self.assertEqual(outputs[-1], "Unable to rename: authorization failed.")
        self.assertTrue(source.is_symlink())
        self.assertTrue((self.base / "outside").exists())
        self.assertFalse(self.tmp_symlink_destination.exists())
        self._check_authorization_log(
            exec_log=False,
            destination=str(self.tmp_symlink_destination),
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_relative_symlink_source_moves_to_another_dir(self) -> None:
        outputs: list[str] = []
        (self.allowed_roots / "target.txt").touch()
        source = self.allowed_roots / "RelativeSymlinkSource"
        source.symlink_to("target.txt")
        destination = self.another_allowed / "SymlinkDestinationInAnotherDir"
        renaming_result = filetool.rename_file(
            source=str(source),
            destination=str(destination),
            reason="User needs to rename this file.",
            config=self.config_another_allowed,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertFalse(renaming_result)
        self.assertEqual(outputs[-1], "Unable to rename: cannot move a relative symlink's location.")
        self.assertTrue(source.is_symlink())
        self.assertTrue(source.exists())
        self.assertFalse(destination.exists())
        self._check_authorization_log(
            exec_log=False,
            destination=str(destination),
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_user_not_approved(self) -> None:
        outputs: list[str] = []
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_unsuccessful),
            destination=str(self.tmp_destination_unsuccessful),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "No",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: authorization failed.")
        self.assertEqual(outputs[-3], f"Destination: {str(self.tmp_destination_unsuccessful)}")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_unsuccessful.exists())
        self.assertFalse(self.tmp_destination_unsuccessful.exists())
        self._check_authorization_log(
            destination=str(self.tmp_destination_unsuccessful),
            exec_log=False,
            decision=Decision.CONFIRM,
            approved=False
        )

    def test_rename_failed_invalid_source_not_allowed(self) -> None:
        outputs: list[str] = []
        fake_invalid_sources: list[str] = [
            str(self.tmp_protected_source_rename_source),
            str(self.tmp_outside_allowed_roots_rename_source),
        ]
        for log_number, fake_invalid_source in enumerate(fake_invalid_sources, start=1):
            with self.subTest(fake_invalid_source=fake_invalid_source):
                renaming_result = filetool.rename_file(
                    source=fake_invalid_source,
                    destination=str(self.tmp_destination_successful),
                    reason="User needs to rename this file.",
                    config=self.config,
                    input_function=lambda fake_input: "Yes",
                    output_function=outputs.append
                )
                self.assertEqual(outputs[-1], "Unable to rename: authorization failed.")
                self.assertFalse(renaming_result)
                self.assertFalse(self.tmp_destination_successful.exists())
                self._check_authorization_log(
                    destination=str(self.tmp_destination_successful),
                    exec_log=False,
                    decision=Decision.DENY,
                    approved=None,
                    log_number=log_number
                )

    def test_rename_failed_source_empty(self) -> None:
        outputs: list[str] = []
        renaming_result = filetool.rename_file(
            source="   ",
            destination=str(self.tmp_destination_successful),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertFalse(renaming_result)
        self.assertEqual(outputs[-1], "Unable to rename: source cannot be empty.")
        self.assertFalse(self.tmp_destination_successful.exists())
        self._check_authorization_log(
            exec_log=False,
            destination=str(self.tmp_destination_successful),
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_source_is_not_a_file(self) -> None:
        outputs: list[str] = []
        renaming_result = filetool.rename_file(
            source=str(self.tmp_dir_to_rename),
            destination=str(self.tmp_destination_successful),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertFalse(renaming_result)
        self.assertEqual(
            outputs[-1],
            f"Unable to rename {Path(str(self.tmp_dir_to_rename).strip()).expanduser().resolve()}: source target is not a file."
        )
        self.assertEqual(outputs[-3], f"Destination: {self.tmp_destination_successful}")
        self._check_authorization_log(
            destination=str(self.tmp_destination_successful),
            exec_log=True,
            decision=Decision.CONFIRM,
            approved=True
        )
        self._check_execution_log(
            success=renaming_result,
            outcome=f"Unable to rename {Path(str(self.tmp_dir_to_rename).strip()).expanduser().resolve()}: source target is not a file."
        )

    def test_rename_failed_source_does_not_exist(self) -> None:
        outputs: list[str] = []
        renaming_result = filetool.rename_file(
            source=str(self.allowed_roots / "nonexist.txt"),
            destination=str(self.tmp_destination_successful),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertFalse(renaming_result)
        self.assertEqual(outputs[-1], f"Unable to rename: source target does not exist.")
        self.assertFalse(self.tmp_destination_successful.exists())
        self._check_authorization_log(
            destination=str(self.tmp_destination_successful),
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_invalid_destination_protected(self) -> None:
        outputs: list[str] = []
        destination = str(self.tmp_destination_protected)
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_successful),
            destination=destination,
            reason="User needs to rename this file.",
            config=self.config,
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: invalid destination.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_successful.exists())
        self._check_authorization_log(
            destination=destination,
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_invalid_destination_outside_allowed(self) -> None:
        outputs: list[str] = []
        destination = str(self.tmp_destination_outside_allowed)
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_successful),
            destination=destination,
            reason="User needs to rename this file.",
            config=self.config,
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: invalid destination.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_successful.exists())
        self._check_authorization_log(
            destination=destination,
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_invalid_destination_blank(self) -> None:
        outputs: list[str] = []
        destination = "         "
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_successful),
            destination=destination,
            reason="User needs to rename this file.",
            config=self.config,
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: destination cannot be empty.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_successful.exists())
        self._check_authorization_log(
            destination=destination,
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_destination_is_an_existing_directory(self) -> None:
        outputs: list[str] = []
        destination = str(self.tmp_destination_is_dir)
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_successful),
            destination=destination,
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: destination path is already occupied.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_successful.exists())
        self._check_authorization_log(
            destination=destination,
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_destination_is_an_existing_file(self) -> None:
        outputs: list[str] = []
        destination = str(self.tmp_destination_is_file)
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_successful),
            destination=destination,
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: destination path is already occupied.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_successful.exists())
        self._check_authorization_log(
            destination=destination,
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_destination_parent_does_not_exist(self) -> None:
        outputs: list[str] = []
        destination = str(self.tmp_destination_parent_not_exist)
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_successful),
            destination=destination,
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: destination's directory does not exist.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_successful.exists())
        self._check_authorization_log(
            destination=destination,
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_OSError(self) -> None:
        outputs: list[str] = []
        oserror = PermissionError("simulated permission failure")
        with patch.object(Path, "rename", side_effect=oserror):
            renaming_result = filetool.rename_file(
                source=str(self.tmp_source_successful),
                destination=str(self.tmp_destination_successful),
                reason="User needs to rename this file.",
                config=self.config,
                input_function=lambda fake_input: "Yes  ",
                output_function=outputs.append
            )
        self.assertEqual(outputs[-1], f"Unable to rename: {str(oserror)}.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_successful.exists())
        self._check_authorization_log(
            destination=str(self.tmp_destination_successful),
            exec_log=True,
            decision=Decision.CONFIRM,
            approved=True
        )
        self._check_execution_log(success=renaming_result, outcome=f"Unable to rename: {str(oserror)}.")

    def test_rename_failed_destination_symlink_to_existed_target(self) -> None:
        outputs: list[str] = []
        (self.another_allowed / "symlink_target_in_another_allowed.txt").touch()
        destination=self.tmp_symlink_destination
        destination.symlink_to(self.another_allowed / "symlink_target_in_another_allowed.txt")
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_successful),
            destination=str(destination),
            reason="User needs to rename a file.",
            config=self.config_another_allowed,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertFalse(renaming_result)
        self.assertEqual(outputs[-1], "Unable to rename: destination path is already occupied.")
        self.assertTrue(self.tmp_source_successful.exists())
        self.assertTrue(destination.exists())
        self.assertTrue(destination.is_symlink())
        self._check_authorization_log(
            destination=str(destination),
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )

    def test_rename_failed_destination_broken_symlink(self) -> None:
        outputs: list[str] = []
        destination=self.tmp_symlink_destination
        destination.symlink_to(self.another_allowed / "symlink_target_in_another_allowed")
        self.assertTrue(destination.is_symlink())
        renaming_result = filetool.rename_file(
            source=str(self.tmp_source_successful),
            destination=str(destination),
            reason="User needs to rename a file.",
            config=self.config_another_allowed,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertFalse(renaming_result)
        self.assertEqual(outputs[-1], "Unable to rename: destination path is already occupied.")
        self.assertTrue(self.tmp_source_successful.exists())
        self.assertFalse(destination.exists())
        self.assertTrue(destination.is_symlink())
        self._check_authorization_log(
            destination=str(destination),
            exec_log=False,
            decision=Decision.DENY,
            approved=None
        )


if __name__ == '__main__':
    unittest.main()
