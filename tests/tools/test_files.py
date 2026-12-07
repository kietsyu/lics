import unittest
import tempfile
import lics.tools.files as filetools

from pathlib import Path
from lics.config import SecurityConfig
from lics.security.policies import DEFAULT_POLICIES


class TestFileTools(unittest.TestCase):
    def setUp(self) -> None:
        # Temp file/dir for all the file tools
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.base = Path(self._tmp_dir.name)
        self.allowed_roots = self.base / "allowed"
        self.protected_paths = self.base / "protected"
        self.tmp_protected_paths_file = self.protected_paths / "DoNotTouch1.txt"
        self.tmp_outside_allowed_roots_file = self.base / "DoNotTouch2.txt"
        self.allowed_roots.mkdir()
        self.protected_paths.mkdir()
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
        self.tmp_delete_file_unsuccessful = self.allowed_roots / "DoNotDeleteThis.txt"
        self.tmp_delete_file_failed_dir_target = self.allowed_roots / "CannotDeleteDirWithDeleteFile"
        self.tmp_delete_file_failed_dir_target.mkdir()
        self.tmp_delete_file_successful.touch()
        self.tmp_delete_file_unsuccessful.touch()

        # Temp file/dir for rename file tool
        # (While renaming a file, the destination's name can be set without an extension because
        # the OS cannot distinct a file name without extension and a directory when creating it,
        # so basically, the destination cannot be a directory. If user intention is to pass a
        # directory to destination, it will always pass (if not existed yet) and the renamed file 
        # will be a file without an extension.)
        self.tmp_source_successful = self.allowed_roots / "RenameThis.txt"
        self.tmp_source_unsuccessful = self.allowed_roots / "DontRenameThis.txt"
        self.tmp_destination_successful = self.allowed_roots / "RenameToThis.txt"
        self.tmp_destination_unsuccessful = self.allowed_roots / "CantRenameToThis.txt"
        self.tmp_protected_source_rename_source = self.protected_paths / "CannotRename1.txt"
        self.tmp_outside_allowed_roots_rename_source = self.base / "CannotxttRename2.txt"
        self.tmp_dir_to_rename = self.allowed_roots / "CannotRenameDirByRenameFile"
        self.tmp_destination_protected = self.protected_paths / "CannotBeADestination1.txt"
        self.tmp_destination_outside_allowed = self.base / "CannotBeADestination2.txt"
        self.tmp_destination_is_dir = self.allowed_roots / "DestinationExisted"
        self.tmp_destination_parent_not_exist = self.allowed_roots / "NotExist" / "CantBeADestination3.txt"
        self.tmp_source_successful.touch()
        self.tmp_source_unsuccessful.touch()
        self.tmp_protected_source_rename_source.touch()
        self.tmp_outside_allowed_roots_rename_source.touch()
        self.tmp_dir_to_rename.mkdir()
        self.tmp_destination_is_dir.mkdir()

        # Config
        self.config_file = self.base / "audit.jsonl"
        self.config = SecurityConfig(
            allowed_roots=(self.allowed_roots,),
            protected_paths=(self.protected_paths,),
            log_file=self.config_file,
            policies=DEFAULT_POLICIES
        )

    def test_list_allowed_dir_returns_sorted(self) -> None:
        listing_result = filetools.list_directory(
            target=str(self.tmp_allowed_list_dir),
            reason="User needs view the content of this directory.",
            config=self.config,
            output_function=lambda _msg: None
        )
        self.assertEqual(listing_result, ["a.txt", "c.txt"])

    def test_failed_authorization_list_protected_dir_and_dir_outside_allowed_roots(self) -> None:
        outputs: list[str] = []
        for fake_dir in [str(self.tmp_protected_list_dir), str(self.tmp_outside_list_dir)]:
            with self.subTest(fake_dir=fake_dir):
                listing_result = filetools.list_directory(
                    target=fake_dir,
                    reason="User needs view the content of this directory.",
                    config=self.config,
                    output_function=outputs.append
                )
                self.assertIsNone(listing_result)
                self.assertEqual(outputs[-1], "Unable to list: authorization failed.")

    def test_list_dir_failed_target_is_a_file(self) -> None:
        output: list[str] = []
        listing_result = filetools.list_directory(
            target=str(self.tmp_list_file_1),
            reason="User needs view the content of this directory.",
            config=self.config,
            output_function=output.append
        )
        self.assertIsNone(listing_result)
        self.assertEqual(output[-1], f"Unable to list {str(self.tmp_list_file_1)}: target is not a directory.")

    def test_read_file_successful(self) -> None:
        reading_result = filetools.read_file(
            target=str(self.tmp_read_file_successful),
            reason="User needs to view this file's content.",
            config=self.config,
            output_function=lambda _msg: None
        )
        self.assertEqual(
            reading_result,
            """This is a temporary file.
Use to test the read_file tool."""
        )

    def test_read_binary_file_decodes_to_utf_8(self) -> None:
        reading_result = filetools.read_file(
            target=str(self.tmp_read_binary_file),
            reason="User needs to view this file's content.",
            config=self.config,
            output_function=lambda _msg: None
        )
        assert reading_result is not None
        self.assertIn("\ufffd", reading_result)

    def test_read_oversize_file_returns_missing_content(self) -> None:
        reading_result = filetools.read_file(
            target=str(self.tmp_read_file_oversize),
            reason="User needs to view this file's content.",
            config=self.config,
            max_bytes=14,
            output_function=lambda _msg: None
        )
        self.assertEqual(reading_result, "ThisIsAnOversi")

    def test_read_failed_unauthorized_path(self) -> None:
        outputs: list[str] = []
        for fake_read_file in [
            str(self.tmp_protected_paths_file),
            str(self.tmp_outside_allowed_roots_file),
            "  ",
        ]:
            with self.subTest(fake_read_file=fake_read_file):
                reading_result = filetools.read_file(
                    target=fake_read_file,
                    reason="User needs to view this file's content.",
                    config=self.config,
                    output_function=outputs.append
                )
                self.assertIsNone(reading_result)
                self.assertEqual(outputs[-1], "Unable to read: authorization failed.")

    def test_read_failed_directory_target(self) -> None:
        output: list[str] = []
        reading_result = filetools.read_file(
            target=str(self.tmp_dir_to_read),
            reason="User needs to view this file's content.",
            config=self.config,
            output_function=output.append
        )
        self.assertIsNone(reading_result)
        self.assertEqual(
            output[-1],
            f"Unable to read {str(self.tmp_dir_to_read)}: target is not a file."
        )

    def test_delete_file_successful(self) -> None:
        output: list[str] = []
        deleting_result = filetools.delete_file(
            target=str(self.tmp_delete_file_successful),
            reason="User needs to delete this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=output.append
        )
        self.assertTrue(deleting_result)
        self.assertEqual(output[-1], f"Deleted {str(self.tmp_delete_file_successful)}.")
        self.assertFalse(self.tmp_delete_file_successful.exists())

    def test_delete_file_failed_not_approved(self) -> None:
        output: list[str] = []
        deleting_result = filetools.delete_file(
            target=str(self.tmp_delete_file_unsuccessful),
            reason="User needs to delete this file.",
            config=self.config,
            input_function=lambda fake_input: "No",
            output_function=output.append
        )
        self.assertFalse(deleting_result)
        self.assertEqual(output[-1], "Unable to delete: authorization failed.")
        self.assertTrue(self.tmp_delete_file_unsuccessful.exists())

    def test_delete_file_failed_unauthorized_path(self) -> None:
        outputs: list[str] = []
        for fake_delete_file in [
            str(self.tmp_protected_paths_file),
            str(self.tmp_outside_allowed_roots_file),
            "  "
        ]:
            with self.subTest(fake_delete_file=fake_delete_file):
                deleting_result = filetools.delete_file(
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

    def test_delete_file_failed_directory_target(self) -> None:
        output: list[str] = []
        deleting_result = filetools.delete_file(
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

    def test_rename_successful(self) -> None:
        outputs: list[str] = []
        renaming_result = filetools.rename_file(
            source=str(self.tmp_source_successful),
            destination=str(self.tmp_destination_successful),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], f"Renamed {self.tmp_source_successful} to {self.tmp_destination_successful}.")
        self.assertEqual(outputs[-3], f"Destination: {self.tmp_destination_successful}")
        self.assertTrue(renaming_result)
        self.assertFalse(self.tmp_source_successful.exists())
        self.assertTrue(self.tmp_destination_successful.exists())

    def test_rename_failed_user_not_approved(self) -> None:
        outputs: list[str] = []
        renaming_result = filetools.rename_file(
            source=str(self.tmp_source_unsuccessful),
            destination=str(self.tmp_destination_unsuccessful),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "No",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: authorization failed.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_unsuccessful.exists())
        self.assertFalse(self.tmp_destination_unsuccessful.exists())

    def test_rename_failed_invalid_source(self) -> None:
        outputs: list[str] = []
        fake_invalid_sources: list[str] = [
            str(self.tmp_protected_source_rename_source),
            str(self.tmp_outside_allowed_roots_rename_source),
            "   ",
        ]
        for fake_invalid_source in fake_invalid_sources:
            with self.subTest(fake_invalid_source=fake_invalid_source):
                renaming_result = filetools.rename_file(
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

    def test_rename_failed_source_is_not_a_file(self) -> None:
        outputs: list[str] = []
        renaming_result = filetools.rename_file(
            source=str(self.tmp_dir_to_rename),
            destination=str(self.tmp_destination_successful),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], f"Unable to rename {Path(str(self.tmp_dir_to_rename).strip()).expanduser().resolve()}: source target is not a file.")
        self.assertEqual(outputs[-3], f"Destination: {self.tmp_destination_successful}")
        self.assertFalse(renaming_result)

    def test_rename_failed_invalid_destination_protected_and_outside_allowed(self) -> None:
        outputs: list[str] = []
        fake_invalid_destinations: list[str] = [
            str(self.tmp_destination_protected),
            str(self.tmp_destination_outside_allowed),
            "   ",
        ]
        for fake_invalid_destination in fake_invalid_destinations:
            with self.subTest(fake_invalid_destination=fake_invalid_destination):
                renaming_result = filetools.rename_file(
                    source=str(self.tmp_source_successful),
                    destination=fake_invalid_destination,
                    reason="User needs to rename this file.",
                    config=self.config,
                    output_function=outputs.append
                )
                self.assertEqual(outputs[-1], "Unable to rename: invalid destination.")
                self.assertFalse(renaming_result)
                self.assertTrue(self.tmp_source_successful.exists())

    def test_rename_failed_destination_existed(self) -> None:
        outputs: list[str] = []
        renaming_result = filetools.rename_file(
            source=str(self.tmp_source_successful),
            destination=str(self.tmp_destination_is_dir),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: destination target already exists.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_successful.exists())

    def test_rename_failed_destination_parent_does_not_exist(self) -> None:
        outputs: list[str] = []
        renaming_result = filetools.rename_file(
            source=str(self.tmp_source_successful),
            destination=str(self.tmp_destination_parent_not_exist),
            reason="User needs to rename this file.",
            config=self.config,
            input_function=lambda fake_input: "Yes",
            output_function=outputs.append
        )
        self.assertEqual(outputs[-1], "Unable to rename: destination target's directory does not exist.")
        self.assertFalse(renaming_result)
        self.assertTrue(self.tmp_source_successful.exists())


if __name__ == '__main__':
    unittest.main()
