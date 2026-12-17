import unittest
import json
import tempfile

from datetime import datetime, timezone
from pathlib import Path
from dataclasses import FrozenInstanceError
from lics.security.audit import AuditEvent, record_audit_event
from lics.security.decisions import Decision
from lics.security.actions import ActionType


class TestAudit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp_dir.cleanup)
        self.base = Path(self._tmp_dir.name)

    def test_audit_event_immutable(self) -> None:
        fake_event = AuditEvent.create(
            action_type=ActionType.DELETE_FILE,
            target=str(self.base / "deletethis.txt"),
            decision=Decision.CONFIRM,
            approved=True,
            outcome="Target deleted."
        )

        with self.assertRaises(FrozenInstanceError):
            fake_event.target = str(self.base / "sendaway.txt") # type: ignore

    def test_timestamp_timezone_utc(self) -> None:
        fake_event = AuditEvent.create(
            action_type=ActionType.RENAME_FILE,
            target=str(self.base / "renamethis.txt"),
            decision=Decision.CONFIRM,
            approved=False,
            outcome="Renaming process aborted due to user's denial."
        )

        self.assertEqual(datetime.fromisoformat(fake_event.timestamp).tzinfo, timezone.utc)

    def test_creates_jsonl_path_automatically(self) -> None:
        fake_event = AuditEvent.create(
            action_type=ActionType.READ_FILE,
            target=str(self.base / "readthis.txt"),
            decision=Decision.CONFIRM,
            approved=False,
            outcome="Renaming process aborted due to user's denial."
        )
        log_path = self.base / "nested" / "logs" / "audit.jsonl"
        record_audit_event(fake_event, log_path)
        log = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])

        self.assertEqual(log["event"], "Authorization")
        self.assertEqual(log["timestamp"], fake_event.timestamp)
        self.assertEqual(log["action_type"], fake_event.action_type.value)
        self.assertEqual(log["target"], fake_event.target)
        self.assertEqual(log["decision"], fake_event.decision.value)
        self.assertEqual(log["approved"], fake_event.approved)
        self.assertEqual(log["outcome"], fake_event.outcome)

    def test_creates_jsonl_path_automatically_with_destination(self) -> None:
        fake_event = AuditEvent.create(
            action_type=ActionType.RENAME_FILE,
            target=str(self.base / "renamethis.txt"),
            destination=str(self.base / "tothis.txt"),
            decision=Decision.CONFIRM,
            approved=False,
            outcome="Renaming process aborted due to user's denial."
        )
        log_path = self.base / "nested" / "logs" / "audit.jsonl"
        record_audit_event(fake_event, log_path)
        log = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])

        self.assertEqual(log["event"], "Authorization")
        self.assertEqual(log["timestamp"], fake_event.timestamp)
        self.assertEqual(log["action_type"], fake_event.action_type.value)
        self.assertEqual(log["target"], fake_event.target)
        self.assertEqual(log["destination"], fake_event.destination)
        self.assertEqual(log["decision"], fake_event.decision.value)
        self.assertEqual(log["approved"], fake_event.approved)
        self.assertEqual(log["outcome"], fake_event.outcome)


    def test_appends_lines_not_overwriting(self) -> None:
        fake_event_1 = AuditEvent.create(
            action_type=ActionType.DELETE_FILE,
            target=str(self.base / "deletethis.txt"),
            decision=Decision.CONFIRM,
            approved=True,
            outcome="Target deleted."
        )
        fake_event_2 = AuditEvent.create(
            action_type=ActionType.RENAME_FILE,
            target=str(self.base / "renamethis.txt"),
            decision=Decision.CONFIRM,
            approved=None,
            outcome="Renaming process aborted due to invalid confirmation."
        )
        log_file_path = self.base / "audit.jsonl"
        record_audit_event(fake_event_1, log_file_path)
        record_audit_event(fake_event_2, log_file_path)

        logs = log_file_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(logs), 2)
        self.assertEqual(json.loads(logs[0])["action_type"], fake_event_1.action_type)
        self.assertEqual(json.loads(logs[1])["action_type"], fake_event_2.action_type)


if __name__ == '__main__':
    unittest.main()
