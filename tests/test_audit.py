import tempfile
import unittest
from pathlib import Path

from integrity_checker.audit import AuditLog
from integrity_checker.core import IntegrityError


class AuditLogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "events.jsonl"
        self.key = b"k" * 32

    def tearDown(self):
        self.temp.cleanup()

    def test_append_and_verify_chain(self):
        audit = AuditLog(self.path, self.key)
        self.assertEqual(audit.append({"status": "MODIFIED", "path": "app.log"}), 1)
        self.assertEqual(audit.append({"status": "ADDED", "path": "new.log"}), 2)
        self.assertEqual(AuditLog(self.path, self.key).verify(), 2)

    def test_tampered_event_is_detected(self):
        audit = AuditLog(self.path, self.key)
        audit.append({"status": "MODIFIED"})
        self.path.write_text(self.path.read_text(encoding="utf-8").replace("MODIFIED", "UNMODIFIED"), encoding="utf-8")
        with self.assertRaisesRegex(IntegrityError, "authentication failed"):
            AuditLog(self.path, self.key)

    def test_truncated_event_log_is_detected_by_head_anchor(self):
        audit = AuditLog(self.path, self.key)
        audit.append({"event": 1})
        audit.append({"event": 2})
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.path.write_text(lines[0] + "\n", encoding="utf-8")
        with self.assertRaisesRegex(IntegrityError, "does not match its authenticated head"):
            AuditLog(self.path, self.key)

    def test_removed_head_is_detected(self):
        audit = AuditLog(self.path, self.key)
        audit.append({"event": 1})
        audit.head_path.unlink()
        with self.assertRaisesRegex(IntegrityError, "do not match"):
            AuditLog(self.path, self.key)

    def test_append_refuses_to_extend_tampered_chain(self):
        audit = AuditLog(self.path, self.key)
        audit.append({"event": "first"})
        self.path.write_text(self.path.read_text(encoding="utf-8") + "{}\n", encoding="utf-8")
        with self.assertRaises(IntegrityError):
            audit.append({"event": "second"})


if __name__ == "__main__":
    unittest.main()
