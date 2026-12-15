import json
import tempfile
import unittest
from pathlib import Path

from integrity_checker.core import IntegrityError, IntegrityStore


class IntegrityCheckerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.logs = self.root / "logs"
        self.logs.mkdir()
        self.state = self.root / "private-state"
        self.store = IntegrityStore(self.state)
        self.log_a = self.logs / "app.log"
        self.log_b = self.logs / "auth.log"
        self.log_a.write_text("first log entry\n", encoding="utf-8")
        self.log_b.write_text("login successful\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_init_and_check_unmodified_directory(self):
        count, _ = self.store.init(self.logs)
        self.assertEqual(count, 2)
        results, errors = self.store.check(self.logs)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        self.assertTrue(all(result.status == "UNMODIFIED" for result in results))

    def test_detect_modified_file(self):
        self.store.init(self.logs)
        self.log_a.write_text("tampered content\n", encoding="utf-8")
        results, _ = self.store.check(self.log_a)
        self.assertEqual(results[0].status, "MODIFIED")

    def test_detect_added_and_missing_files(self):
        self.store.init(self.logs)
        self.log_b.unlink()
        (self.logs / "new.log").write_text("new file\n", encoding="utf-8")
        results, _ = self.store.check(self.logs)
        statuses = {result.status for result in results}
        self.assertIn("MISSING", statuses)
        self.assertIn("ADDED", statuses)

    def test_update_accepts_new_contents(self):
        self.store.init(self.logs)
        self.log_a.write_text("approved rotation\n", encoding="utf-8")
        count, kind = self.store.update(self.log_a)
        self.assertEqual((count, kind), (1, "file"))
        results, _ = self.store.check(self.log_a)
        self.assertEqual(results[0].status, "UNMODIFIED")

    def test_new_file_can_be_added_to_baseline_by_update(self):
        self.store.init(self.logs)
        new_file = self.logs / "new.log"
        new_file.write_text("approved new file\n", encoding="utf-8")
        self.store.update(new_file)
        results, _ = self.store.check(new_file)
        self.assertEqual(results[0].status, "UNMODIFIED")

    def test_manifest_tampering_is_detected(self):
        self.store.init(self.logs)
        manifest = self.state / "baseline.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["payload"]["scopes"] = {}
        manifest.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaisesRegex(IntegrityError, "AUTHENTICATION FAILED"):
            self.store.check(self.logs)

    def test_missing_file_is_reported(self):
        self.store.init(self.logs)
        self.log_a.unlink()
        results, _ = self.store.check(self.log_a)
        self.assertEqual(results[0].status, "MISSING")

    def test_deleted_subdirectory_is_reported_as_missing(self):
        nested = self.logs / "nested"
        nested.mkdir()
        nested_log = nested / "service.log"
        nested_log.write_text("service started\n", encoding="utf-8")
        self.store.init(self.logs)
        nested_log.unlink()
        nested.rmdir()
        results, _ = self.store.check(nested)
        self.assertEqual(results[0].status, "MISSING")

    def test_unknown_missing_path_is_an_operational_error(self):
        self.store.init(self.logs)
        with self.assertRaisesRegex(IntegrityError, "not recorded in the baseline"):
            self.store.check(self.logs / "unknown.log")

    def test_symlink_target_is_rejected(self):
        self.store.init(self.logs)
        link = self.root / "linked.log"
        try:
            link.symlink_to(self.log_a)
        except (OSError, NotImplementedError):
            self.skipTest("Symlinks are not available on this platform")
        with self.assertRaisesRegex(IntegrityError, "Symbolic-link targets"):
            self.store.check(link)

    def test_manual_reinitialization_accepts_current_state(self):
        self.store.init(self.logs)
        self.log_a.write_text("approved maintenance change\n", encoding="utf-8")
        before, _ = self.store.check(self.log_a)
        self.assertEqual(before[0].status, "MODIFIED")
        self.store.init(self.logs)
        after, _ = self.store.check(self.log_a)
        self.assertEqual(after[0].status, "UNMODIFIED")

    def test_state_permissions_are_restricted_on_posix(self):
        if __import__("os").name == "nt":
            self.skipTest("POSIX permission bits are not enforced on Windows")
        self.store.init(self.logs)
        import stat
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.state / "baseline.key").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.state / "baseline.json").stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
