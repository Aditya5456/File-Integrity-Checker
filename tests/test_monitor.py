import os
import tempfile
import unittest
from pathlib import Path

from integrity_checker.core import IntegrityStore
from integrity_checker.monitor import IntegrityWatchHandler, _same_or_child, build_reconciliation_report


class FakeEvent:
    def __init__(self, event_type, src_path, *, is_directory=False, dest_path=None):
        self.event_type = event_type
        self.src_path = str(src_path)
        self.is_directory = is_directory
        self.dest_path = str(dest_path) if dest_path is not None else None


class IntegrityWatchHandlerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.logs = self.root / "logs"
        self.logs.mkdir()
        self.state = self.root / "private-state"
        self.store = IntegrityStore(self.state)
        self.log_a = self.logs / "app.log"
        self.log_a.write_text("initial log entry\n", encoding="utf-8")
        self.store.init(self.logs)
        self.reports = []
        self.handler = IntegrityWatchHandler(
            self.store,
            self.logs,
            self.reports.append,
            debounce_seconds=30,
        )
        self.handler.activate()

    def tearDown(self):
        self.handler.close(flush_pending=False)
        self.temp.cleanup()

    def _send(self, event):
        self.handler.on_any_event(event)
        self.handler.flush_pending()
        return self.reports

    def test_modified_event_reports_hash_mismatch(self):
        self.log_a.write_text("tampered content\n", encoding="utf-8")
        reports = self._send(FakeEvent("modified", self.log_a))
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0].results[0].status, "MODIFIED")

    def test_created_event_reports_added_file(self):
        added = self.logs / "new.log"
        added.write_text("new content\n", encoding="utf-8")
        reports = self._send(FakeEvent("created", added))
        self.assertEqual(reports[0].results[0].status, "ADDED")

    def test_deleted_event_reports_missing_file(self):
        self.log_a.unlink()
        reports = self._send(FakeEvent("deleted", self.log_a))
        self.assertEqual(reports[0].results[0].status, "MISSING")

    def test_moved_event_reports_old_path_missing_and_new_path_added(self):
        moved = self.logs / "app.log.1"
        self.log_a.rename(moved)
        self.handler.on_any_event(FakeEvent("moved", self.log_a, dest_path=moved))
        self.handler.flush_pending()
        self.assertEqual(len(self.reports), 2)
        statuses = {report.results[0].status for report in self.reports}
        self.assertEqual(statuses, {"MISSING", "ADDED"})

    def test_events_outside_monitored_directory_are_ignored(self):
        outside = self.root / "outside.log"
        outside.write_text("outside\n", encoding="utf-8")
        self._send(FakeEvent("created", outside))
        self.assertEqual(self.reports, [])

    def test_state_directory_events_are_ignored(self):
        self.state.mkdir(parents=True, exist_ok=True)
        state_file = self.state / "unrelated.tmp"
        state_file.write_text("state\n", encoding="utf-8")
        self._send(FakeEvent("created", state_file))
        self.assertEqual(self.reports, [])

    def test_burst_events_for_same_path_are_coalesced(self):
        self.log_a.write_text("changed\n", encoding="utf-8")
        self.handler.on_any_event(FakeEvent("modified", self.log_a))
        self.handler.on_any_event(FakeEvent("modified", self.log_a))
        self.handler.on_any_event(FakeEvent("created", self.log_a))
        self.handler.flush_pending()
        self.assertEqual(len(self.reports), 1)
        self.assertEqual(self.reports[0].events, ("created", "modified"))

    def test_directory_metadata_noise_is_ignored(self):
        self.handler.on_any_event(FakeEvent("modified", self.logs, is_directory=True))
        self.handler.flush_pending()
        self.assertEqual(self.reports, [])

    def test_reconciliation_report_includes_only_discrepancies(self):
        self.log_a.write_text("tampered by polling scan\n", encoding="utf-8")
        report = build_reconciliation_report(self.store, self.logs)
        self.assertEqual(report.events, ("scheduled-reconciliation",))
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].status, "MODIFIED")

    def test_clean_reconciliation_report_has_no_discrepancies(self):
        report = build_reconciliation_report(self.store, self.logs)
        self.assertEqual(report.results, ())
        self.assertEqual(report.errors, ())

    def test_path_scope_helper_handles_filesystem_root(self):
        if os.name == "nt":
            self.skipTest("POSIX root-specific assertion")
        self.assertTrue(_same_or_child(Path("/tmp/example.log"), Path("/")))


if __name__ == "__main__":
    unittest.main()
