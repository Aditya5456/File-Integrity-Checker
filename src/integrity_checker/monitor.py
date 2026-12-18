"""Near-real-time filesystem monitoring for integrity-checker.

The event backend is provided by Watchdog. Event bursts are debounced before
hashing so an application can finish a write or atomic log rotation first.
"""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .core import FileResult, IntegrityError, IntegrityStore, utc_now

try:  # Keep init/check/update usable if the optional runtime dependency is absent.
    from watchdog.events import FileSystemEventHandler
except ImportError:  # pragma: no cover - exercised only in dependency-free installs
    class FileSystemEventHandler:  # type: ignore[no-redef]
        """Fallback base; the actual observer is imported only by run_watch."""


@dataclass(frozen=True)
class WatchReport:
    timestamp: str
    path: str
    events: tuple[str, ...]
    results: tuple[FileResult, ...] = field(default_factory=tuple)
    errors: tuple[str, ...] = field(default_factory=tuple)


@dataclass
class _PendingEvent:
    timer: threading.Timer
    token: object
    events: set[str]
    is_directory: bool


ReportCallback = Callable[[WatchReport], None]


def _normalized_path(path: Path | str) -> str:
    return os.path.normcase(os.path.abspath(os.fspath(path)))


def _same_or_child(path: Path | str, root: Path | str) -> bool:
    candidate = _normalized_path(path)
    normalized_root = _normalized_path(root)
    if normalized_root == os.path.normcase(os.path.abspath(os.sep)):
        return candidate.startswith(normalized_root)
    parent = normalized_root.rstrip(os.sep)
    return candidate == parent or candidate.startswith(parent + os.sep)


class IntegrityWatchHandler(FileSystemEventHandler):
    """Debounce filesystem events and ask IntegrityStore to verify affected paths."""

    RELEVANT_EVENTS = {"created", "modified", "deleted", "moved"}

    def __init__(
        self,
        store: IntegrityStore,
        target: Path,
        on_report: ReportCallback,
        *,
        debounce_seconds: float = 0.75,
    ) -> None:
        super().__init__()
        if debounce_seconds < 0:
            raise ValueError("debounce_seconds cannot be negative")
        self.store = store
        self.target = target.absolute()
        self.target_is_directory = self.target.is_dir()
        self.on_report = on_report
        self.debounce_seconds = debounce_seconds
        self._lock = threading.RLock()
        self._pending: dict[str, tuple[Path, _PendingEvent]] = {}
        self._ready = threading.Event()
        self._closed = False

    def activate(self) -> None:
        """Allow debounced events to be emitted after the initial scan is printed."""
        self._ready.set()

    def on_any_event(self, event) -> None:  # Watchdog invokes this for every event.
        event_type = getattr(event, "event_type", "")
        if event_type not in self.RELEVANT_EVENTS:
            return
        is_directory = bool(getattr(event, "is_directory", False))
        # Directory metadata changes are noisy; child create/delete events carry
        # the content-relevant information we need.
        if is_directory and event_type == "modified":
            return

        source = getattr(event, "src_path", None)
        if source:
            label = "moved-from" if event_type == "moved" else event_type
            self._queue_path(Path(source), label, is_directory)

        if event_type == "moved":
            destination = getattr(event, "dest_path", None)
            if destination:
                self._queue_path(Path(destination), "moved-to", is_directory)

    def _is_relevant_path(self, path: Path) -> bool:
        if self.target_is_directory:
            return _same_or_child(path, self.target)
        return _normalized_path(path) == _normalized_path(self.target)

    def _queue_path(self, path: Path, event_label: str, is_directory: bool) -> None:
        # Do not follow the event path: it may be a symlink created by an attacker.
        path = Path(os.path.abspath(os.fspath(path)))
        if not self._is_relevant_path(path):
            return
        if _same_or_child(path, self.store.state_dir):
            return

        key = _normalized_path(path)
        with self._lock:
            if self._closed:
                return
            previous = self._pending.get(key)
            events = set(previous[1].events) if previous else set()
            if previous:
                previous[1].timer.cancel()
            events.add(event_label)
            token = object()
            timer = threading.Timer(
                self.debounce_seconds,
                self._flush_timer,
                args=(key, token),
            )
            timer.daemon = True
            self._pending[key] = (
                path,
                _PendingEvent(timer, token, events, is_directory),
            )
            timer.start()

    def _flush_timer(self, key: str, token: object) -> None:
        with self._lock:
            item = self._pending.get(key)
            if item is None or item[1].token is not token:
                return
            path, pending = self._pending.pop(key)
        self._ready.wait()
        self._emit_for_path(path, pending.events)

    def flush_pending(self) -> None:
        """Synchronously process pending paths; useful for graceful shutdown/tests."""
        with self._lock:
            pending = list(self._pending.values())
            self._pending.clear()
        self._ready.wait()
        for path, item in pending:
            item.timer.cancel()
            self._emit_for_path(path, item.events)

    def close(self, *, flush_pending: bool = True) -> None:
        self._ready.set()
        with self._lock:
            if self._closed:
                return
            self._closed = True
        if flush_pending:
            self.flush_pending()
        else:
            with self._lock:
                pending = list(self._pending.values())
                self._pending.clear()
            for _, item in pending:
                item.timer.cancel()

    def _emit_for_path(self, path: Path, events: set[str]) -> None:
        try:
            results, errors = self.store.check(path)
        except IntegrityError as exc:
            results, errors = [], [str(exc)]
        except Exception as exc:  # Keep the watcher alive if a single event fails.
            results, errors = [], [f"Unexpected monitoring error for '{path}': {exc}"]

        order = {name: index for index, name in enumerate(("created", "modified", "deleted", "moved-from", "moved-to"))}
        report = WatchReport(
            timestamp=utc_now(),
            path=os.fspath(path),
            events=tuple(sorted(events, key=lambda value: order.get(value, 99))),
            results=tuple(results),
            errors=tuple(errors),
        )
        self.on_report(report)




def build_reconciliation_report(store: IntegrityStore, target: Path) -> WatchReport:
    """Run a full reconciliation scan and return only discrepancies."""
    try:
        results, errors = store.check(target)
        discrepancies = [result for result in results if result.status != "UNMODIFIED"]
    except IntegrityError as exc:
        discrepancies, errors = [], [str(exc)]
    return WatchReport(
        timestamp=utc_now(),
        path=os.fspath(target),
        events=("scheduled-reconciliation",),
        results=tuple(discrepancies),
        errors=tuple(errors),
    )


def emit_watch_report(report: WatchReport, *, json_output: bool = False) -> None:
    """Print one report in human-readable or JSON Lines format."""
    if json_output:
        payload = {
            "timestamp": report.timestamp,
            "path": report.path,
            "events": list(report.events),
            "results": [
                {"path": result.path, "status": result.status, "detail": result.detail}
                for result in report.results
            ],
            "errors": list(report.errors),
        }
        print(json.dumps(payload, ensure_ascii=False), flush=True)
        return

    print(
        f"\n[{report.timestamp}] Filesystem event(s): {', '.join(report.events)} | {report.path}",
        flush=True,
    )
    if report.results:
        for result in report.results:
            if result.status == "UNMODIFIED":
                print(f"Status: Unmodified | {result.path}", flush=True)
            elif result.status == "MODIFIED":
                print(f"Status: ALERT - Modified (SHA-256 mismatch) | {result.path}", flush=True)
            elif result.status == "MISSING":
                print(f"Status: ALERT - Missing (deleted or unavailable) | {result.path}", flush=True)
            elif result.status == "ADDED":
                print(f"Status: ALERT - Added (not present in baseline) | {result.path}", flush=True)
            else:
                print(f"Status: Error | {result.path} | {result.detail}", flush=True)
    elif not report.errors:
        print("Status: No file-level discrepancy found for this event.", flush=True)

    for error in report.errors:
        print(f"Status: Error | {error}", flush=True)


def run_watch(
    store: IntegrityStore,
    target: Path,
    *,
    debounce_seconds: float = 0.75,
    json_output: bool = False,
    polling: bool = False,
    rescan_interval: float = 300.0,
) -> int:
    """Watch a baseline-covered file/directory until interrupted."""
    try:
        if polling:
            from watchdog.observers.polling import PollingObserver as Observer
        else:
            from watchdog.observers import Observer
    except ImportError as exc:
        raise IntegrityError(
            "Real-time monitoring requires Watchdog. Install the project dependencies with "
            "'python -m pip install -e .' (or 'python -m pip install watchdog')."
        ) from exc

    from .core import normalize_input_path

    normalized = normalize_input_path(target, must_exist=True)
    store._reject_state_target(normalized)
    if not (normalized.is_file() or normalized.is_dir()):
        raise IntegrityError(f"'{normalized}' is not a regular file or directory.")

    if rescan_interval < 0 or rescan_interval > 86400:
        raise IntegrityError("Reconciliation interval must be between 0 and 86400 seconds.")

    # Validate the baseline before starting the observer. The initial full scan
    # is repeated after the observer starts to close the startup race window.
    store.check(normalized)

    from .audit import AuditLog
    from .notifications import WebhookNotifier

    audit = AuditLog(store.state_dir / "events.jsonl", store._ensure_key(create=False))
    def report_notifier_error(message: str) -> None:
        print(f"WEBHOOK WARNING: {message}", file=__import__("sys").stderr, flush=True)

    try:
        notifier = WebhookNotifier.from_environment(on_error=report_notifier_error)
    except ValueError as exc:
        raise IntegrityError(f"Invalid webhook configuration: {exc}") from exc

    def handle_report(report: WatchReport) -> None:
        event_payload = {
            "timestamp": report.timestamp,
            "path": report.path,
            "events": list(report.events),
            "results": [
                {"path": result.path, "status": result.status, "detail": result.detail}
                for result in report.results
            ],
            "errors": list(report.errors),
        }
        try:
            audit.append(event_payload)
        except IntegrityError as exc:
            message = f"AUDIT ERROR: {exc}"
            print(message, file=__import__("sys").stderr, flush=True)
        emit_watch_report(report, json_output=json_output)
        suspicious = any(result.status != "UNMODIFIED" for result in report.results) or bool(report.errors)
        if notifier is not None and suspicious:
            notifier.notify({"type": "file_integrity_alert", "version": "3.0.0", **event_payload})

    handler = IntegrityWatchHandler(
        store,
        normalized,
        handle_report,
        debounce_seconds=debounce_seconds,
    )
    observer = Observer()
    try:
        if normalized.is_dir():
            observer.schedule(handler, os.fspath(normalized), recursive=True)
            # Also observe the parent so deletion/rename of the monitored root is seen.
            if normalized.parent != normalized:
                observer.schedule(handler, os.fspath(normalized.parent), recursive=False)
        else:
            observer.schedule(handler, os.fspath(normalized.parent), recursive=False)
        observer.start()
    except (OSError, RuntimeError) as exc:
        handler.close(flush_pending=False)
        if notifier is not None:
            notifier.close()
        raise IntegrityError(f"Cannot start filesystem monitoring for '{normalized}': {exc}") from exc

    try:
        initial_results, initial_errors = store.check(normalized)
        handle_report(
            WatchReport(
                timestamp=utc_now(),
                path=os.fspath(normalized),
                events=("initial-scan",),
                results=tuple(initial_results),
                errors=tuple(initial_errors),
            )
        )
        rescan_text = "disabled" if rescan_interval == 0 else f"every {rescan_interval:g}s"
        webhook_text = "enabled" if notifier is not None else "disabled (set FIC_WEBHOOK_URL to enable)"
        print(
            f"Monitoring {normalized} (debounce: {debounce_seconds:g}s, reconciliation: {rescan_text}, "
            f"webhook: {webhook_text}). Press Ctrl+C to stop.",
            flush=True,
        )
        handler.activate()
        next_rescan = time.monotonic() + rescan_interval if rescan_interval > 0 else None
        while observer.is_alive():
            time.sleep(0.5)
            if next_rescan is not None and time.monotonic() >= next_rescan:
                handle_report(build_reconciliation_report(store, normalized))
                next_rescan = time.monotonic() + rescan_interval
    except KeyboardInterrupt:
        print("\nMonitoring stopped.", flush=True)
    finally:
        observer.stop()
        observer.join(timeout=5)
        handler.close(flush_pending=True)
        if notifier is not None:
            notifier.close()
    return 0
