"""Tamper-evident local audit log for integrity monitoring events."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from .core import IntegrityError, canonical_json

GENESIS = "0" * 64


class AuditLog:
    """Append-only JSONL audit log with an HMAC hash chain and anchored head.

    The event log and its authenticated head are stored in the protected state
    directory. This detects edits, reordering, and truncation of the event log
    unless an attacker can also replace the local HMAC key and anchor.
    """

    def __init__(self, path: Path, key: bytes) -> None:
        self.path = Path(path)
        self.head_path = self.path.with_suffix(self.path.suffix + ".head")
        self._key = key
        self._lock = threading.RLock()
        self._sequence, self._last_mac = self._verify_and_read_head()
        self._capture_file_signatures()

    @staticmethod
    def _head_body(sequence: int, last_hmac: str) -> dict[str, Any]:
        return {"sequence": sequence, "last_hmac": last_hmac}

    def _mac(self, value: dict[str, Any]) -> str:
        return hmac.new(self._key, canonical_json(value), hashlib.sha256).hexdigest()

    def _read_head(self) -> tuple[int, str] | None:
        if not self.head_path.exists():
            return None
        try:
            envelope = json.loads(self.head_path.read_text(encoding="utf-8"))
            body = envelope["payload"]
            supplied = envelope["hmac_sha256"]
            if not isinstance(body, dict) or not isinstance(supplied, str):
                raise ValueError("invalid head structure")
            expected = self._mac(body)
            if not hmac.compare_digest(expected, supplied):
                raise ValueError("head authentication failed")
            sequence = body.get("sequence")
            last_hmac = body.get("last_hmac")
            if not isinstance(sequence, int) or sequence < 0 or not isinstance(last_hmac, str):
                raise ValueError("invalid head values")
            if len(last_hmac) != 64:
                raise ValueError("invalid head digest")
            return sequence, last_hmac
        except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise IntegrityError(f"Audit head is damaged or unauthenticated: {exc}") from exc

    def _verify_and_read_head(self) -> tuple[int, str]:
        log_exists = self.path.exists()
        head = self._read_head()
        if not log_exists and head is None:
            return 0, GENESIS
        if not log_exists or head is None:
            raise IntegrityError("Audit log and authenticated head do not match; audit history may be truncated or missing.")

        sequence = 0
        previous = GENESIS
        try:
            with self.path.open("rb") as stream:
                for line_number, raw_line in enumerate(stream, 1):
                    if not raw_line.endswith(b"\n"):
                        raise ValueError(f"incomplete record at line {line_number}")
                    try:
                        envelope = json.loads(raw_line.decode("utf-8"))
                        body = envelope["record"]
                        supplied = envelope["hmac_sha256"]
                    except (UnicodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
                        raise ValueError(f"invalid record at line {line_number}: {exc}") from exc
                    if not isinstance(body, dict) or not isinstance(supplied, str):
                        raise ValueError(f"invalid record structure at line {line_number}")
                    sequence += 1
                    if body.get("sequence") != sequence:
                        raise ValueError(f"unexpected sequence at line {line_number}")
                    if body.get("previous_hmac") != previous:
                        raise ValueError(f"broken HMAC chain at line {line_number}")
                    expected = self._mac(body)
                    if not hmac.compare_digest(expected, supplied):
                        raise ValueError(f"record authentication failed at line {line_number}")
                    previous = supplied
        except (OSError, UnicodeError, ValueError) as exc:
            raise IntegrityError(f"Audit log verification failed: {exc}") from exc

        if head != (sequence, previous):
            raise IntegrityError("Audit log does not match its authenticated head; records may have been altered or removed.")
        return sequence, previous

    @staticmethod
    def _file_signature(path: Path) -> tuple[int, int, int, int] | None:
        try:
            info = path.stat()
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise IntegrityError(f"Cannot inspect audit file '{path}': {exc}") from exc

    def _capture_file_signatures(self) -> None:
        self._log_signature = self._file_signature(self.path)
        self._head_signature = self._file_signature(self.head_path)

    def verify(self) -> int:
        """Verify the complete audit chain and return the number of records."""
        with self._lock:
            self._sequence, self._last_mac = self._verify_and_read_head()
            self._capture_file_signatures()
            return self._sequence

    def append(self, event: dict[str, Any]) -> int:
        """Append one event, fsync it, then atomically advance the authenticated head."""
        with self._lock:
            # Detect ordinary external edits without rescanning the entire log
            # on every event. A changed inode/size/mtime forces full verification.
            current_signatures = (self._file_signature(self.path), self._file_signature(self.head_path))
            if current_signatures != (self._log_signature, self._head_signature):
                self._sequence, self._last_mac = self._verify_and_read_head()
                self._capture_file_signatures()
            body = {
                "sequence": self._sequence + 1,
                "previous_hmac": self._last_mac,
                "event": event,
            }
            record_mac = self._mac(body)
            envelope = {"record": body, "hmac_sha256": record_mac}
            encoded = json.dumps(envelope, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"

            self.path.parent.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                self.path.parent.chmod(0o700)
            try:
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
                if hasattr(os, "O_BINARY"):
                    flags |= os.O_BINARY
                fd = os.open(self.path, flags, 0o600)
                try:
                    if os.name != "nt":
                        os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "ab", closefd=False) as stream:
                        stream.write(encoded)
                        stream.flush()
                        os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError as exc:
                raise IntegrityError(f"Cannot append audit event to '{self.path}': {exc}") from exc

            self._write_head(self._sequence + 1, record_mac)
            self._sequence += 1
            self._last_mac = record_mac
            self._capture_file_signatures()
            return self._sequence

    def _write_head(self, sequence: int, last_hmac: str) -> None:
        body = self._head_body(sequence, last_hmac)
        envelope = {"payload": body, "hmac_sha256": self._mac(body)}
        encoded = json.dumps(envelope, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        self.head_path.parent.mkdir(parents=True, exist_ok=True)
        fd = None
        temp_name = None
        try:
            fd, temp_name = tempfile.mkstemp(prefix=f".{self.head_path.name}.", dir=self.head_path.parent)
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                fd = None
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, self.head_path)
            temp_name = None
            if os.name != "nt":
                self.head_path.chmod(0o600)
        except OSError as exc:
            raise IntegrityError(f"Cannot update audit head '{self.head_path}': {exc}") from exc
        finally:
            if fd is not None:
                os.close(fd)
            if temp_name is not None:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
