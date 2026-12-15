"""Core functionality for the File Integrity Checker."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


APP_NAME = "integrity-checker"
FORMAT_VERSION = 1
CHUNK_SIZE = 1024 * 1024


class IntegrityError(Exception):
    """Raised when an integrity operation cannot be completed safely."""


@dataclass
class FileResult:
    path: str
    status: str
    detail: str = ""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def default_state_dir() -> Path:
    """Return a per-user state directory appropriate for the current OS."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / APP_NAME / "state"
        return Path.home() / "AppData" / "Local" / APP_NAME / "state"

    if sys_platform() == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME

    base = os.environ.get("XDG_STATE_HOME")
    if base:
        return Path(base) / APP_NAME
    return Path.home() / ".local" / "state" / APP_NAME


def sys_platform() -> str:
    # Kept as a tiny helper to avoid exposing platform logic elsewhere.
    import sys

    return sys.platform


def normalize_input_path(path: Path, *, must_exist: bool = False) -> Path:
    """Normalize a user-supplied path while refusing a symlink as the target."""
    expanded = path.expanduser()
    try:
        if expanded.is_symlink():
            raise IntegrityError(f"Symbolic-link targets are not accepted: '{path}'")
    except OSError as exc:
        raise IntegrityError(f"Cannot inspect path '{path}': {exc}") from exc
    return normalize_path(expanded, must_exist=must_exist)


def normalize_path(path: Path, *, must_exist: bool = False) -> Path:
    """Return an absolute normalized path, resolving symlinks if it exists."""
    expanded = path.expanduser()
    if must_exist:
        try:
            return expanded.resolve(strict=True)
        except OSError as exc:
            raise IntegrityError(f"Cannot access '{path}': {exc}") from exc

    try:
        if expanded.exists():
            return expanded.resolve(strict=True)
    except OSError:
        pass
    return Path(os.path.abspath(os.fspath(expanded)))


def is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _ensure_private_directory(path: Path) -> None:
    try:
        path.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            path.chmod(0o700)
    except OSError as exc:
        raise IntegrityError(f"Cannot create secure state directory '{path}': {exc}") from exc


def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write a file atomically, applying restrictive permissions on POSIX."""
    _ensure_private_directory(path.parent)
    fd = None
    temp_name = None
    try:
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        if os.name != "nt":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            fd = None
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, path)
        temp_name = None
        if os.name != "nt":
            path.chmod(mode)
    except OSError as exc:
        raise IntegrityError(f"Cannot safely write '{path}': {exc}") from exc
    finally:
        if fd is not None:
            os.close(fd)
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass


def sha256_file(path: Path) -> dict[str, int | str]:
    """Hash a regular file and reject obvious races or symlink substitution."""
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    try:
        before = path.lstat()
        if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
            raise IntegrityError(f"Not a regular non-symlink file: '{path}'")

        fd = os.open(path, flags)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                raise IntegrityError(f"Not a regular file: '{path}'")
            if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                raise IntegrityError(f"File changed while being opened: '{path}'")

            digest = hashlib.sha256()
            while True:
                chunk = os.read(fd, CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)

            after = os.fstat(fd)
            identity_before = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
            identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            if identity_before != identity_after:
                raise IntegrityError(f"File changed while being hashed: '{path}'")

            return {
                "sha256": digest.hexdigest(),
                "size": int(after.st_size),
                "mtime_ns": int(after.st_mtime_ns),
            }
        finally:
            os.close(fd)
    except IntegrityError:
        raise
    except OSError as exc:
        raise IntegrityError(f"Cannot read '{path}': {exc}") from exc


class IntegrityStore:
    """Manages the signed baseline and file integrity operations."""

    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = normalize_path(state_dir or default_state_dir())
        self.manifest_path = self.state_dir / "baseline.json"
        self.key_path = self.state_dir / "baseline.key"

    def _ensure_key(self, *, create: bool) -> bytes:
        _ensure_private_directory(self.state_dir)
        if self.key_path.exists():
            try:
                key = self.key_path.read_bytes()
            except OSError as exc:
                raise IntegrityError(f"Cannot read HMAC key '{self.key_path}': {exc}") from exc
            if len(key) != 32:
                raise IntegrityError("The HMAC key is invalid. Do not recreate it; restore it from a trusted backup.")
            if os.name != "nt":
                try:
                    self.key_path.chmod(0o600)
                except OSError as exc:
                    raise IntegrityError(f"Cannot secure HMAC key permissions: {exc}") from exc
            return key

        if not create:
            raise IntegrityError(
                "The HMAC key is missing. The baseline cannot be trusted; restore the key from a trusted backup."
            )
        key = secrets.token_bytes(32)
        _atomic_write(self.key_path, key, 0o600)
        return key

    def _read_payload(self) -> dict[str, Any]:
        if not self.manifest_path.exists():
            raise IntegrityError("No baseline exists yet. Run 'integrity-check init PATH' first.")

        key = self._ensure_key(create=False)
        try:
            envelope = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            if not isinstance(envelope, dict):
                raise IntegrityError("The baseline envelope is not a JSON object.")
            payload = envelope.get("payload")
            supplied_mac = envelope.get("hmac_sha256")
        except (OSError, UnicodeError, json.JSONDecodeError, TypeError) as exc:
            raise IntegrityError(f"The baseline is missing, damaged, or invalid: {exc}") from exc

        if not isinstance(payload, dict) or not isinstance(supplied_mac, str):
            raise IntegrityError("The baseline structure is invalid.")
        expected_mac = hmac.new(key, canonical_json(payload), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, supplied_mac):
            raise IntegrityError(
                "BASELINE AUTHENTICATION FAILED: the baseline or its key may have been tampered with. "
                "No integrity result will be trusted."
            )
        if payload.get("format_version") != FORMAT_VERSION:
            raise IntegrityError("Unsupported baseline format version.")
        if not isinstance(payload.get("scopes"), dict):
            raise IntegrityError("Baseline structure is invalid (missing scopes).")
        return payload

    def _write_payload(self, payload: dict[str, Any], *, create_key: bool = False) -> None:
        key = self._ensure_key(create=create_key)
        mac = hmac.new(key, canonical_json(payload), hashlib.sha256).hexdigest()
        envelope = {"payload": payload, "hmac_sha256": mac}
        encoded = json.dumps(envelope, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"
        _atomic_write(self.manifest_path, encoded, 0o600)

    def _new_payload(self) -> dict[str, Any]:
        return {"format_version": FORMAT_VERSION, "algorithm": "SHA-256", "scopes": {}}

    def _files_in_directory(self, root: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
        files: dict[str, dict[str, Any]] = {}
        errors: list[str] = []
        state_dir = self.state_dir

        def walk_error(exc: OSError) -> None:
            errors.append(str(exc))

        for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False, onerror=walk_error):
            current_path = Path(current)
            kept_dirs: list[str] = []
            for dirname in dirnames:
                candidate = current_path / dirname
                try:
                    if candidate.is_symlink():
                        continue
                    resolved = normalize_path(candidate, must_exist=True)
                    if is_relative_to(resolved, state_dir):
                        continue
                    kept_dirs.append(dirname)
                except OSError as exc:
                    errors.append(f"{candidate}: {exc}")
            dirnames[:] = kept_dirs

            for filename in filenames:
                candidate = current_path / filename
                try:
                    if candidate.is_symlink():
                        continue
                    resolved = normalize_path(candidate, must_exist=True)
                    if is_relative_to(resolved, state_dir):
                        continue
                    metadata = sha256_file(resolved)
                    relative = os.path.relpath(resolved, root)
                    files[os.path.normcase(os.fspath(resolved))] = {
                        **metadata,
                        "relative_path": relative,
                    }
                except (OSError, IntegrityError) as exc:
                    errors.append(f"{candidate}: {exc}")
        return files, errors

    def _hash_single(self, path: Path) -> dict[str, Any]:
        resolved = normalize_path(path, must_exist=True)
        if resolved.is_symlink() or not resolved.is_file():
            raise IntegrityError(f"'{path}' is not a regular file.")
        if is_relative_to(resolved, self.state_dir):
            raise IntegrityError("The integrity checker's own state files cannot be monitored as input.")
        return sha256_file(resolved)

    def _reject_state_target(self, target: Path) -> None:
        if is_relative_to(target, self.state_dir):
            raise IntegrityError("The integrity checker's state directory cannot be used as a monitored target.")

    def init(self, target: Path) -> tuple[int, list[str]]:
        target = normalize_input_path(target, must_exist=True)
        self._reject_state_target(target)

        if target.is_dir():
            files, errors = self._files_in_directory(target)
            if errors:
                sample = "\n  ".join(errors[:10])
                remaining = len(errors) - min(len(errors), 10)
                suffix = f"\n  ... and {remaining} more" if remaining else ""
                raise IntegrityError(
                    f"Initialization aborted: {len(errors)} file(s) could not be read. "
                    f"No incomplete baseline was saved.\n  {sample}{suffix}"
                )
            kind = "directory"
        elif target.is_file():
            metadata = self._hash_single(target)
            files = {
                os.path.normcase(os.fspath(target)): {
                    **metadata,
                    "relative_path": target.name,
                }
            }
            kind = "file"
        else:
            raise IntegrityError(f"'{target}' is not a regular file or directory.")

        if self.manifest_path.exists() and not self.key_path.exists():
            raise IntegrityError("Baseline exists but its HMAC key is missing. Restore the key before re-initializing.")

        if self.manifest_path.exists():
            payload = self._read_payload()
        else:
            payload = self._new_payload()
            # Create key before writing any authenticated manifest.
            self._ensure_key(create=True)

        scope_key = os.path.normcase(os.fspath(target))
        payload["scopes"][scope_key] = {
            "scope_path": os.fspath(target),
            "target_kind": kind,
            "initialized_at": utc_now(),
            "files": files,
        }
        self._write_payload(payload)
        return len(files), errors if target.is_dir() else []

    def _find_scope(self, payload: dict[str, Any], target: Path) -> tuple[str, dict[str, Any]]:
        scopes = payload["scopes"]
        target_key = os.path.normcase(os.fspath(target))
        if target_key in scopes:
            return target_key, scopes[target_key]

        # A deleted file may still be resolvable through its record in a directory scope.
        candidates: list[tuple[int, str, dict[str, Any]]] = []
        for key, scope in scopes.items():
            scope_path = Path(scope.get("scope_path", key))
            if scope.get("target_kind") == "directory" and is_relative_to(target, scope_path):
                candidates.append((len(os.fspath(scope_path)), key, scope))
            elif scope.get("target_kind") == "file" and target_key in scope.get("files", {}):
                candidates.append((len(os.fspath(scope_path)), key, scope))
        if candidates:
            _, key, scope = max(candidates, key=lambda item: item[0])
            return key, scope
        raise IntegrityError(
            f"'{target}' is not covered by an initialized baseline. Run 'integrity-check init' for this path first."
        )

    @staticmethod
    def _scope_entries(scope: dict[str, Any], target: Path, is_directory: bool) -> dict[str, dict[str, Any]]:
        entries = scope.get("files", {})
        if not is_directory:
            key = os.path.normcase(os.fspath(target))
            return {key: entries[key]} if key in entries else {}
        return {
            key: value
            for key, value in entries.items()
            if is_relative_to(Path(key), target)
        }

    def check(self, target: Path) -> tuple[list[FileResult], list[str]]:
        payload = self._read_payload()
        normalized = normalize_input_path(target)
        self._reject_state_target(normalized)
        scope_key, scope = self._find_scope(payload, normalized)
        del scope_key

        is_directory = normalized.is_dir()
        if not normalized.exists():
            target_key = os.path.normcase(os.fspath(normalized))
            scope_path = Path(scope.get("scope_path", ""))
            known_descendants = any(
                key != target_key and is_relative_to(Path(key), normalized)
                for key in scope.get("files", {})
            )
            if target_key not in scope.get("files", {}) and (
                normalized == scope_path or known_descendants
            ) and scope.get("target_kind") == "directory":
                is_directory = True
        if normalized.exists() and not (normalized.is_file() or is_directory):
            raise IntegrityError(f"'{normalized}' is not a regular file or directory.")

        expected = self._scope_entries(scope, normalized, is_directory)
        if not is_directory and not normalized.exists() and not expected:
            raise IntegrityError(f"'{normalized}' does not exist and is not recorded in the baseline.")
        current: dict[str, dict[str, Any]] = {}
        errors: list[str] = []

        if is_directory:
            current, errors = self._files_in_directory(normalized)
        elif normalized.exists():
            try:
                current[os.path.normcase(os.fspath(normalized))] = self._hash_single(normalized)
            except IntegrityError as exc:
                errors.append(str(exc))
        else:
            current = {}

        results: list[FileResult] = []
        for key, baseline in expected.items():
            if key not in current:
                results.append(FileResult(baseline.get("relative_path", key), "MISSING", "file not found"))
                continue
            actual = current[key]
            if not hmac.compare_digest(str(actual["sha256"]), str(baseline["sha256"])):
                results.append(FileResult(baseline.get("relative_path", key), "MODIFIED", "SHA-256 hash mismatch"))
            else:
                results.append(FileResult(baseline.get("relative_path", key), "UNMODIFIED"))

        for key, actual in current.items():
            if key not in expected:
                results.append(FileResult(actual.get("relative_path", key), "ADDED", "not present in baseline"))

        results.sort(key=lambda result: (result.status != "MODIFIED", result.status, result.path.lower()))
        for error in errors:
            results.append(FileResult(error, "ERROR", "could not read or inspect file"))
        return results, errors

    def update(self, target: Path) -> tuple[int, str]:
        payload = self._read_payload()
        normalized = normalize_input_path(target, must_exist=True)
        self._reject_state_target(normalized)
        scope_key, scope = self._find_scope(payload, normalized)

        if normalized.is_dir():
            fresh, errors = self._files_in_directory(normalized)
            if errors:
                sample = "\n  ".join(errors[:10])
                raise IntegrityError(
                    f"Update aborted: {len(errors)} file(s) could not be read. No baseline was changed.\n  {sample}"
                )
            if normalized == Path(scope["scope_path"]):
                scope["files"] = fresh
            else:
                old = scope.get("files", {})
                preserved = {key: value for key, value in old.items() if not is_relative_to(Path(key), normalized)}
                scope["files"] = {**preserved, **fresh}
            scope["updated_at"] = utc_now()
            self._write_payload(payload)
            return len(fresh), "directory"

        metadata = self._hash_single(normalized)
        key = os.path.normcase(os.fspath(normalized))
        relative = normalized.name
        scope_path = Path(scope["scope_path"])
        if scope.get("target_kind") == "directory":
            relative = os.path.relpath(normalized, scope_path)
        scope.setdefault("files", {})[key] = {**metadata, "relative_path": relative}
        scope["updated_at"] = utc_now()
        self._write_payload(payload)
        return 1, "file"
