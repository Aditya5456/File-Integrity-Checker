# Project Status — File Integrity Checker

## Goal
Build a portable file-integrity monitoring utility that establishes a trusted baseline, detects unauthorized content changes, and observes changes as they happen.

## Current status
**Version 2.0.0 implemented in the working tree.** The v1 CLI remains available; v2 adds a long-running filesystem watcher, debounced event processing, JSON Lines output, and a polling mode for filesystems that do not reliably publish native events.

## Decisions
- **Language:** Python 3.10+.
- **CLI:** `init`, `check`, `update`, and `watch`.
- **Content digest:** SHA-256, streamed in 1 MiB chunks.
- **Baseline authentication:** HMAC-SHA-256 with a random 256-bit key in a separate file.
- **Filesystem events:** Watchdog native observer by default; polling observer is opt-in for network or unsupported filesystems.
- **Debouncing:** 0.75 seconds by default to let writes settle before hashing.
- **Dependency compatibility:** Watchdog 6.x for Python 3.10; Watchdog 7.1.1 or later for Python 3.11+.
- **State storage:** Per-user state directory by default; supports explicit `--state-dir`.

## Version 1 completed
- [x] Initialize a baseline for one file or a directory.
- [x] Check a file or directory against an existing baseline.
- [x] Detect modified, missing, and newly added files.
- [x] Update one file or a complete directory baseline.
- [x] Re-initialize an existing scope after authenticating the current baseline.
- [x] Authenticate the baseline with HMAC-SHA-256.
- [x] Use atomic writes and restrictive POSIX state permissions.
- [x] Add documentation, repository hygiene files, GitHub issue/PR templates, and CI.

## Version 2 completed in this working tree
- [x] Add `watch PATH` CLI command for a single baseline-covered file or directory.
- [x] Add recursive directory monitoring and parent watch for monitored-root rename/deletion events.
- [x] Detect create, modify, delete, and move/rename events.
- [x] Debounce event bursts before hashing to reduce reads during active writes.
- [x] Ignore irrelevant paths and the integrity checker's own state directory.
- [x] Keep existing `init`, `check`, and `update` commands independent of Watchdog imports when the dependency is absent.
- [x] Add `--json` JSON Lines output.
- [x] Add `--polling` mode for network shares or filesystems without dependable native notifications.
- [x] Update package metadata to 2.0.0 with conditional Watchdog dependency versions for Python 3.10+.
- [x] Update README, changelog, GitHub Actions help smoke test, and project structure.
- [x] Add focused unit tests for modified, created, deleted, moved, out-of-scope, state-directory, and event-burst behavior.

## Verification status
- [x] Existing v1 unit tests retained.
- [x] Full unit test suite after v2 changes: 21 tests passed with `PYTHONPATH=src`.
- [ ] Live Watchdog observer integration test (pending Watchdog installation).
- [ ] Windows 10/11 smoke test on the target machine.
- [ ] GitHub Actions matrix run after pushing the v2 branch/commit.

## Known limitations
- The current execution environment has no network access, so Watchdog could not be installed here. Event-handler unit tests do not require the observer backend; live OS event delivery still needs verification after dependency installation.
- Native event notifications can be dropped or unavailable on network/removable filesystems. Run periodic full `check` scans for reconciliation; use `watch --polling` where native events are unreliable.
- Event monitoring begins after the observer is started and the initial scan is printed; filesystem events during this startup window are queued and processed after activation.
- Log rotation is reported as old path missing plus new path added; it is not automatically approved or baseline-updated.
- A local HMAC key does not protect against an administrator or attacker with full control of the same user account who can replace both the key and manifest.
- The watcher reports events while the process remains running; no background service installation, email/webhook notification, remote immutable store, or web dashboard is included yet.

## Next steps
1. Install/update the v2 package on Windows and run the documented live monitoring test.
2. Push the v2 changes and confirm the Windows/Linux/macOS GitHub Actions matrix.
3. Add scheduled reconciliation scans and alert integrations.
4. Consider Windows DPAPI/macOS Keychain/Linux Secret Service or remote key management for the HMAC key.
5. Add allowlisted log-rotation policies and a durable local/remote event audit trail.
