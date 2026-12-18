# Project Status — File Integrity Checker

## Goal
Build a portable file-integrity monitoring utility that establishes a trusted baseline, detects unauthorized content changes, observes changes as they happen, and retains verifiable evidence of detected events.

## Current status
**Version 3.0.0 implemented in the working tree.** Version 1 baseline operations remain available. Version 2 adds near-real-time filesystem monitoring. Version 3 adds periodic reconciliation, a local HMAC-chained audit history, an audit verification command, and optional asynchronous webhook alerts.

## Decisions
- **Language:** Python 3.10+.
- **CLI:** `init`, `check`, `update`, `watch`, and `audit verify`.
- **Content digest:** SHA-256, streamed in 1 MiB chunks.
- **Baseline authentication:** HMAC-SHA-256 with a random 256-bit key in a separate file.
- **Filesystem events:** Watchdog native observer by default; polling observer is opt-in for network or unsupported filesystems.
- **Debouncing:** 0.75 seconds by default.
- **Reconciliation:** Full scan every 300 seconds while watching; `--rescan-interval 0` disables it.
- **Audit:** JSON Lines records chained with HMAC-SHA-256 and an authenticated head anchor in the state directory.
- **Webhook:** Optional HTTPS JSON endpoint via `FIC_WEBHOOK_URL`; optional bearer token via `FIC_WEBHOOK_TOKEN`.
- **Dependency compatibility:** Watchdog 6.x for Python 3.10; Watchdog 7.1.1 or later for Python 3.11+.
- **State storage:** Per-user state directory by default; supports explicit `--state-dir`.

## Version 1 completed
- [x] Initialize, check, update, and re-initialize SHA-256 integrity baselines.
- [x] Detect modified, missing, and newly added files.
- [x] Authenticate the baseline with HMAC-SHA-256.
- [x] Use atomic writes and restrictive POSIX state permissions.

## Version 2 implemented
- [x] Add `watch PATH` for single files and recursive directories.
- [x] Detect create, modify, delete, and move/rename events.
- [x] Debounce event bursts and ignore irrelevant/state-directory events.
- [x] Add `--json` and `--polling` modes.
- [x] Preserve Python 3.10+ compatibility with conditional Watchdog versions.

## Version 3 implemented
- [x] Add HMAC-chained JSONL audit records.
- [x] Add separately authenticated audit-head anchor to detect record edits, reordering, and truncation.
- [x] Add `integrity-check audit verify`.
- [x] Persist initial scans, filesystem events, and scheduled reconciliation reports.
- [x] Add periodic full-scope reconciliation scans (300 seconds by default; configurable; disable with 0).
- [x] Add optional asynchronous webhook notifications for suspicious results.
- [x] Add HTTPS requirement for non-local webhook endpoints and optional bearer-token authentication.
- [x] Add tests for audit tampering, truncation, webhook delivery, transport policy, and reconciliation behavior.

## Verification status
- [x] Python source compiles successfully.
- [x] Full unit suite: 30 tests passed in the current Linux development runtime.
- [x] Local HTTP webhook integration test passed using a loopback test server.
- [x] Audit append, verification, tampering, and truncation tests passed.
- [x] CLI smoke tests and package build pending final packaging step.
- [ ] Install Watchdog and verify native observer event delivery (blocked in this runtime because package index access is unavailable).
- [ ] Run live event test on the target Windows machine.
- [ ] Push the v3 release and confirm the GitHub Actions matrix.

## Known limitations
- Live Watchdog event delivery remains unverified in this environment; unit tests exercise the event handler without requiring Watchdog's OS observer.
- The webhook uses a generic JSON POST contract. The receiving service must accept JSON and handle its own authentication/validation policy.
- Webhook delivery is best-effort: failures are retried three times and reported locally, but notifications are not durably queued across process restarts.
- Audit and baseline HMAC use a local key in the same state directory. A privileged attacker with full control of that account/state directory may replace the key, baseline, audit log, and head together.
- Periodic reconciliation reduces the risk of missed OS events but does not guarantee detection of changes that occur and are restored between scans.
- A single active watcher per state directory is recommended. Centralized or multi-host deployments need a remote audit service and coordinated key management.

## Next steps
1. Install the v3 package on Windows and run the documented watcher test.
2. Set a test `FIC_WEBHOOK_URL` to an endpoint you control and confirm alert delivery.
3. Run `integrity-check audit verify` after generating several events.
4. Push v3 to GitHub and confirm Windows/Linux/macOS Actions jobs.
5. Plan Version 4 dashboard and centralized/remote audit ingestion.
