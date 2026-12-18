# Changelog

Notable changes to File Integrity Checker are documented here.

## [3.0.0] - 2026-12-17

### Added
- HMAC-chained JSON Lines audit history for monitoring reports.
- Authenticated audit-head anchor to detect audit-log edits, reordering, and truncation.
- `integrity-check audit verify` command to verify the complete local audit history.
- Scheduled full-scope reconciliation scans during `watch` (every 300 seconds by default; configurable or disableable).
- Optional asynchronous JSON webhook alerts using `FIC_WEBHOOK_URL` and `FIC_WEBHOOK_TOKEN` environment variables.
- Webhook retry behavior, queue bounds, HTTPS enforcement, and localhost-only HTTP support for development.
- Unit tests for audit-chain integrity, audit truncation, webhook delivery, webhook transport policy, and reconciliation scans.

### Changed
- Updated package version to 3.0.0.
- Monitoring reports are persisted to the protected state directory as audit events.
- Webhook delivery runs outside the filesystem event callback so a slow endpoint does not block file checks.

## [2.0.0] - 2026-12-15

### Added
- Near-real-time filesystem monitoring with the `watch` command, powered by Watchdog.
- Debounced event processing to avoid hashing files while an application is still writing.
- Detection of file create, modify, delete, and move/rename events, including log rotation signals.
- Recursive directory monitoring and single-file monitoring.
- JSON Lines output for integration with log processors and other automation.
- Polling observer mode for network filesystems or locations that do not reliably provide native events.
- Automated tests for event routing, filtering, debouncing, modification, creation, deletion, and move detection.

### Changed
- Updated package version to 2.0.0.
- Added conditional Watchdog dependency versions to retain Python 3.10 support.

## [1.0.0] - 2026-12-13

### Added
- CLI commands for initializing, checking, and updating integrity baselines.
- SHA-256 file hashing and HMAC-SHA-256 baseline authentication.
- Detection of modified, missing, and newly added files.
- Recursive directory scanning with symbolic-link rejection.
- Per-user state-directory defaults and an explicit `--state-dir` option.
- Automated unit tests and cross-platform usage documentation.
