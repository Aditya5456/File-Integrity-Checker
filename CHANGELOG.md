# Changelog

Notable changes to File Integrity Checker are documented here.

## [1.0.0] - 2026-12-13

### Added
- CLI commands for initializing, checking, and updating integrity baselines.
- SHA-256 file hashing and HMAC-SHA-256 baseline authentication.
- Detection of modified, missing, and newly added files.
- Recursive directory scanning with symbolic-link rejection.
- Per-user state-directory defaults and an explicit `--state-dir` option.
- Automated unit tests and cross-platform usage documentation.
