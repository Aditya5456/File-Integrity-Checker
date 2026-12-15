# Project Status — File Integrity Checker

## Goal
Build a portable command-line utility that establishes and verifies the integrity of application/system log files, reports possible tampering, and supports deliberate baseline updates.

## Current status
**MVP implemented and locally tested.** A GitHub-ready source package is prepared with repository hygiene files, contribution/security guidance, issue templates, and a cross-platform GitHub Actions workflow. Further hardening is recommended before deployment in a high-assurance production environment.

## Decisions
- **Language:** Python 3.10+ for portability across Windows, Linux, and macOS.
- **Interface:** CLI commands `init`, `check`, and `update`.
- **Content digest:** SHA-256, streamed in 1 MiB chunks.
- **Baseline authentication:** HMAC-SHA-256 with a random 256-bit key in a separate file.
- **State storage:** Per-user application state directory by default; supports an explicit `--state-dir`.
- **Directory behavior:** Recursively inspect regular files, including rotated logs without `.log` extensions; skip symbolic links.
- **Failure behavior:** Refuse to create or update an incomplete baseline when files cannot be read. Refuse to trust a baseline whose HMAC is invalid.

## Completed
- [x] Initialize baseline for a single file or directory.
- [x] Check a file or directory against an existing baseline.
- [x] Detect modified, missing, and newly added files.
- [x] Update one file or a complete directory baseline.
- [x] Re-initialize an existing scope after authenticating the current baseline.
- [x] Authenticate the baseline with HMAC-SHA-256.
- [x] Use atomic writes and restrictive POSIX state permissions.
- [x] Add CLI help, Windows/Linux/macOS usage documentation, and security notes.
- [x] Add GitHub-ready `.gitignore`, editor settings, issue/PR templates, contribution and security policies, changelog, and CI workflow.
- [x] Update package metadata to use an SPDX license expression and include Python 3.14 metadata.
- [x] Add automated tests for normal checks, tampering, updates, re-initialization, deleted directories, symlinks, and permissions.

## Verification
- **Automated tests:** 12 passed.
- **CLI smoke test:** initialize → clean check → modify → detect mismatch (exit code 1) → update → clean check.
- **Packaging:** editable installation and console-script help verified in the development environment.
- **Platform note:** Windows/macOS behavior is designed for portability; the included GitHub Actions workflow will verify the project on Windows, macOS, and Linux after the repository is pushed.

## Known limitations
- A user with administrator/root access or full control of the same account may be able to replace both the manifest and local HMAC key.
- Checks are on-demand, not real-time; a file changed and restored between checks may escape detection.
- No remote immutable backup, external key manager, alert delivery, scheduler, or centralized dashboard is included yet.
- All regular files in a target directory are scanned; this is broader than only files with a `.log` extension.

## Recommended next steps
1. Test on Windows 10/11 and Linux against representative application log directories.
2. Add a configurable include/exclude policy and explicit support for log rotation workflows.
3. Add OS key-store or external-secret support and optional remote immutable baseline storage.
4. Add scheduled checks and alert integrations (email/webhook/Event Log/syslog).
5. Add structured JSON output and a CI test matrix for supported operating systems.
