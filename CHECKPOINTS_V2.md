# Version 2 — Build Checkpoints

This file is the handoff ledger for Version 2. Checkpoints are marked complete only for work present in this source tree. Environment-dependent live verification is called out separately.

## Checkpoint 0 — Baseline and scope
- [x] Inspected the GitHub-ready v1.0.0 source package.
- [x] Preserved the existing `init`, `check`, and `update` command implementations.
- [x] Confirmed the existing HMAC-authenticated baseline format remains unchanged.

**Result:** Version 2 is an additive feature release; existing v1 commands and baseline format are retained.

## Checkpoint 1 — Dependency and compatibility design
- [x] Selected Watchdog for native filesystem notifications on Windows, Linux, and macOS.
- [x] Verified current Watchdog compatibility: 7.1.1+ requires Python 3.11+; 6.x is retained for Python 3.10.
- [x] Added environment-marked dependencies in `pyproject.toml`.
- [ ] Install Watchdog and verify actual observer startup in this environment (blocked by unavailable network access).

**Result:** Python 3.10 compatibility is retained; Python 3.11+ uses current Watchdog 7.1.1+.

## Checkpoint 2 — Monitoring engine
- [x] Added `src/integrity_checker/monitor.py`.
- [x] Added debounced event handling.
- [x] Added create/modify/delete/move event processing.
- [x] Added single-file and recursive-directory scope filtering.
- [x] Added state-directory event exclusion.
- [x] Added event reports that reuse the existing integrity checker and HMAC-verified baseline.
- [x] Added graceful stop and pending-event flush behavior.

**Result:** Filesystem events are mapped to the existing `UNMODIFIED`, `MODIFIED`, `MISSING`, `ADDED`, or error outcomes.

## Checkpoint 3 — CLI integration
- [x] Added `integrity-check watch PATH`.
- [x] Added `--debounce SECONDS` (default 0.75; accepted range 0–60).
- [x] Added `--json` for newline-delimited JSON reports.
- [x] Added `--polling` for network/unsupported filesystems.
- [x] Kept v1 commands usable if Watchdog is absent; the `watch` command gives an installation hint.

**Result:** The CLI exposes v2 monitoring without changing existing command syntax.

## Checkpoint 4 — Test coverage
- [x] Added tests for file modification alerts.
- [x] Added tests for newly created files.
- [x] Added tests for deleted files.
- [x] Added tests for rename/move (old path missing, new path added).
- [x] Added tests for ignoring events outside the monitored tree.
- [x] Added tests for ignoring the protected state directory.
- [x] Added tests for coalescing event bursts.
- [x] Added tests for ignoring noisy directory metadata events.
- [x] Execute the complete test suite after the changes: 21 tests passed with `PYTHONPATH=src`.
- [ ] Verify real OS event delivery with Watchdog installed.

**Result:** All 21 unit tests pass. Live OS event delivery remains a separate verification gate.

## Checkpoint 5 — Documentation and release hygiene
- [x] Updated package version to 2.0.0.
- [x] Updated README with install, watch, JSON, polling, and security guidance.
- [x] Updated CHANGELOG.
- [x] Updated PROJECT_STATUS.md.
- [x] Updated GitHub Actions CLI smoke checks.
- [x] Updated project tree and added this checkpoint ledger.

**Result:** Source-level documentation and release metadata describe v2 behavior.

## Checkpoint 6 — Local and target-machine verification
- [ ] Run `python -m pip install -e .` on the user's Windows machine.
- [ ] Run `integrity-check --help` and `integrity-check watch --help`.
- [ ] Initialize a test folder and verify a clean initial scan.
- [ ] Start `integrity-check watch TEST_FOLDER` in terminal A.
- [ ] Modify/create/delete/rename a file from terminal B and verify alerts in terminal A.
- [ ] Stop with Ctrl+C and confirm clean shutdown.
- [ ] Run `integrity-check check TEST_FOLDER` as a reconciliation check.
- [ ] Push and confirm all GitHub Actions jobs pass.

**Result:** Pending user-machine and GitHub verification.

---

## Quick test plan for Windows

Use a disposable test folder, not real Windows/system logs:

```powershell
New-Item -ItemType Directory -Force C:\FIC-V2-Test | Out-Null
Set-Content C:\FIC-V2-Test\app.log "initial entry"
integrity-check init C:\FIC-V2-Test
```

Terminal A:

```powershell
integrity-check watch C:\FIC-V2-Test
```

Terminal B:

```powershell
Add-Content C:\FIC-V2-Test\app.log "tampering test"
Set-Content C:\FIC-V2-Test\new.log "new file"
Rename-Item C:\FIC-V2-Test\new.log rotated.log
Remove-Item C:\FIC-V2-Test\rotated.log
```

Expected outcomes: modified alert for `app.log`; added alert for a new file; move/rename appears as an old path missing plus a new path added; deletion of a baseline file appears as missing. Stop Terminal A with `Ctrl+C`.

## Commands for final verification

```powershell
python -m pip install -e .
python -m unittest discover -s tests -v
integrity-check --help
integrity-check watch --help
```

**Do not mark Checkpoint 6 complete until these commands and the live event test have been run on the target Windows machine and CI has passed.**
