# File Integrity Checker

A Python command-line tool that monitors files (including application and system logs) for unauthorized changes. It computes SHA-256 hashes, stores a trusted baseline, and checks files or directories against that baseline.

## Features

- Accepts one file or a directory (directories are scanned recursively).
- Uses SHA-256 for file content fingerprints.
- Stores the baseline and a separate 256-bit HMAC key in a per-user state directory.
- Authenticates the baseline with HMAC-SHA-256 so an edited baseline is rejected rather than trusted.
- Reports modified, missing, newly added, and unchanged files.
- Supports manual re-initialization and selective baseline updates.
- Uses atomic writes and restrictive state-file permissions on POSIX systems.
- Uses only the Python standard library at runtime.

## Requirements

- Python 3.10 or later
- Read access to the log files being monitored

## Install

From this directory:

```bash
python -m pip install .
```

For development (so edits are reflected immediately):

```bash
python -m pip install -e .
```

On Windows PowerShell, the equivalent installation command is:

```powershell
py -m pip install .
```

The installation exposes the `integrity-check` command. You can also run it without installing:

```bash
python -m integrity_checker --help
```

## Usage

### Initialize a baseline

```bash
integrity-check init /var/log
```

This hashes every regular, non-symlink file under `/var/log`, recursively. If any file cannot be read, initialization is aborted so an incomplete baseline is not saved.

To initialize one file:

```bash
integrity-check init /var/log/syslog
```

### Check integrity

```bash
integrity-check check /var/log/syslog
integrity-check check /var/log
```

The checker reports:

- `Unmodified`: the current SHA-256 hash matches the baseline.
- `Modified`: the file exists, but its hash differs.
- `Missing`: a file present in the baseline cannot be found.
- `Added`: a file exists in the selected directory but was not in the baseline.
- `Error`: the file could not be read or inspected.

The command returns exit code `0` when no discrepancies are found, `1` when discrepancies or read errors are found, and `2` for operational errors (for example, no baseline or an invalid HMAC).

The `-check` spelling from the original example is also accepted:

```bash
integrity-check -check /var/log/auth.log
```

### Update the baseline

After verifying that a change is authorized, update one file:

```bash
integrity-check update /var/log/syslog
```

Or accept the current state of an entire directory:

```bash
integrity-check update /var/log
```

**Warning:** `update` deliberately trusts the current contents. Only run it after investigating and approving the changes.

### Re-initialize

Run `init` again on the same target to replace its baseline:

```bash
integrity-check init /var/log
```

### Windows example

```powershell
integrity-check init "C:\AppLogs"
integrity-check check "C:\AppLogs\application.log"
integrity-check update "C:\AppLogs\application.log"
```

When the command is not on `PATH`, use the Python module entry point instead:

```powershell
py -m integrity_checker init "C:\AppLogs"
py -m integrity_checker check "C:\AppLogs"
```

### Choose a state directory

By default, the tool uses a per-user application state directory:

- Linux: `~/.local/state/integrity-checker` (or `$XDG_STATE_HOME/integrity-checker`)
- macOS: `~/Library/Application Support/integrity-checker`
- Windows: `%LOCALAPPDATA%\integrity-checker\state`

To choose a fixed location, pass `--state-dir` before the command:

```bash
integrity-check --state-dir /var/lib/integrity-checker init /var/log
integrity-check --state-dir /var/lib/integrity-checker check /var/log
```

Use the same state directory and account for `init`, `check`, and `update`. This is especially important when monitoring root-owned logs: running `init` with `sudo` and later checking as an ordinary user may select different default state directories. A fixed state directory avoids that mismatch, but its access permissions must be configured deliberately.

## How it works

1. The tool reads each regular file in the selected scope and calculates SHA-256 in 1 MiB chunks.
2. It stores the digest, size, modification timestamp, and relative path in `baseline.json`.
3. It creates a random 32-byte key in `baseline.key`.
4. It calculates an HMAC-SHA-256 over the canonical baseline data and stores the authentication tag beside the data.
5. On later runs, it verifies the HMAC before trusting the baseline, then hashes the requested files and compares the results.

The HMAC key is stored separately from the monitored logs, and the state directory/key/manifest are restricted to the current user on POSIX systems. The state directory is excluded from a directory scan if it is placed inside the monitored tree.

## Security considerations and limitations

This is a useful local integrity-monitoring utility, but a locally stored key is not a complete defense against an attacker who has administrator/root access or full control of the same user account. Such an attacker may be able to replace both the baseline and its key. For stronger production protection, store the HMAC key in an OS key store, hardware security module, or secret manager, and replicate signed audit events/baselines to a remote append-only or immutable system with separate credentials.

The tool detects content changes between checks; it does not record every intermediate write. A file changed and restored before a check may not be detected. It does not replace centralized logging, access control, backups, or a real-time filesystem monitoring service.

Directories are scanned recursively for all regular files, not only files with a `.log` extension. Symbolic links are skipped. The tool hashes file contents; metadata such as timestamps is stored for reference but is not used as the integrity decision.

When monitoring `/var/log`, some files may require elevated read permissions. Initialization intentionally fails rather than silently skipping unreadable files. Use a consistent account and state-directory configuration for all commands.

## GitHub repository setup

This repository includes a `.gitignore`, MIT license, contribution and security policies, issue and pull-request templates, and a GitHub Actions workflow. The workflow runs the unit tests and verifies both CLI entry points on Windows, macOS, and Linux across Python 3.10–3.14.

To publish the project:

1. Create an empty GitHub repository named `file-integrity-checker` (do not initialize it with a README or license).
2. From this project directory, run:

```bash
git init
git branch -M main
git add .
git status
```

Review the staged files. Confirm that no `.env` files, `*.key` files, `baseline.json`, private logs, or local state directories are included. Then commit and push:

```bash
git commit -m "Initial release: File Integrity Checker v1.0.0"
git remote add origin https://github.com/YOUR_GITHUB_USERNAME/file-integrity-checker.git
git push -u origin main
```

Replace `YOUR_GITHUB_USERNAME` with your GitHub username. After the push, check the repository's **Actions** tab to see the automated test workflow.

## Run tests

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Project structure

```text
file-integrity-checker/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── workflows/tests.yml
├── src/integrity_checker/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   └── core.py
├── tests/test_integrity_checker.py
├── .editorconfig
├── .gitattributes
├── .gitignore
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
├── PROJECT_STATUS.md
├── README.md
├── SECURITY.md
└── pyproject.toml
```
