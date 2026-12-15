# Contributing

Thanks for considering a contribution to File Integrity Checker.

## Development setup

Use Python 3.10 or later. From the repository root, create and activate a virtual environment, then install the package in editable mode:

```bash
python -m venv .venv
# Windows PowerShell:
.venv\\Scripts\\Activate.ps1
# Linux/macOS:
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

## Run the tests

```bash
python -m unittest discover -s tests -v
```

The GitHub Actions workflow runs the test suite on Windows, macOS, and Linux for the supported Python versions.

## Pull requests

1. Create a focused branch for your change.
2. Add or update tests for changed behavior.
3. Run the complete test suite.
4. Update documentation when commands, options, or security behavior changes.
5. Open a pull request describing the motivation, implementation, and verification.

## Security-sensitive changes

Changes involving hashing, HMAC verification, key handling, path traversal, symbolic links, filesystem races, or baseline updates require particular care. Do not weaken fail-closed behavior to make a test pass. Never commit real keys, baseline state, credentials, or private logs.
