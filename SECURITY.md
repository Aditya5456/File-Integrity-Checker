# Security Policy

## Supported versions

Security fixes are currently intended for the latest release on the default branch. Users should upgrade to the latest available version before reporting an issue.

## Reporting a vulnerability

Please do not publish exploitable vulnerability details in a public issue. Use GitHub's private vulnerability reporting or private security advisory feature for this repository when available. If that feature is not enabled, contact the repository maintainer through their GitHub profile and ask for a private disclosure channel.

Include the affected version, impact, reproduction steps, and any relevant mitigations. Do not attach real application logs, credentials, HMAC keys, or private baseline files.

## Security design notes

The baseline is authenticated with HMAC-SHA-256. The HMAC key is stored locally in the configured state directory. This protects against accidental or isolated baseline edits, but it does not protect against an attacker who can replace both the baseline and its key or fully control the same user account. Stronger deployments should keep keys and immutable copies of baseline/audit data outside the monitored host.

## Real-time monitoring limitations

The `watch` command depends on filesystem notifications from the operating system. Events can be lost during queue overflow, missed on some network/removable filesystems, or coalesced during bursts. Use periodic full `check` scans as a reconciliation step. The watcher does not send remote alerts or store an independent immutable audit record in this release.
