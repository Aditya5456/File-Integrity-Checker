"""Command-line interface for integrity-checker."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import IntegrityError, IntegrityStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="integrity-check",
        description="Detect file changes using SHA-256 hashes, an HMAC-protected baseline, and filesystem monitoring.",
        epilog=(
            "Examples:\n"
            "  integrity-check init /var/log\n"
            "  integrity-check check /var/log/syslog\n"
            "  integrity-check check /var/log\n"
            "  integrity-check update /var/log/syslog\n"
            "  integrity-check watch /var/log\n"
            "  integrity-check watch /var/log/syslog --debounce 0.75\n"
            "  integrity-check watch /var/log --rescan-interval 300\n"
            "  integrity-check audit verify\n"
            "  integrity-check --state-dir /var/lib/integrity-checker init /var/log"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=None,
        help="directory for the protected baseline and HMAC key (default: per-user state directory)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command, help_text in (
        ("init", "create or re-initialize the trusted baseline"),
        ("check", "compare files against the trusted baseline"),
        ("update", "accept current file contents as the new baseline"),
    ):
        sub = subparsers.add_parser(command, help=help_text)
        sub.add_argument("path", type=Path, help="a single file or directory to process")

    watch = subparsers.add_parser("watch", help="monitor a file or directory for changes in near real time")
    watch.add_argument("path", type=Path, help="a baseline-covered file or directory to monitor")
    watch.add_argument(
        "--debounce",
        type=float,
        default=0.75,
        metavar="SECONDS",
        help="quiet period before hashing after an event (default: 0.75 seconds)",
    )
    watch.add_argument(
        "--json",
        action="store_true",
        help="emit newline-delimited JSON reports for log processing",
    )
    watch.add_argument(
        "--polling",
        action="store_true",
        help="use polling observer for network or filesystems without native events",
    )
    watch.add_argument(
        "--rescan-interval",
        type=float,
        default=300.0,
        metavar="SECONDS",
        help="run a full reconciliation scan every N seconds; use 0 to disable (default: 300)",
    )

    audit = subparsers.add_parser("audit", help="verify the authenticated monitoring audit history")
    audit_subparsers = audit.add_subparsers(dest="audit_command", required=True)
    audit_subparsers.add_parser("verify", help="verify the local HMAC-chained audit history")
    return parser


def print_check_results(results, errors: list[str]) -> int:
    if not results:
        print("No files found in the requested scope.")
        return 0

    counts = {"UNMODIFIED": 0, "MODIFIED": 0, "MISSING": 0, "ADDED": 0, "ERROR": 0}
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1
        if result.status == "UNMODIFIED":
            print(f"Status: Unmodified | {result.path}")
        elif result.status == "MODIFIED":
            print(f"Status: Modified (Hash mismatch) | {result.path}")
        elif result.status == "MISSING":
            print(f"Status: Missing (File deleted or unavailable) | {result.path}")
        elif result.status == "ADDED":
            print(f"Status: Added (Not present in baseline) | {result.path}")
        else:
            print(f"Status: Error | {result.path} | {result.detail}")

    print(
        "\nSummary: "
        f"{counts['UNMODIFIED']} unmodified, "
        f"{counts['MODIFIED']} modified, "
        f"{counts['MISSING']} missing, "
        f"{counts['ADDED']} added, "
        f"{counts['ERROR']} errors."
    )
    return 1 if any(counts[key] for key in ("MODIFIED", "MISSING", "ADDED", "ERROR")) or errors else 0


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    # Compatibility with the -check spelling used in the original example.
    # Accept it both before and after global options such as --state-dir.
    args_list = ["check" if item == "-check" else item for item in args_list]

    parser = build_parser()
    args = parser.parse_args(args_list)
    store = IntegrityStore(args.state_dir)

    try:
        if args.command == "init":
            count, _ = store.init(args.path)
            print(f"Hashes stored successfully. ({count} file(s), SHA-256)")
            print(f"Protected baseline: {store.manifest_path}")
            print(f"HMAC key:           {store.key_path}")
            return 0

        if args.command == "check":
            results, errors = store.check(args.path)
            return print_check_results(results, errors)

        if args.command == "update":
            count, kind = store.update(args.path)
            noun = "file" if kind == "file" else "file(s)"
            print(f"Hash updated successfully. ({count} {noun} added or refreshed in the baseline)")
            return 0

        if args.command == "watch":
            if not 0 <= args.debounce <= 60:
                parser.error("--debounce must be between 0 and 60 seconds")
            if not 0 <= args.rescan_interval <= 86400:
                parser.error("--rescan-interval must be between 0 and 86400 seconds")
            from .monitor import run_watch

            return run_watch(
                store,
                args.path,
                debounce_seconds=args.debounce,
                json_output=args.json,
                polling=args.polling,
                rescan_interval=args.rescan_interval,
            )

        if args.command == "audit" and args.audit_command == "verify":
            from .audit import AuditLog

            audit_log = AuditLog(store.state_dir / "events.jsonl", store._ensure_key(create=False))
            count = audit_log.verify()
            print(f"Audit history verified successfully. ({count} event(s))")
            print(f"Audit log: {audit_log.path}")
            return 0

        parser.error("Unknown command")
    except IntegrityError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nOperation cancelled.", file=sys.stderr)
        return 130

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
