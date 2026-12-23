#!/usr/bin/env python3
"""Reconcile endpoint event record IDs against a Wazuh raw archive.

Answers one question: of the events the endpoint says it wrote (the
"expected manifest"), how many reached the Wazuh manager's raw archive?

The tool reports matched, missing, duplicate and unexpected record IDs. It
also computes the SHA256 fingerprint of the sorted record-ID set, using the
convention in telemetry_common.record_id_digest.

Read-only: it streams the archive and writes nothing except the report you ask
for with --output.

Provenance: this is a refactored, reusable version of the ad-hoc jq/grep and
PowerShell reconciliation run during the original lab. It was written while
preparing this repository and was not used to produce the original results.

Examples
--------
  # Level 1 style reconciliation of Sysmon Event 11 (file create) records
  python3 reconcile-events.py \\
      --expected manifests/level1-record-ids.txt \\
      --archive /var/ossec/logs/archives/archives.json \\
      --agent-id <agent-id> --event-id 11 --contains 'ST-3000-20270101-120000' \\
      --output level1-reconciliation.json

Exit codes: 0 = all expected records matched, 1 = records missing,
            2 = usage or input error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from telemetry_common import (  # noqa: E402
    SYSMON_CHANNEL,
    ArchiveFilter,
    load_expected_ids,
    reconcile,
    scan_archive,
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Reconcile expected event record IDs against a Wazuh archive (read-only).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Examples", 1)[1] if "Examples" in __doc__ else None,
    )
    p.add_argument("--expected", required=True, help="Manifest of expected record IDs (txt or CSV).")
    p.add_argument("--expected-column", help="CSV column holding record IDs (auto-detected if omitted).")
    p.add_argument("--archive", required=True, nargs="+", help="One or more archives.json(.gz) files.")
    p.add_argument("--agent-id", help="Only count events from this Wazuh agent ID (e.g. 042).")
    p.add_argument("--channel", default=SYSMON_CHANNEL,
                   help=f"Windows event channel to match (default: {SYSMON_CHANNEL}). Use '' to disable.")
    p.add_argument("--event-id", action="append", dest="event_ids",
                   help="Windows event ID to match; repeat for several (e.g. --event-id 11).")
    p.add_argument("--contains", help="Case-insensitive substring the raw event must contain "
                                      "(e.g. a unique test directory).")
    p.add_argument("--label", help="Free-text label stored in the report (e.g. 'Level 1').")
    p.add_argument("--expected-sha256", help="Reference SHA256 to compare against the computed digest.")
    p.add_argument("--output", help="Write the JSON report here (default: stdout only).")
    p.add_argument("--quiet", action="store_true", help="Do not print the report to stdout.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        expected = load_expected_ids(args.expected, args.expected_column)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not expected:
        print("error: expected manifest is empty", file=sys.stderr)
        return 2

    flt = ArchiveFilter(
        agent_id=args.agent_id,
        channel=args.channel or None,
        event_ids=set(args.event_ids) if args.event_ids else None,
        contains=args.contains,
    )
    try:
        scan = scan_archive(args.archive, flt)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = {
        "label": args.label,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": "reconcile-events.py",
        "filter": {
            "agent_id": flt.agent_id,
            "channel": flt.channel,
            "event_ids": sorted(flt.event_ids) if flt.event_ids else None,
            "contains": flt.contains,
        },
        "archive_scan": {
            "files": [os.path.basename(a) for a in args.archive],
            "lines_read": scan.lines_read,
            "malformed_lines": scan.malformed_lines,
            "events_matching_filter": scan.matched_events,
            "events_without_record_id": scan.missing_record_id,
        },
        "result": reconcile(expected, scan.record_ids),
    }
    if args.expected_sha256:
        ref = args.expected_sha256.strip().lower()
        report["result"]["reference_sha256"] = ref
        report["result"]["reference_sha256_match"] = ref == report["result"]["expected_sha256"] == \
            report["result"]["matched_sha256"]

    text = json.dumps(report, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    if not args.quiet:
        print(text)

    return 0 if report["result"]["missing_records"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
