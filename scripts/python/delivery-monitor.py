#!/usr/bin/env python3
"""Track how many expected records have reached a Wazuh archive over time.

Use it to tell a *temporary delivery backlog* (the count keeps rising until it
reaches 100%) from *apparent permanent loss* (the count stops rising below
100% after a reasonable settling period).

At each poll the tool re-scans the archive(s) read-only and appends one row to
a CSV time series:

    poll_utc, elapsed_s, received, missing, coverage_pct, new_since_last

It stops when every expected record has arrived, when --timeout passes, or
when --max-polls is reached. It never restarts services, changes
configuration or produces telemetry.

Provenance: during the original lab the Level 3 workload was re-checked by
hand at several points until full delivery (see docs/findings.md). This script
automates that procedure. It was written afterwards and was not used for the
original observations.

Example
-------
  python3 delivery-monitor.py --expected level3-record-ids.txt \\
      --archive /var/ossec/logs/archives/archives.json \\
      --agent-id <agent-id> --event-id 11 --contains '<run-id>' \\
      --start-utc 2026-12-20T10:15:00Z --interval 30 --timeout 900 \\
      --output level3-delivery.csv
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from telemetry_common import SYSMON_CHANNEL, ArchiveFilter, load_expected_ids, scan_archive  # noqa: E402

MIN_INTERVAL_S = 5  # guard against hammering a busy manager's disk


def parse_utc(value: str) -> datetime:
    v = value.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        raise argparse.ArgumentTypeError("timestamp must include a timezone, e.g. 2026-12-20T10:15:00Z")
    return dt.astimezone(timezone.utc)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Poll a Wazuh archive until expected records arrive (read-only).")
    p.add_argument("--expected", required=True)
    p.add_argument("--archive", required=True, nargs="+")
    p.add_argument("--agent-id")
    p.add_argument("--channel", default=SYSMON_CHANNEL)
    p.add_argument("--event-id", action="append", dest="event_ids")
    p.add_argument("--contains")
    p.add_argument("--start-utc", type=parse_utc,
                   help="Workload start time; elapsed_s is measured from here (default: now).")
    p.add_argument("--interval", type=float, default=30.0, help=f"Seconds between polls (min {MIN_INTERVAL_S}).")
    p.add_argument("--timeout", type=float, default=900.0, help="Give up after this many seconds.")
    p.add_argument("--max-polls", type=int, default=0, help="Stop after N polls (0 = unlimited).")
    p.add_argument("--output", required=True, help="CSV time-series output path.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.interval < MIN_INTERVAL_S:
        print(f"error: --interval must be >= {MIN_INTERVAL_S}s", file=sys.stderr)
        return 2
    try:
        expected = set(load_expected_ids(args.expected))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not expected:
        print("error: expected manifest is empty", file=sys.stderr)
        return 2

    flt = ArchiveFilter(agent_id=args.agent_id, channel=args.channel or None,
                        event_ids=set(args.event_ids) if args.event_ids else None, contains=args.contains)
    start = args.start_utc or datetime.now(timezone.utc)
    begun = time.monotonic()
    last_received = 0
    polls = 0

    with open(args.output, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["poll_utc", "elapsed_s", "received", "missing", "coverage_pct", "new_since_last"])
        while True:
            polls += 1
            try:
                scan = scan_archive(args.archive, flt)
            except OSError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            received = len(expected & set(scan.record_ids))
            now = datetime.now(timezone.utc)
            elapsed = round((now - start).total_seconds(), 1)
            missing = len(expected) - received
            cov = round(100.0 * received / len(expected), 2)
            w.writerow([now.isoformat(timespec="seconds"), elapsed, received, missing, cov,
                        received - last_received])
            fh.flush()
            print(f"[{now:%H:%M:%S}] +{elapsed:>7}s received={received} missing={missing} ({cov}%)")
            last_received = received

            if missing == 0:
                print(f"complete: all {len(expected)} records observed ~{elapsed}s after start")
                return 0
            if args.max_polls and polls >= args.max_polls:
                break
            if time.monotonic() - begun + args.interval > args.timeout:
                break
            time.sleep(args.interval)

    print(f"incomplete: {missing} records not observed before stopping. This shows a backlog or loss "
          "within the observation window only. It does not prove permanent loss.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
