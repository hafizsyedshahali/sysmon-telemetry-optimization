#!/usr/bin/env python3
"""Profile Sysmon telemetry volume: total events, average/peak EPS, and event-ID mix.

Input can be either of:
  * a CSV export from scripts/powershell/benchmark.ps1 (columns TimeCreated,
    Id and optionally RecordId and Image/ProcessName), or
  * a Wazuh archives.json(.gz) file (filtered by --agent-id and --channel).

Output is a JSON summary on stdout or in --output, plus an optional
per-second CSV (--per-second-csv) for charting.

Registry share means Sysmon Event IDs 12, 13 and 14 combined. Use it to spot
registry-heavy noise, which was the dominant contributor in the historical
spike investigated in this project.

Provenance: refactored afterwards from the PowerShell Group-Object and
Measure-Object pipelines used in the original benchmarks. It was not used to
produce the original benchmark figures.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from telemetry_common import SYSMON_CHANNEL, ArchiveScan, iter_archive_events, open_text  # noqa: E402

REGISTRY_IDS = {"12", "13", "14"}


def parse_time(value: str) -> datetime | None:
    v = (value or "").strip()
    if not v:
        return None
    v = v.replace("Z", "+00:00")
    # Normalise fractional seconds to exactly 6 digits: .NET writes 7, and Python
    # before 3.11 accepts only 3 or 6 in fromisoformat.
    m = re.match(r"^(.*?T?\d{2}:\d{2}:\d{2})\.(\d+)(.*)$", v)
    if m:
        v = f"{m.group(1)}.{(m.group(2) + '000000')[:6]}{m.group(3)}"
    for fmt in (None, "%m/%d/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.fromisoformat(v) if fmt is None else datetime.strptime(v, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def from_csv(path: str) -> tuple[list[datetime], list[str], Counter, int]:
    times, ids, images, bad = [], [], Counter(), 0
    with open_text(path) as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            t = parse_time(row.get("TimeCreated", ""))
            eid = (row.get("Id") or row.get("EventID") or "").strip()
            if t is None or not eid:
                bad += 1
                continue
            times.append(t)
            ids.append(eid)
            img = row.get("Image") or row.get("ProcessName")
            if img:
                images[img.strip()] += 1
    return times, ids, images, bad


def from_archive(path: str, agent_id: str | None, channel: str | None) -> tuple[list, list, Counter, int]:
    times, ids, images = [], [], Counter()
    scan = ArchiveScan()
    with open_text(path) as fh:
        for ev, _ in iter_archive_events(fh, scan):
            if agent_id and str(ev.get("agent", {}).get("id")) != agent_id:
                continue
            win = ev.get("data", {}).get("win", {})
            sysd = win.get("system", {})
            if channel and sysd.get("channel") != channel:
                continue
            t = parse_time(sysd.get("systemTime", "")) or parse_time(ev.get("timestamp", ""))
            if t is None:
                scan.malformed_lines += 1
                continue
            times.append(t)
            ids.append(str(sysd.get("eventID")))
            img = win.get("eventdata", {}).get("image")
            if img:
                images[img] += 1
    return times, ids, images, scan.malformed_lines


def summarize(times: list[datetime], ids: list[str], images: Counter,
              window_s: float | None) -> tuple[dict, Counter]:
    if not times:
        return {"total_events": 0}, Counter()
    per_sec = Counter(int(t.timestamp()) for t in times)
    first, last = min(times), max(times)
    duration = window_s if window_s else max((last - first).total_seconds(), 1.0)
    by_id = Counter(ids)
    reg = sum(c for i, c in by_id.items() if i in REGISTRY_IDS)
    peak_sec, peak = max(per_sec.items(), key=lambda kv: kv[1])
    return {
        "total_events": len(times),
        "first_event_utc": first.astimezone(timezone.utc).isoformat(),
        "last_event_utc": last.astimezone(timezone.utc).isoformat(),
        "duration_s": round(duration, 2),
        "average_eps": round(len(times) / duration, 2),
        "peak_eps": peak,
        "peak_second_utc": datetime.fromtimestamp(peak_sec, timezone.utc).isoformat(),
        "registry_events": reg,
        "registry_pct": round(100.0 * reg / len(times), 2),
        "events_by_id": dict(sorted(by_id.items(), key=lambda kv: (-kv[1], kv[0]))),
        "top_images": images.most_common(10),
    }, per_sec


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Profile Sysmon telemetry volume (read-only).")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", help="CSV export from benchmark.ps1")
    src.add_argument("--archive", help="Wazuh archives.json(.gz)")
    p.add_argument("--agent-id")
    p.add_argument("--channel", default=SYSMON_CHANNEL)
    p.add_argument("--window-seconds", type=float,
                   help="Observation window length; use it instead of first-to-last event span for average EPS.")
    p.add_argument("--output", help="Write JSON summary here")
    p.add_argument("--per-second-csv", help="Write per-second event counts here")
    a = p.parse_args(argv)

    try:
        if a.csv:
            times, ids, images, bad = from_csv(a.csv)
        else:
            times, ids, images, bad = from_archive(a.archive, a.agent_id, a.channel or None)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    summary, per_sec = summarize(times, ids, images, a.window_seconds)
    summary["skipped_rows"] = bad
    text = json.dumps(summary, indent=2)
    if a.output:
        with open(a.output, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    if a.per_second_csv and per_sec:
        with open(a.per_second_csv, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh, lineterminator="\n")
            w.writerow(["second_utc", "events"])
            for s in sorted(per_sec):
                w.writerow([datetime.fromtimestamp(s, timezone.utc).isoformat(), per_sec[s]])
    return 0


if __name__ == "__main__":
    sys.exit(main())
