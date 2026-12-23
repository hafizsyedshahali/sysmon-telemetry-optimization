"""Shared, read-only helpers for the Sysmon/Wazuh reconciliation tooling.

These helpers were written while preparing this repository. They are a
refactor of the ad-hoc shell and PowerShell commands used during the original
lab work. They were NOT used to produce the original results. See
docs/methodology.md for what was actually run.

Design constraints:
  * Read-only. Nothing here writes to an archive, an agent or a manager.
  * Streaming. Wazuh archives can be several GB, so lines are processed one at
    a time and never loaded whole.
  * Tolerant. Malformed JSON lines are counted and skipped, never fatal.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from dataclasses import dataclass, field
from typing import IO, Iterable, Iterator, Optional

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL_CHANNEL = "Microsoft-Windows-PowerShell/Operational"


# --------------------------------------------------------------------------
# Hashing convention
# --------------------------------------------------------------------------
def record_id_digest(record_ids: Iterable[int]) -> str:
    """Return the SHA256 of numerically sorted, de-duplicated record IDs.

    Serialization convention (matches the original lab evidence):
      * IDs sorted ascending as integers
      * joined with a single LF ("\\n")
      * UTF-8 encoded, no BOM, no trailing newline

    This is a fingerprint of the *set of record IDs*, not of event payloads.
    """
    ordered = sorted({int(r) for r in record_ids})
    payload = "\n".join(str(r) for r in ordered).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


# --------------------------------------------------------------------------
# Input helpers
# --------------------------------------------------------------------------
def open_text(path: str) -> IO[str]:
    """Open a plain or gzip-compressed text file for reading (UTF-8, BOM-safe)."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Input file not found: {path}")
    if path.endswith(".gz"):
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8-sig", errors="replace")
    return open(path, "r", encoding="utf-8-sig", errors="replace")


def load_expected_ids(path: str, column: Optional[str] = None) -> list[int]:
    """Load expected event record IDs from a manifest.

    Accepted formats:
      * one integer per line (blank lines ignored)
      * CSV with a header; the ID column is ``column`` or the first of
        RecordId / EventRecordID / eventRecordID / record_id
    Raises ValueError on non-integer values so a corrupt manifest is never
    silently treated as "fewer expected events".
    """
    with open_text(path) as fh:
        lines = [ln.strip() for ln in fh if ln.strip()]
    if not lines:
        return []

    first = lines[0]
    if "," in first or not first.lstrip("-").isdigit():
        import csv

        reader = csv.DictReader(lines)
        candidates = [column] if column else ["RecordId", "EventRecordID", "eventRecordID", "record_id"]
        fields = reader.fieldnames or []
        col = next((c for c in candidates if c and c in fields), None)
        if col is None:
            raise ValueError(f"No record-ID column found in {path}; columns: {fields}")
        ids = []
        for n, row in enumerate(reader, start=2):
            val = (row.get(col) or "").strip()
            if not val.isdigit():
                raise ValueError(f"{path}:{n}: non-integer record ID {val!r}")
            ids.append(int(val))
        return ids

    ids = []
    for n, ln in enumerate(lines, start=1):
        if not ln.isdigit():
            raise ValueError(f"{path}:{n}: non-integer record ID {ln!r}")
        ids.append(int(ln))
    return ids


# --------------------------------------------------------------------------
# Archive parsing
# --------------------------------------------------------------------------
@dataclass
class ArchiveFilter:
    """Criteria an archive event must satisfy to be counted."""

    agent_id: Optional[str] = None
    channel: Optional[str] = SYSMON_CHANNEL
    event_ids: Optional[set[str]] = None
    contains: Optional[str] = None  # case-insensitive substring anywhere in the event
    computer: Optional[str] = None

    def matches(self, event: dict, raw_line: str) -> bool:
        if self.agent_id is not None:
            if str(event.get("agent", {}).get("id", "")) != self.agent_id:
                return False
        system = event.get("data", {}).get("win", {}).get("system", {})
        if self.channel is not None and system.get("channel") != self.channel:
            return False
        if self.event_ids is not None and str(system.get("eventID")) not in self.event_ids:
            return False
        if self.computer is not None and system.get("computer") != self.computer:
            return False
        if self.contains is not None and self.contains.lower() not in raw_line.lower():
            return False
        return True


@dataclass
class ArchiveScan:
    lines_read: int = 0
    malformed_lines: int = 0
    matched_events: int = 0
    missing_record_id: int = 0
    record_ids: list[int] = field(default_factory=list)


def iter_archive_events(fh: IO[str], scan: ArchiveScan) -> Iterator[tuple[dict, str]]:
    """Yield (event, raw_line) for each JSON line and count malformed lines."""
    for raw in fh:
        scan.lines_read += 1
        line = raw.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            scan.malformed_lines += 1
            continue
        if not isinstance(event, dict):
            scan.malformed_lines += 1
            continue
        yield event, line


def extract_record_id(event: dict) -> Optional[int]:
    rid = event.get("data", {}).get("win", {}).get("system", {}).get("eventRecordID")
    try:
        return int(rid)
    except (TypeError, ValueError):
        return None


def scan_archive(paths: Iterable[str], flt: ArchiveFilter) -> ArchiveScan:
    """Stream one or more archive files and collect matching record IDs."""
    scan = ArchiveScan()
    for path in paths:
        with open_text(path) as fh:
            for event, line in iter_archive_events(fh, scan):
                if not flt.matches(event, line):
                    continue
                scan.matched_events += 1
                rid = extract_record_id(event)
                if rid is None:
                    scan.missing_record_id += 1
                    continue
                scan.record_ids.append(rid)
    return scan


# --------------------------------------------------------------------------
# Reconciliation
# --------------------------------------------------------------------------
def reconcile(expected: list[int], observed: list[int]) -> dict:
    """Compare expected and observed record IDs and return a summary dict."""
    exp_set = set(expected)
    obs_set = set(observed)
    matched = exp_set & obs_set
    missing = sorted(exp_set - obs_set)
    unexpected = sorted(obs_set - exp_set)

    # Duplicates: an expected record ID seen more than once in the archive.
    seen: dict[int, int] = {}
    for rid in observed:
        if rid in exp_set:
            seen[rid] = seen.get(rid, 0) + 1
    duplicate_ids = sorted(r for r, c in seen.items() if c > 1)
    expected_dupes = len(expected) - len(exp_set)

    expected_digest = record_id_digest(exp_set) if exp_set else None
    matched_digest = record_id_digest(matched) if matched else None

    return {
        "expected_records": len(exp_set),
        "expected_manifest_duplicates": expected_dupes,
        "observed_matching_filter": len(observed),
        "matched_unique_records": len(matched),
        "missing_records": len(missing),
        "duplicate_records": len(duplicate_ids),
        "duplicate_extra_copies": sum(seen[r] - 1 for r in duplicate_ids),
        "unexpected_records": len(unexpected),
        "delivery_coverage_pct": round(100.0 * len(matched) / len(exp_set), 4) if exp_set else None,
        "expected_sha256": expected_digest,
        "matched_sha256": matched_digest,
        "sha256_match": (expected_digest == matched_digest) if exp_set else None,
        "missing_sample": missing[:25],
        "duplicate_sample": duplicate_ids[:25],
        "unexpected_sample": unexpected[:25],
    }
