"""Tests for the reconciliation tooling, using only synthetic fixtures.

Run:  python3 -m pytest -q tests/       (or)   python3 -m unittest discover -s tests
No lab access is needed; nothing here touches a real archive or endpoint.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = os.path.join(ROOT, "scripts", "python")
sys.path.insert(0, PY)

import telemetry_common as tc  # noqa: E402


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(PY, name))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def wazuh_event(record_id, event_id="11", agent="042", channel=tc.SYSMON_CHANNEL,
                target=r"C:\\SOC-StressTest\\L1\\file.txt", system_time="2026-12-23T10:47:23.1234567Z"):
    """Shape mirrors the fields Wazuh's windows_eventchannel decoder writes to archives.json."""
    return {
        "timestamp": "2026-12-23T15:47:24.000+0500",
        "agent": {"id": agent, "name": "test-endpoint"},
        "decoder": {"name": "windows_eventchannel"},
        "location": "EventChannel",
        "data": {"win": {
            "system": {"eventID": event_id, "eventRecordID": str(record_id), "channel": channel,
                       "systemTime": system_time, "computer": "TEST-HOST"},
            "eventdata": {"targetFilename": target, "image": r"C:\\Windows\\System32\\powershell.exe"},
        }},
    }


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def write(self, name, text, mode="w"):
        path = os.path.join(self.dir, name)
        with open(path, mode, encoding="utf-8", newline="") as fh:
            fh.write(text)
        return path

    def write_archive(self, name, events, extra_lines=()):
        lines = [json.dumps(e) for e in events] + list(extra_lines)
        return self.write(name, "\n".join(lines) + "\n")


class TestDigest(unittest.TestCase):
    def test_convention_lf_no_trailing_newline(self):
        ids = [3, 1, 2]
        expected = hashlib.sha256(b"1\n2\n3").hexdigest()
        self.assertEqual(tc.record_id_digest(ids), expected)

    def test_numeric_not_lexicographic_sort(self):
        # Lexicographic order would put 10 before 9.
        self.assertEqual(tc.record_id_digest([10, 9]), hashlib.sha256(b"9\n10").hexdigest())

    def test_order_and_duplicates_do_not_change_digest(self):
        self.assertEqual(tc.record_id_digest([5, 4, 4, 6]), tc.record_id_digest([4, 5, 6]))

    def test_trailing_newline_would_change_digest(self):
        self.assertNotEqual(tc.record_id_digest([1, 2]), hashlib.sha256(b"1\n2\n").hexdigest())


class TestLoadExpected(TempDirCase):
    def test_plain_list_with_bom_and_blank_lines(self):
        p = self.write("ids.txt", "\ufeff100\n\n101\r\n102\n")
        self.assertEqual(tc.load_expected_ids(p), [100, 101, 102])

    def test_csv_autodetect_column(self):
        p = self.write("ids.csv", "TimeCreated,RecordId,Id\n2026-12-23,7,11\n2026-12-23,8,11\n")
        self.assertEqual(tc.load_expected_ids(p), [7, 8])

    def test_non_integer_is_rejected(self):
        p = self.write("bad.txt", "1\n2\nabc\n")
        with self.assertRaises(ValueError):
            tc.load_expected_ids(p)

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            tc.load_expected_ids(os.path.join(self.dir, "nope.txt"))


class TestReconcile(unittest.TestCase):
    def test_complete(self):
        r = tc.reconcile([1, 2, 3], [3, 2, 1])
        self.assertEqual(r["matched_unique_records"], 3)
        self.assertEqual(r["missing_records"], 0)
        self.assertTrue(r["sha256_match"])
        self.assertEqual(r["delivery_coverage_pct"], 100.0)

    def test_missing(self):
        r = tc.reconcile([1, 2, 3, 4], [1, 2])
        self.assertEqual(r["missing_records"], 2)
        self.assertEqual(r["missing_sample"], [3, 4])
        self.assertFalse(r["sha256_match"])
        self.assertEqual(r["delivery_coverage_pct"], 50.0)

    def test_duplicates_detected_but_not_double_counted(self):
        r = tc.reconcile([1, 2, 3], [1, 2, 2, 2, 3])
        self.assertEqual(r["matched_unique_records"], 3)
        self.assertEqual(r["duplicate_records"], 1)
        self.assertEqual(r["duplicate_extra_copies"], 2)
        self.assertTrue(r["sha256_match"])

    def test_unexpected_records_reported_separately(self):
        r = tc.reconcile([1, 2], [1, 2, 99])
        self.assertEqual(r["unexpected_records"], 1)
        self.assertEqual(r["missing_records"], 0)

    def test_duplicate_in_manifest_is_reported(self):
        r = tc.reconcile([1, 1, 2], [1, 2])
        self.assertEqual(r["expected_records"], 2)
        self.assertEqual(r["expected_manifest_duplicates"], 1)


class TestArchiveScan(TempDirCase):
    def test_filters_agent_channel_event_and_marker(self):
        events = [
            wazuh_event(1), wazuh_event(2),
            wazuh_event(3, agent="043"),                          # wrong agent
            wazuh_event(4, event_id="1"),                         # wrong event ID
            wazuh_event(5, channel="Security"),                   # wrong channel
            wazuh_event(6, target=r"C:\\Other\\file.txt"),        # wrong marker
        ]
        p = self.write_archive("a.json", events)
        flt = tc.ArchiveFilter(agent_id="042", event_ids={"11"}, contains="soc-stresstest")
        scan = tc.scan_archive([p], flt)
        self.assertEqual(sorted(scan.record_ids), [1, 2])

    def test_malformed_json_is_counted_not_fatal(self):
        p = self.write_archive("a.json", [wazuh_event(1)],
                               extra_lines=['{"truncated": ', "not json", "[1,2,3]", ""])
        scan = tc.scan_archive([p], tc.ArchiveFilter(channel=None))
        self.assertEqual(scan.record_ids, [1])
        self.assertEqual(scan.malformed_lines, 3)  # blank line is ignored, list counts as malformed

    def test_partial_final_line_like_live_archive(self):
        # An archive being written can end mid-line; this was seen once in the original Level 3 check.
        path = self.write("a.json", json.dumps(wazuh_event(1)) + "\n" + json.dumps(wazuh_event(2))[:40])
        scan = tc.scan_archive([path], tc.ArchiveFilter())
        self.assertEqual(scan.record_ids, [1])
        self.assertEqual(scan.malformed_lines, 1)

    def test_event_without_record_id(self):
        ev = wazuh_event(1)
        del ev["data"]["win"]["system"]["eventRecordID"]
        p = self.write_archive("a.json", [ev])
        scan = tc.scan_archive([p], tc.ArchiveFilter())
        self.assertEqual(scan.missing_record_id, 1)

    def test_gzip_archive(self):
        path = os.path.join(self.dir, "a.json.gz")
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            fh.write(json.dumps(wazuh_event(42)) + "\n")
        self.assertEqual(tc.scan_archive([path], tc.ArchiveFilter()).record_ids, [42])


class TestReconcileCli(TempDirCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(PY, "reconcile-events.py"), *args],
                              capture_output=True, text=True)

    def test_cli_pass_and_reference_hash(self):
        ids = list(range(1000, 1100))
        exp = self.write("exp.txt", "\n".join(map(str, ids)))
        arc = self.write_archive("arc.json", [wazuh_event(i) for i in ids] + [wazuh_event(1000)])
        ref = tc.record_id_digest(ids)
        out = os.path.join(self.dir, "r.json")
        res = self.run_cli("--expected", exp, "--archive", arc, "--agent-id", "042", "--event-id", "11",
                           "--expected-sha256", ref, "--output", out, "--quiet")
        self.assertEqual(res.returncode, 0, res.stderr)
        report = json.load(open(out))
        self.assertEqual(report["result"]["matched_unique_records"], 100)
        self.assertEqual(report["result"]["duplicate_records"], 1)
        self.assertTrue(report["result"]["reference_sha256_match"])

    def test_cli_missing_returns_1(self):
        exp = self.write("exp.txt", "1\n2\n3")
        arc = self.write_archive("arc.json", [wazuh_event(1)])
        res = self.run_cli("--expected", exp, "--archive", arc, "--quiet")
        self.assertEqual(res.returncode, 1)

    def test_cli_bad_input_returns_2(self):
        res = self.run_cli("--expected", os.path.join(self.dir, "none.txt"), "--archive", "x", "--quiet")
        self.assertEqual(res.returncode, 2)
        self.assertIn("not found", res.stderr)


class TestDeliveryMonitor(TempDirCase):
    def test_completes_immediately_when_all_present(self):
        mod = load_script("delivery-monitor.py")
        exp = self.write("exp.txt", "1\n2")
        arc = self.write_archive("arc.json", [wazuh_event(1), wazuh_event(2)])
        out = os.path.join(self.dir, "ts.csv")
        rc = mod.main(["--expected", exp, "--archive", arc, "--interval", "5", "--output", out])
        self.assertEqual(rc, 0)
        rows = list(csv.DictReader(open(out)))
        self.assertEqual(rows[-1]["missing"], "0")

    def test_incomplete_stops_at_max_polls(self):
        mod = load_script("delivery-monitor.py")
        exp = self.write("exp.txt", "1\n2\n3")
        arc = self.write_archive("arc.json", [wazuh_event(1)])
        out = os.path.join(self.dir, "ts.csv")
        rc = mod.main(["--expected", exp, "--archive", arc, "--interval", "5", "--max-polls", "1",
                       "--output", out])
        self.assertEqual(rc, 1)

    def test_rejects_aggressive_interval(self):
        mod = load_script("delivery-monitor.py")
        exp = self.write("exp.txt", "1")
        self.assertEqual(mod.main(["--expected", exp, "--archive", exp, "--interval", "1",
                                   "--output", os.path.join(self.dir, "o.csv")]), 2)


class TestProfiler(TempDirCase):
    def test_parse_time_formats(self):
        mod = load_script("telemetry-profiler.py")
        a = mod.parse_time("2026-12-23T10:47:23.1234567Z")            # .NET 7-digit fraction + Z
        b = mod.parse_time("2026-12-23T16:01:53.3198077+05:00")       # .NET with offset
        c = mod.parse_time("12/23/2026 3:55:40 PM")                   # PowerShell default CSV format
        self.assertEqual(a.isoformat(), "2026-12-23T10:47:23.123456+00:00")
        self.assertEqual(b.utcoffset().total_seconds(), 5 * 3600)
        self.assertEqual((c.hour, c.minute), (15, 55))
        self.assertIsNone(mod.parse_time("not a time"))

    def test_csv_profile_registry_share_and_peak(self):
        mod = load_script("telemetry-profiler.py")
        rows = ["TimeCreated,Id,RecordId,Image"]
        # second 0: 3 registry + 1 process; second 1: 1 registry
        for i, eid in enumerate(["13", "13", "12", "1"]):
            rows.append(f"2026-12-23T10:00:00.{i}000000Z,{eid},{i},C:\\a.exe")
        rows.append("2026-12-23T10:00:01.0000000Z,14,9,C:\\b.exe")
        rows.append("garbage,,,")
        p = self.write("b.csv", "\n".join(rows))
        out = os.path.join(self.dir, "s.json")
        self.assertEqual(mod.main(["--csv", p, "--window-seconds", "10", "--output", out]), 0)
        s = json.load(open(out))
        self.assertEqual(s["total_events"], 5)
        self.assertEqual(s["registry_events"], 4)
        self.assertEqual(s["registry_pct"], 80.0)
        self.assertEqual(s["peak_eps"], 4)
        self.assertEqual(s["average_eps"], 0.5)
        self.assertEqual(s["skipped_rows"], 1)

    def test_archive_profile(self):
        mod = load_script("telemetry-profiler.py")
        arc = self.write_archive("a.json", [wazuh_event(1, event_id="13"), wazuh_event(2, agent="043")])
        out = os.path.join(self.dir, "s.json")
        self.assertEqual(mod.main(["--archive", arc, "--agent-id", "042", "--output", out]), 0)
        self.assertEqual(json.load(open(out))["total_events"], 1)


if __name__ == "__main__":
    unittest.main()
