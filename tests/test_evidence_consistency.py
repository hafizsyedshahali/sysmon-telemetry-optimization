"""Consistency checks between published evidence, documentation and claims.

These tests read only files in this repository. They fail if a number quoted
in the README drifts away from the evidence that supports it.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EV = os.path.join(ROOT, "evidence")
sys.path.insert(0, os.path.join(ROOT, "scripts", "python"))
import telemetry_common as tc  # noqa: E402

REFERENCE = {
    1: "c87e84c45f2b151a1188860c294f8196267fd268edaffd365c98826f121919c8",
    2: "919cecb5f60697b6aa57033468e7c52b6c754dcc8362f104965e014ad028070e",
    3: "71b33e9e5291b0ec5f8d6f4cc6dd9ffe4d49d9e90c1b68b821ca709709777e5a",
}
COUNTS = {1: 3000, 2: 10000, 3: 15000}


def sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def read_text(path):
    b = open(path, "rb").read()
    return b.decode("utf-16") if b[:2] == b"\xff\xfe" else b.decode("utf-8-sig")


class TestStressEvidence(unittest.TestCase):
    def test_endpoint_manifests_reproduce_reference_fingerprints(self):
        for level, ref in REFERENCE.items():
            ids = tc.load_expected_ids(os.path.join(EV, f"stress-tests/level{level}/e2e-level{level}-recordids.txt"))
            self.assertEqual(len(ids), COUNTS[level])
            self.assertEqual(len(set(ids)), COUNTS[level], "duplicate record IDs in manifest")
            self.assertEqual(max(ids) - min(ids) + 1, COUNTS[level], "record IDs not contiguous")
            self.assertEqual(tc.record_id_digest(ids), ref)

    def test_local_event_csv_agrees_with_manifest(self):
        for level in COUNTS:
            ids = set(tc.load_expected_ids(os.path.join(EV, f"stress-tests/level{level}/e2e-level{level}-recordids.txt")))
            rows = list(csv.DictReader(open(os.path.join(EV, f"stress-tests/level{level}/e2e-level{level}-local-events.csv"),
                                            encoding="utf-8-sig")))
            self.assertEqual({int(r["RecordID"]) for r in rows}, ids)
            self.assertEqual(len({r["TargetFilename"] for r in rows}), COUNTS[level])

    def test_reproduction_reports(self):
        for level in COUNTS:
            r = json.load(open(os.path.join(EV, f"stress-tests/reproduction/level{level}-reproduction.json")))["result"]
            self.assertEqual(r["matched_unique_records"], COUNTS[level])
            self.assertEqual(r["missing_records"], 0)
            self.assertEqual(r["duplicate_records"], 0)
            self.assertTrue(r["sha256_match"])
            self.assertTrue(r["reference_sha256_match"])
            self.assertEqual(r["expected_sha256"], REFERENCE[level])
            self.assertLessEqual(r["unexpected_records"], 1)  # run-directory creation event only

    def test_level3_original_server_outputs(self):
        final = read_text(os.path.join(EV, "stress-tests/level3/e2e-level3-final-results.txt"))
        self.assertIn("Received events: 15000", final)
        self.assertIn(f"Server SHA256: {REFERENCE[3]}", final)
        initial = read_text(os.path.join(EV, "stress-tests/level3/e2e-level3-results.txt"))
        self.assertIn("Received events: 11332", initial)
        self.assertIn("Missing files: 3668", initial)
        mon = read_text(os.path.join(EV, "stress-tests/level3/level3-delivery-monitor.txt"))
        for n in ("14319", "14939", "15000"):
            self.assertIn(f"Received: {n}", mon)

    def test_timeline_totals_and_monotonic(self):
        summary = json.load(open(os.path.join(EV, "stress-tests/reproduction/delivery-timing-summary.json")))
        for level in COUNTS:
            rows = list(csv.DictReader(open(os.path.join(EV, f"stress-tests/reproduction/delivery-timeline-level{level}.csv"))))
            cum = [int(r["cumulative_arrived"]) for r in rows]
            self.assertEqual(cum, sorted(cum))
            self.assertEqual(cum[-1], COUNTS[level])
            self.assertEqual(summary[f"level{level}"]["events"], COUNTS[level])
        self.assertAlmostEqual(summary["level3"]["last_arrival_after_first_event_s"], 244.6, places=1)


class TestValidationEvidence(unittest.TestCase):
    def test_ten_records_nine_categories(self):
        rows = list(csv.DictReader(open(os.path.join(EV, "telemetry-validation/regression-final-manifest.csv"),
                                        encoding="utf-8-sig")))
        self.assertEqual(len(rows), 10)
        self.assertEqual({r["EventID"] for r in rows}, {"1", "3", "11", "12", "13", "17", "18", "22", "4104"})
        recon = read_text(os.path.join(EV, "telemetry-validation/regression-final-reconciliation.txt"))
        self.assertEqual(recon.count("| PASS"), 10)
        for r in rows:
            self.assertIn(f"Record {r['RecordID']:>6}", recon)
        self.assertIn("Missing records: 0", recon)


class TestBenchmarksAndFiltering(unittest.TestCase):
    def test_benchmark_values(self):
        b0 = read_text(os.path.join(EV, "benchmarks/benchmark-before.txt"))
        for k, v in (("TotalEvents", "7282"), ("AverageEPS", "12.14"), ("PeakEPS", "279"), ("RegistryPercentage", "30.24")):
            self.assertRegex(b0, rf"{k}\s*:\s*{re.escape(v)}")
        b2 = read_text(os.path.join(EV, "benchmarks/benchmark-final.txt"))
        self.assertRegex(b2, r"DurationSeconds\s*:\s*616\.97")
        dist = list(csv.DictReader(open(os.path.join(EV, "benchmarks/benchmark-final-distribution.csv"))))
        self.assertEqual(sum(int(r["Count"]) for r in dist), 473)

    def test_filtering_percentages(self):
        v2 = next(csv.DictReader(open(os.path.join(EV, "filtering-assessment/hypothesis-v2.csv"))))
        self.assertAlmostEqual(100 * int(v2["TotalCandidates"]) / 7282, 8.42, places=2)
        reg = list(csv.DictReader(open(os.path.join(EV, "filtering-assessment/registry-baseline.csv"), encoding="utf-8-sig")))
        self.assertEqual(len(reg), 2202)
        vm = sum("vmtoolsd" in r["Image"].lower() for r in reg)
        self.assertAlmostEqual(100 * vm / 7282, 0.55, places=2)
        prof = list(csv.DictReader(open(os.path.join(EV, "filtering-assessment/telemetry-profile-pre-filter.csv"), encoding="utf-8-sig")))
        v3 = list(csv.DictReader(open(os.path.join(EV, "filtering-assessment/hypothesis-v3-vmware.csv"), encoding="utf-8-sig")))
        self.assertAlmostEqual(100 * len(v3) / len(prof), 11.11, places=2)
        pipes = list(csv.DictReader(open(os.path.join(EV, "filtering-assessment/named-pipe-profile.csv"), encoding="utf-8-sig")))
        self.assertEqual(len(pipes), 138)


class TestIntegrity(unittest.TestCase):
    def test_public_manifest_verifies(self):
        man = os.path.join(EV, "integrity/PUBLIC-SHA256SUMS.txt")
        n = 0
        for line in open(man, encoding="utf-8"):
            h, rel = line.rstrip("\n").split("  ", 1)
            self.assertEqual(sha(os.path.join(EV, rel)), h, rel)
            n += 1
        self.assertGreaterEqual(n, 40)

    def test_unmodified_files_match_original_hashes(self):
        rows = list(csv.DictReader(open(os.path.join(EV, "integrity/provenance-map.csv"))))
        unmodified = [r for r in rows if r["transformation"].startswith("unmodified")]
        self.assertEqual(len(unmodified), 29)  # 34 staged originals - 5 sanitized
        for r in unmodified:
            self.assertEqual(r["original_sha256"], r["public_sha256"], r["public_path"])
            self.assertEqual(sha(os.path.join(ROOT, r["public_path"])), r["original_sha256"], r["public_path"])
        sanitized = [r for r in rows if r["transformation"].startswith("sanitized")]
        for r in sanitized:
            self.assertNotEqual(r["original_sha256"], r["public_sha256"])

    def test_original_windows_manifest_covers_unmodified_windows_files(self):
        orig = {r["Path"].split("\\")[-1]: r["Hash"].lower() for r in
                csv.DictReader(open(os.path.join(EV, "integrity/original-windows-evidence-sha256.csv"), encoding="utf-8-sig"))}
        self.assertEqual(len(orig), 28)
        for r in csv.DictReader(open(os.path.join(EV, "integrity/provenance-map.csv"))):
            if r["source"] == "windows-endpoint" and r["original_file"] in orig:
                self.assertEqual(orig[r["original_file"]], r["original_sha256"])


class TestNoSensitiveIdentifiers(unittest.TestCase):
    PATTERNS = [
        re.compile(r"S-1-5-21-\d{6,}"),                     # full domain SIDs
        re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b"),       # lab IPs
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
    ]

    def test_repository_text_files(self):
        skip_dirs = {".git", "__pycache__"}
        for dp, dns, fs in os.walk(ROOT):
            dns[:] = [d for d in dns if d not in skip_dirs]
            for f in fs:
                p = os.path.join(dp, f)
                raw = open(p, "rb").read()
                try:
                    text = raw.decode("utf-16") if raw[:2] == b"\xff\xfe" else raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                for pat in self.PATTERNS:
                    if p.endswith("test_evidence_consistency.py"):
                        continue
                    self.assertIsNone(pat.search(text), f"{pat.pattern} found in {os.path.relpath(p, ROOT)}")


if __name__ == "__main__":
    unittest.main()
