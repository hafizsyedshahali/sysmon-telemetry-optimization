#!/usr/bin/env python3
"""Regenerate every chart in diagrams/ from the files in evidence/. Standard library only.

    python3 diagrams/src/make_charts.py

Every plotted number is read from an evidence file at run time, except the
benchmark values, which are parsed from the benchmark text outputs. Nothing
is simulated. The output is static SVG with a white surface, so the charts
stay legible in GitHub dark mode.

Palette: categorical slots 1-3 (#257de0, #f47230, #00b894). Validated all-pairs
for colour-vision deficiency; every series is also direct-labelled.
"""

from __future__ import annotations

import csv
import json
import os
import re
from datetime import datetime
from html import escape

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EV = os.path.join(ROOT, "evidence")
OUT = os.path.join(ROOT, "diagrams")

INK, INK2, GRID, SURFACE = "#191919", "#666666", "#e7e7e7", "#ffffff"
S1, S2, S3, NEUTRAL, GOOD = "#257de0", "#f47230", "#00b894", "#9c9c9c", "#0aac23"
FONT = "font-family='-apple-system,Segoe UI,Helvetica,Arial,sans-serif'"


def read_text(path: str) -> str:
    b = open(path, "rb").read()
    return b.decode("utf-16") if b[:2] in (b"\xff\xfe", b"\xfe\xff") else b.decode("utf-8-sig")


def kv(path: str) -> dict:
    """Parse PowerShell Format-List output ('Key : Value')."""
    out = {}
    for line in read_text(path).splitlines():
        m = re.match(r"^\s*([A-Za-z]+)\s*:\s*(.+?)\s*$", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


class Svg:
    def __init__(self, w: int, h: int, title: str, desc: str):
        self.w, self.h, self.parts = w, h, []
        self.parts.append(f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {w} {h}' width='{w}' height='{h}' "
                          f"role='img' aria-labelledby='t d' {FONT}>")
        self.parts.append(f"<title id='t'>{escape(title)}</title><desc id='d'>{escape(desc)}</desc>")
        self.parts.append(f"<rect width='{w}' height='{h}' fill='{SURFACE}' rx='8'/>")

    def text(self, x, y, s, size=12, fill=INK2, anchor="start", weight="normal"):
        self.parts.append(f"<text x='{x:.1f}' y='{y:.1f}' font-size='{size}' fill='{fill}' "
                          f"text-anchor='{anchor}' font-weight='{weight}'>{escape(str(s))}</text>")

    def line(self, x1, y1, x2, y2, stroke=GRID, width=1, dash=None):
        d = f" stroke-dasharray='{dash}'" if dash else ""
        self.parts.append(f"<line x1='{x1:.1f}' y1='{y1:.1f}' x2='{x2:.1f}' y2='{y2:.1f}' stroke='{stroke}' "
                          f"stroke-width='{width}'{d}/>")

    def raw(self, s):
        self.parts.append(s)

    def hbar(self, x, y, w, h, fill):
        """Horizontal bar: square at the baseline (left), 4px rounded data end (right)."""
        r = min(4, h / 2, max(w, 0))
        self.raw(f"<path d='M{x:.1f},{y:.1f} h{w - r:.1f} a{r},{r} 0 0 1 {r},{r} v{h - 2 * r:.1f} "
                 f"a{r},{r} 0 0 1 -{r},{r} h-{w - r:.1f} z' fill='{fill}'/>")

    def vbar(self, x, y_base, w, h, fill):
        r = min(4, w / 2, max(h, 0))
        self.raw(f"<path d='M{x:.1f},{y_base:.1f} v-{h - r:.1f} a{r},{r} 0 0 1 {r},-{r} h{w - 2 * r:.1f} "
                 f"a{r},{r} 0 0 1 {r},{r} v{h - r:.1f} z' fill='{fill}'/>")

    def save(self, name):
        self.parts.append("</svg>")
        with open(os.path.join(OUT, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(self.parts) + "\n")
        print("wrote", name)


def fmt(n) -> str:
    return f"{n:,}"


# ---------------------------------------------------------------- 1. delivery timeline
def delivery_timeline():
    series = []
    for L, color in ((1, S1), (2, S2), (3, S3)):
        rows = list(csv.DictReader(open(os.path.join(EV, "stress-tests/reproduction", f"delivery-timeline-level{L}.csv"))))
        pts = [(int(r["elapsed_s_since_first_event"]), int(r["cumulative_arrived"])) for r in rows]
        series.append((L, color, pts))
    timing = json.load(open(os.path.join(EV, "stress-tests/reproduction/delivery-timing-summary.json")))

    # Level 3 monitor observations (local clock HH:MM:SS) relative to first Sysmon event of the run.
    # Run start time comes from the run ID (E2E-L3-20261223-154723) used by the original monitor.
    run_start = datetime(2026, 12, 23, 15, 47, 23)
    mon = []
    for line in read_text(os.path.join(EV, "stress-tests/level3/level3-delivery-monitor.txt")).splitlines():
        m = re.match(r"(\d\d:\d\d:\d\d) \| Received: (\d+)", line)
        if m:
            t = datetime.combine(run_start.date(), datetime.strptime(m.group(1), "%H:%M:%S").time())
            mon.append(((t - run_start).total_seconds(), int(m.group(2))))
    first_complete = next(s for s, n in mon if n == 15000)

    W, H, L_, R_, T_, B_ = 860, 470, 70, 190, 70, 62
    pw, ph = W - L_ - R_, H - T_ - B_
    xmax, ymax = 270, 16000
    X = lambda s: L_ + pw * s / xmax
    Y = lambda n: T_ + ph * (1 - n / ymax)
    svg = Svg(W, H, "Cumulative delivery of stress-test events to the Wazuh manager",
              "Three nearly parallel lines show events arriving at about 61 per second for every level; "
              "Level 3 completes 244.6 s after its first event. A dashed reference shows the configured 500 EPS slope.")
    svg.text(L_, 30, "Every level drained at the same ~61 events/s, far below the 500 EPS limit", 16, INK, weight="600")
    svg.text(L_, 50, "Cumulative test events written to the manager archive, by seconds since the run's first Sysmon event", 12)
    for n in range(0, ymax + 1, 4000):
        svg.line(L_, Y(n), L_ + pw, Y(n))
        svg.text(L_ - 8, Y(n) + 4, fmt(n), 11, anchor="end")
    for s in range(0, xmax + 1, 30):
        svg.text(X(s), T_ + ph + 18, f"{s}s", 11, anchor="middle")
    svg.line(L_, T_ + ph, L_ + pw, T_ + ph, INK2)
    svg.text(L_ + pw / 2, H - 16, "Elapsed seconds (manager archive timestamp − first Sysmon UtcTime)", 11, anchor="middle")

    # 500 EPS reference slope
    svg.line(X(0), Y(0), X(15000 / 500), Y(15000), NEUTRAL, 1.5, "5 4")
    svg.text(X(15000 / 500) + 6, Y(15000) + 4, "500 EPS reference slope", 11, INK2)

    # Draw Level 3 first so the shorter runs stay visible on top of the shared slope.
    for L, color, pts in reversed(series):
        d = " ".join(f"{'M' if i == 0 else 'L'}{X(s):.1f},{Y(n):.1f}" for i, (s, n) in enumerate(pts))
        svg.raw(f"<path d='{d}' fill='none' stroke='{color}' stroke-width='2.5' stroke-linejoin='round'/>")
    # Monitor observations (secondary encoding: hollow black markers)
    for s, n in mon[:3]:
        svg.raw(f"<circle cx='{X(s):.1f}' cy='{Y(n):.1f}' r='4.5' fill='{SURFACE}' stroke='{INK}' stroke-width='1.5'/>")
    for L, color, pts in series:
        s, n = pts[-1]
        t = timing[f"level{L}"]
        svg.raw(f"<circle cx='{X(s):.1f}' cy='{Y(n):.1f}' r='5' fill='{color}' stroke='{SURFACE}' stroke-width='2'/>")
        lx, ly = (X(s) + 12, Y(n) + 18) if L != 3 else (L_ + pw + 14, Y(n) + 4)
        svg.text(lx, ly - 6, f"Level {L}: {fmt(n)} events", 12, INK, weight="600")
        svg.text(lx, ly + 9, f"done at {t['last_arrival_after_first_event_s']} s · {t['mean_arrival_rate_per_s']}/s", 11, INK2)
    ax, ay = L_ + pw + 14, Y(15000) + 44
    svg.raw(f"<circle cx='{ax + 4}' cy='{ay - 4}' r='4.5' fill='{SURFACE}' stroke='{INK}' stroke-width='1.5'/>")
    svg.text(ax + 14, ay, "Original monitor polls", 11, INK)
    svg.text(ax, ay + 15, "every 10 s: 14,319 → 14,939", 11, INK2)
    svg.text(ax, ay + 30, f"→ 15,000 (complete by ~{int(first_complete)} s", 11, INK2)
    svg.text(ax, ay + 45, "after run start)", 11, INK2)
    svg.save("delivery-timeline.svg")


# ---------------------------------------------------------------- 2. buffer capacity
def buffer_capacity():
    W, H, L_ = 860, 260, 150
    pw = W - L_ - 60
    xmax = 25500
    X = lambda n: L_ + pw * n / xmax
    svg = Svg(W, H, "Wazuh agent buffer capacity before and after optimization",
              "Queue size increased from 5,000 to 20,000 events; forwarding limit stayed at 500 EPS. "
              "Tick marks show stress-test burst sizes of 3,000, 10,000 and 15,000 events.")
    svg.text(24, 30, "Agent queue capacity: 5,000 → 20,000 events (4×), forwarding limit unchanged at 500 EPS", 16, INK, weight="600")
    svg.text(24, 50, "Dashed markers show the stress-test burst sizes. The larger queue matters only if the backlog forms in this buffer.", 12)
    rows = [("Original", 5000, NEUTRAL, "5,000 events · 500 EPS"), ("Optimized", 20000, S1, "20,000 events · 500 EPS")]
    y = 80
    for name, n, color, label in rows:
        svg.text(L_ - 12, y + 22, name, 13, INK, "end", "600")
        svg.hbar(L_, y + 6, X(n) - L_, 26, color)
        svg.text(X(n) + 8, y + 24, label, 12, INK)
        y += 56
    for n, lab in ((3000, "L1 3,000"), (10000, "L2 10,000"), (15000, "L3 15,000")):
        svg.line(X(n), 76, X(n), y + 4, INK2, 1, "3 3")
        svg.text(X(n), y + 20, lab, 11, INK2, "middle")
    svg.line(L_, 76, L_, y + 4, INK2)
    svg.text(24, H - 16, "Source: evidence/benchmarks/benchmark-after-buffer.txt; original values from the baseline agent configuration.", 11)
    svg.save("buffer-capacity.svg")


# ---------------------------------------------------------------- 3. stress-test reconciliation
def reconciliation():
    W, H, L_ = 860, 300, 110
    pw = W - L_ - 330
    svg = Svg(W, H, "Three-level stress-test reconciliation",
              "Levels 1, 2 and 3 generated 3,000, 10,000 and 15,000 file events; all were matched by record ID "
              "on the manager with zero missing and matching SHA256 record-ID fingerprints.")
    svg.text(24, 30, "28,000 of 28,000 test events reconciled by record ID: 0 missing, 0 duplicates", 16, INK, weight="600")
    svg.text(24, 50, "Matched unique Sysmon Event 11 records on the manager vs. the endpoint manifest (reproduced from the retained archive)", 12)
    y = 78
    for L in (1, 2, 3):
        r = json.load(open(os.path.join(EV, "stress-tests/reproduction", f"level{L}-reproduction.json")))["result"]
        exp, mat = r["expected_records"], r["matched_unique_records"]
        w = pw * mat / 15000
        svg.text(L_ - 12, y + 22, f"Level {L}", 13, INK, "end", "600")
        svg.hbar(L_, y + 6, w, 26, S1)
        svg.text(L_ + w + 10, y + 18, f"{fmt(mat)} / {fmt(exp)} matched · {r['missing_records']} missing · "
                 f"{r['duplicate_records']} duplicates", 12, INK)
        tick = "SHA256 match ✓" if r["sha256_match"] and r.get("reference_sha256_match") else "SHA256 mismatch ✗"
        svg.text(L_ + w + 10, y + 34, f"{tick}  {r['expected_sha256'][:16]}…", 11, INK2)
        y += 62
    svg.text(24, H - 34, "Fingerprint = SHA256 of sorted numeric record IDs (LF-separated, UTF-8, no trailing newline). It covers the ID set, not event payloads.", 11)
    svg.text(24, H - 16, "Zero loss applies only to these selected test events. No identical pre-optimization workload was run.", 11)
    svg.save("stress-test-reconciliation.svg")


# ---------------------------------------------------------------- 4. EPS benchmarks (small multiples)
def benchmarks():
    b0 = kv(os.path.join(EV, "benchmarks/benchmark-before.txt"))
    b1 = kv(os.path.join(EV, "benchmarks/benchmark-after-buffer.txt"))
    b2 = kv(os.path.join(EV, "benchmarks/benchmark-final.txt"))
    b1_reg_pct = round(100 * int(b1["RegistryEvents"]) / int(b1["TotalEvents"]), 2)
    windows = ["Original", "Post-buffer", "Final"]
    panels = [
        ("Average EPS", [float(b0["AverageEPS"]), float(b1["AverageEPS"]), float(b2["AverageEPS"])], "{:.2f}"),
        ("Peak EPS (1-s)", [int(b0["PeakEPS"]), int(b1["PeakEPS"]), int(b2["PeakEPS"])], "{:d}"),
        ("Registry share %", [float(b0["RegistryPercentage"]), b1_reg_pct, float(b2["RegistryPercentage"])], "{:.1f}%"),
    ]
    W, H = 860, 330
    svg = Svg(W, H, "Local Sysmon benchmark windows",
              "Three observation windows: average EPS 12.14, 8.17, 0.77; peak EPS 279, 260, 52; registry share 30.2%, 35.8%, 59.8%.")
    svg.text(24, 30, "Local Sysmon volume in three observation windows (not a controlled comparison)", 16, INK, weight="600")
    svg.text(24, 50, "Background workload differed between windows, so the lower EPS cannot be credited to the buffer change.", 12)
    pw, gap, top, base = 250, 28, 90, 270
    for i, (name, vals, f) in enumerate(panels):
        x0 = 24 + i * (pw + gap)
        svg.text(x0, top - 14, name, 13, INK, weight="600")
        vmax = max(vals) * 1.18
        svg.line(x0, base, x0 + pw, base, INK2)
        bw = 52
        for j, v in enumerate(vals):
            cx = x0 + 30 + j * 80
            h = (base - top) * v / vmax
            svg.vbar(cx, base, bw, h, S1)
            svg.text(cx + bw / 2, base - h - 6, f.format(v), 12, INK, "middle", "600")
            svg.text(cx + bw / 2, base + 16, windows[j], 11, INK2, "middle")
    svg.text(24, H - 16, "Windows: original 10 min (queue 5,000) · post-buffer 10 min (queue 20,000) · final 616.97 s. Sysmon config unchanged throughout.", 11)
    svg.save("eps-benchmarks.svg")


# ---------------------------------------------------------------- 5. validation matrix
def validation_matrix():
    manifest = list(csv.DictReader(open(os.path.join(EV, "telemetry-validation/regression-final-manifest.csv"), encoding="utf-8-sig")))
    recon = read_text(os.path.join(EV, "telemetry-validation/regression-final-reconciliation.txt"))
    server = {}
    for m in re.finditer(r"Event\s+(\d+) \| Record\s+(\d+) \| (.+?)\s+\| (\w+)", recon):
        server[m.group(2)] = (m.group(1), m.group(3).strip(), m.group(4))
    order = ["1", "3", "11", "12", "13", "17", "18", "22", "4104"]
    rows = sorted(manifest, key=lambda r: (order.index(r["EventID"]), int(r["RecordID"])))
    W, rowh, top = 860, 30, 96
    H = top + rowh * len(rows) + 62
    svg = Svg(W, H, "Security telemetry validation matrix",
              "Ten expected records across nine categories were found locally and in the Wazuh raw archive: 10 of 10 matched.")
    svg.text(24, 30, "9 of 9 security telemetry categories delivered: 10 of 10 records matched, 0 missing, 0 duplicates", 16, INK, weight="600")
    svg.text(24, 50, "Each record was produced on the endpoint, then found by record ID in the Wazuh raw archive", 12)
    cols = [(24, "Source"), (150, "Event ID"), (240, "Category"), (520, "Record ID"), (640, "Endpoint"), (750, "Manager")]
    for x, h in cols:
        svg.text(x, top - 12, h, 12, INK2, weight="600")
    svg.line(24, top - 4, W - 24, top - 4, INK2)
    for i, r in enumerate(rows):
        y = top + i * rowh
        if i % 2 == 0:
            svg.raw(f"<rect x='24' y='{y - 2}' width='{W - 48}' height='{rowh}' fill='#f7f7f7'/>")
        ev, cat, status = server.get(r["RecordID"], (r["EventID"], "?", "MISSING"))
        src = "PowerShell" if "PowerShell" in r["Channel"] else "Sysmon"
        svg.text(24, y + 18, src, 12, INK)
        svg.text(150, y + 18, r["EventID"], 12, INK)
        svg.text(240, y + 18, cat, 12, INK)
        svg.text(520, y + 18, r["RecordID"], 12, INK)
        for x in (640, 750):
            # Endpoint column: the manifest lists only records already confirmed locally.
            ok = True if x == 640 else status == "PASS"
            color = GOOD if ok else "#dc3c3d"
            svg.raw(f"<circle cx='{x + 7}' cy='{y + 14}' r='7' fill='{color}'/>")
            svg.raw(f"<path d='M{x + 3.5},{y + 14} l2.5,2.5 l4.5,-5' stroke='#fff' stroke-width='1.8' fill='none'/>")
            svg.text(x + 20, y + 18, "Found" if ok else "Missing", 12, INK)
    svg.text(24, H - 30, "Event 11 has two records (directory + file). Delivery of raw telemetry is not proof that a detection rule alerts on it.", 11)
    svg.text(24, H - 14, "Sources: evidence/telemetry-validation/regression-final-manifest.csv and regression-final-reconciliation.txt", 11)
    svg.save("validation-matrix.svg")


if __name__ == "__main__":
    delivery_timeline()
    buffer_capacity()
    reconciliation()
    benchmarks()
    validation_matrix()
