# Findings

Each finding states the observation, the evidence and how far the evidence supports it.

## F1: All selected stress-test events were delivered

**Observation:** 3,000, 10,000 and 15,000 Sysmon Event 11 records reached the manager's raw archive, with 0 missing and 0 duplicates. Each record-ID set's SHA256 fingerprint matches between endpoint and manager.
**Evidence:** `evidence/stress-tests/level{1,2,3}/`, `evidence/stress-tests/reproduction/level{1,2,3}-reproduction.json`.
**Confidence:** High for these events. Every record was matched individually and the fingerprints agree. The reproduction also reports exactly one "unexpected" record per run: the run directory's own creation event, which is expected.

## F2: Level 3's initial failure was a delivery backlog, not loss

**Observation:**
- At the first check, 11,332 of 15,000 had arrived, with 3,668 missing.
- Polls then showed 14,319, then 14,939, then 15,000.
- The last record reached the archive 244.6 s after the first event. The 10-second monitor first saw the run complete at ~254 s after it started.

**Evidence:** `evidence/stress-tests/level3/*`, `delivery-timeline-level3.csv`.
**Confidence:** High. The missing count fell steadily to zero, and the reconstruction from archive timestamps agrees with the monitor to within one second of arrivals.
**Implication:** a one-shot completeness check needs a settling period based on the expected drain time (≈ burst size ÷ effective drain rate). Otherwise it reports false loss.

## F3: Effective delivery rate was ~61 events/s, far below the 500 EPS limit

**Observation:** the mean arrival rate was 61.4, 61.0 and 61.3 events/s for Levels 1–3, with per-second peaks of 79–82. Endpoint generation ran at over 5,000 events/s.
**Evidence:** `evidence/stress-tests/reproduction/delivery-timing-summary.json`.
**Confidence:** High as a measurement of *manager-side archive arrival*. **Not established:** where the constraint is. It is not the configured `events_per_second`.
**Implication:** at this rate, a 20,000-event queue holds about 5.5 minutes of backlog. Bursts larger than the queue, or sustained input above ~61 EPS, would still need attention *if* the backlog builds in the agent buffer.

## F4: Buffer capacity was increased 4× without raising the forwarding rate

**Observation:** `queue_size` went from 5,000 to 20,000, and `events_per_second` stayed at 500.
**Evidence:** baseline agent config (original values); `benchmark-after-buffer.txt` and `e2e-level1-results.txt` (new values).
**Confidence:** High that the change was made. Its *causal* effect on loss is not measured (see [limitations](limitations.md#no-beforeafter-control)).

## F5: Observed local EPS fell across the benchmark windows, but not because of the buffer

**Observation:** average EPS went 12.14 → 8.17 → 0.77 and peak EPS 279 → 260 → 52. Registry share rose from 30.24% through 35.77% to 59.83%.
**Interpretation:** the agent buffer does not affect Sysmon's event production, so the windows reflect different background activity. Registry events are the most persistent component (a larger share of a smaller total).

## F6: The proposed Sysmon exclusions did not justify their visibility cost

| Hypothesis | Measured | Decision |
|---|---|---|
| V1 | insufficient reduction (no artifact) | Rejected |
| V2: Defender and telemetry registry writes | 613 of 2,202 registry events (27.84%) = **8.42%** of the 7,282-event baseline | Deferred: would hide certificate-store (`SystemCertificates`) and `Policies` changes |
| V3: `vmtoolsd.exe` registry activity | 60 of 540 events (**11.11%**) in the recent profile, but 40 of 7,282 (**0.55%**) in the baseline | Rejected |
| WMI pipes `\srvsvc`, `\wkssvc` | 138 events, all `wmiprvse.exe` | Retained (useful for remote-enumeration and lateral-movement investigations) |

**Lesson:** the same filter's benefit differed by 20× depending on the window it was measured against.

## F7: Nine security telemetry categories still reach the SIEM

**Observation:** 10 of 10 expected records across Sysmon 1, 3, 11, 12, 13, 17, 18, 22 and PowerShell 4104 were found in the manager's raw archive.
**Evidence:** `evidence/telemetry-validation/`.
**Confidence:** High for delivery. Detection coverage was not tested.

## F8: The manager showed no drops after the stress tests

**Observation:** in the 15:54 snapshot, analysisd had `events_received 30,571`, `events_dropped 0` and every queue at 0.00% usage; remoted had `discarded_count 0`. The decoded Windows event count (29,061) covers the 28,000 test events.
**Confidence:** This is one snapshot. It supports, but does not prove, that the manager was not the point of loss or delay.
