# Technical Report: Sysmon Telemetry Optimization & Event Loss Prevention

**Author:** Hafiz Syed Shah Ali · **Lab date:** 23 December 2026 · **Environment:** personal home lab (Wazuh 4.14.11, Windows 11 ARM64 + Sysmon)

## Abstract

A Windows endpoint showed Wazuh agent queue flooding during Sysmon bursts. The agent buffer was raised from 5,000 to 20,000 events, with the 500 EPS forwarding cap and the Sysmon configuration left unchanged. End-to-end delivery was then tested with three bounded file-creation bursts of 3,000, 10,000 and 15,000 events, reconciling endpoint event record IDs against the manager's raw archive.

All 28,000 records were delivered, with matching SHA256 fingerprints of the record-ID sets. The largest burst showed a ~4-minute delivery backlog that resolved completely. Archive timestamps show the pipeline drained at a steady ~61 events/s, well below the configured cap; the constraint was not identified. Three noise-reduction hypotheses were evaluated and none deployed. A nine-category regression confirmed that key security telemetry still reached the SIEM.

## 1. Background

The Wazuh agent reads Windows event channels, queues messages in an in-memory buffer (`client_buffer`), and forwards them to the manager, limited by `events_per_second`. When the queue fills, incoming events can be lost; the agent logs warnings as the buffer approaches full and when it is flooded.

Sysmon on a busy Windows host produces bursty telemetry. Registry events in particular are driven by Defender, Windows Update and virtualization tools. The risk is **silent loss of security-relevant events during bursts**, which is when they matter most.

## 2. Problem statement and hypotheses

- **Observed:** agent queue flooding with the default buffer (5,000 events, 500 EPS), and a historical local spike of ~1,814 EPS, ~80.2% registry (session-reported).
- **H1:** a larger agent queue lets short bursts be absorbed and delivered rather than dropped.
- **H2:** some of the burst volume is low-value noise that could be filtered at source without losing investigative visibility.

## 3. Method summary

See [methodology.md](methodology.md). In short:

1. A single change: `queue_size` 5,000 → 20,000.
2. Uniquely marked, bounded workloads.
3. Endpoint manifests of Sysmon `EventRecordID`.
4. Manager-side extraction from `archives.json` with raw archiving enabled temporarily.
5. Set reconciliation plus a SHA256 fingerprint of sorted record IDs.
6. Repeated polling when a check failed.
7. Filtering hypotheses measured against a fixed baseline.
8. A nine-category regression.

## 4. Results

### 4.1 Stress-test reconciliation

| Level | Files | Record-ID range | Matched | Missing | Dup. | Fingerprint |
|---|---:|---|---:|---:|---:|---|
| 1 | 3,000 | 133377–136376 | 3,000 | 0 | 0 | `c87e84c4…19c8` ✓ |
| 2 | 10,000 | 136834–146833 | 10,000 | 0 | 0 | `919cecb5…070e` ✓ |
| 3 | 15,000 | 146943–161942 | 15,000 | 0 | 0 | `71b33e9e…7e5a` ✓ |

### 4.2 Delivery timing (from archive timestamps)

| Level | Endpoint generation span | Generation rate | Last arrival | Mean arrival rate | Peak arrival (1 s) | Median lag | Max lag |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.595 s | 5,046/s | 48.9 s | 61.4/s | 79 | 24.0 s | 48.3 s |
| 2 | 1.897 s | 5,272/s | 164.0 s | 61.0/s | 82 | 81.1 s | 162.1 s |
| 3 | 2.598 s | 5,773/s | 244.6 s | 61.3/s | 81 | 120.9 s | 242.0 s |

Generation rate is derived from Sysmon `UtcTime` (first to last event). The original PowerShell stopwatch reported 5,755.9 files/s for Level 3, measured from loop start to loop end.

**Interpretation.** Arrival time scales linearly with burst size at a near-constant ~61/s. That is the signature of a fixed-rate stage downstream of event generation. Because the rate is ~8× below the 500 EPS cap, the `events_per_second` setting was not the binding limit.

Candidate stages:

- the agent's event-channel reader
- agent message processing
- transport
- manager decoding and archiving

The project did not discriminate between them; see [limitations](limitations.md#the-delivery-bottleneck-is-not-identified). The manager snapshot taken after the tests showed empty queues and no drops, which is weak evidence against a manager-side constraint.

### 4.3 Level 3 incident timeline

| Time (local) | Event |
|---|---|
| 15:47:23 | Run E2E-L3 starts. 15,000 files are written in ~2.6 s (Sysmon records 146943–161942) |
| ~15:50 | First server check: 11,332 / 15,000 (75.55%), FAIL. A naive conclusion would have been "25% loss" |
| 15:51:17 | Poll: 14,319 (95.46%) |
| 15:51:27 | Poll: 14,939 (99.59%) |
| 15:51:28.5 | Last record written to the archive (reconstructed): +244.6 s |
| 15:51:37 | Poll: 15,000 (100.00%), first observed complete at ~254 s after run start |
| 15:51:48–15:52:18 | Four further polls stay at 15,000 |
| ~15:53 | Final reconciliation: PASS, fingerprint match |

### 4.4 Benchmarks

| Window | Events | Avg EPS | Peak EPS | Registry |
|---|---:|---:|---:|---:|
| Original (10 min, queue 5,000) | 7,282 | 12.14 | 279 | 30.24% |
| Post-buffer (10 min, queue 20,000) | 4,903 | 8.17 | 260 | 35.77% |
| Final (616.97 s) | 473 | 0.77 | 52 | 59.83% |

These are observational. The decrease is not attributed to the buffer change.

Final-window distribution (Event ID: count):

| 12 | 18 | 13 | 9 | 3 | 5 | 10 | 1 | 2 | 22 |
|---|---|---|---|---|---|---|---|---|---|
| 248 | 90 | 35 | 24 | 23 | 13 | 12 | 12 | 10 | 6 |

### 4.5 Filtering assessment

See [findings.md, F6](findings.md#f6-the-proposed-sysmon-exclusions-did-not-justify-their-visibility-cost). No exclusions were deployed.

In the baseline registry sample (2,202 events), the main sources were:

| Process | Events |
|---|---:|
| `svchost.exe` | 928 |
| `MsMpEng.exe` | 494 |
| `powershell.exe` | 200 |
| `compattelrunner.exe` | 176 |
| `MoUsoCoreWorker.exe` | 112 |

V2's candidates came from the Defender and telemetry groups. Many of them write under `SystemCertificates` and `Policies` keys. Those are the same keys an attacker modifies to install a root certificate or weaken a policy, which is why V2 was deferred rather than accepted.

### 4.6 Security telemetry regression

10 of 10 records were matched across 9 categories, with 0 missing and 0 duplicates. See [findings.md, F7](findings.md#f7-nine-security-telemetry-categories-still-reach-the-siem).

## 5. Discussion

**What the buffer change does and doesn't explain.** With a drain rate of ~61/s and a burst arriving in ~2.6 s, a 15,000-event burst creates a ~15,000-event backlog wherever the constraint sits. If that backlog sat in the agent's `client_buffer`, a 5,000-event queue would have overflowed and 20,000 would not. That would be consistent with the original flooding and with the zero-loss result after the change. If the backlog sat in the Windows Event Log, waiting to be read, then queue size was irrelevant to these bursts and the original flooding came from something else.

The distinguishing experiment is cheap: sample the agent's state counters during a burst, or repeat Level 3 with the original queue in a snapshot of the VM. That is the most important follow-up.

**Operational meaning of the backlog.** Even without loss, a 4-minute delay matters to a SOC. A detection on a process event behind a burst of file events fires minutes late. Teams should know their endpoint's effective drain rate and alert on sustained agent backlog, not only on buffer overflow.

**Filtering discipline.** V3 shows a measurement trap. A recent quiet window made VMware Tools noise look like 11% of volume, but against the baseline it was 0.55%. Exclusion decisions should be judged against representative windows and weighted by what the excluded events would reveal.

## 6. Recommendations

1. Measure the per-endpoint effective drain rate: run a reconciled burst and read the arrival timestamps. Size `queue_size` to at least *expected burst size − (drain rate × burst duration)*, with margin.
2. Find where the backlog actually forms before tuning further. Agent state counters taken during a burst will show whether the `client_buffer` fills.
3. Monitor the agent for buffer-flooded and buffer-full messages, and the manager for `events_dropped`, continuously rather than by snapshot.
4. Treat a failed delivery check as provisional. Re-check after `burst ÷ drain rate` seconds.
5. Test detection rules separately from telemetry delivery.

## 7. Conclusion

With the optimized buffer, every selected test event was delivered, including a 15,000-event burst produced in under three seconds. The project's strongest contribution is methodological. Record-ID reconciliation with fingerprints turned "probably fine" into verifiable evidence. It also exposed an effective drain rate an order of magnitude below the configured limit, which no configuration file would have shown.
