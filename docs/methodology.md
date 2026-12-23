# Methodology

All times are local lab time (UTC+5) on 23 December 2026 unless marked UTC. Each step lists the evidence it produced.

## 1. Environment

| Component | Detail |
|---|---|
| Host | MacBook Pro (Apple silicon), VMware Fusion |
| SIEM | Wazuh 4.14.11 all-in-one (manager, indexer, dashboard) on Ubuntu 24.04.5 LTS |
| System under test | Windows 11 (ARM64) VM, Wazuh agent, Sysmon (config schema 4.91), PowerShell Script Block Logging |
| Other agents | Ubuntu endpoint and macOS host (active, not under test) |
| Transport | Agent to manager over TCP 1514, AES |

The Sysmon configuration ([configs/sysmon-config.xml](../configs/sysmon-config.xml)) logs:

- all process, network, pipe and DNS events
- `ProcessAccess` only against `lsass.exe`
- `FileCreate` under `\Temp\`, `\Downloads\`, `\Startup\` and `\SOC-Lab\`
- registry events under `\CurrentVersion\Run`, `\CurrentControlSet\Services\` and `\Policies\`

That `\SOC-Lab\` FileCreate rule is what makes the stress-test files visible.

## 2. Problem identification (before 23 Dec)

- Agent queue flooding was observed with the default `client_buffer` (queue 5,000, 500 EPS). The original values are confirmed by the exported baseline agent configuration.
- A local Sysmon spike of ~1,814 EPS was observed, ~80.2% of it registry events. *No standalone artifact for these two values was retained; they are reported from the lab session.*
- Wazuh SCA activity was investigated as a contributor. It runs periodically and generates its own load. The post-stress analysisd snapshot shows 283 SCA events decoded, but this was not isolated as a cause.

## 3. Baseline benchmark (14:16–14:26)

A 10-minute read of the Sysmon Operational log with the original buffer: 7,282 events, 12.14 average EPS, 279 peak EPS, 2,202 registry events (30.24%).
Evidence: `evidence/benchmarks/benchmark-before.txt`, plus the registry events behind it in `evidence/filtering-assessment/registry-baseline.csv`.

## 4. Single-variable change (between 14:27 and 14:37)

The agent `client_buffer` `queue_size` went from 5,000 to 20,000. `events_per_second` stayed at 500, and Sysmon stayed on its v1 configuration. A post-change 10-minute benchmark followed (4,903 events, 8.17 avg EPS, 260 peak).
Evidence: `evidence/benchmarks/benchmark-after-buffer.txt` (records `QueueSize 20000`, `ForwardingEPS 500`, `SysmonConfig V1-Unchanged`).

## 5. Stress tests

### Workload design

Each level created N files in a new directory `C:\SOC-Lab\Sysmon\E2E-Lx-<yyyyMMdd-HHmmss>` using a tight `[System.IO.File]::WriteAllText` loop timed with a `Stopwatch`. The exact commands are in [scripts/original-commands/](../scripts/original-commands/). The unique run directory is the marker that separates test events from background telemetry on both endpoint and manager.

| Level | Run ID | Files | Endpoint record IDs |
|---|---|---:|---|
| Preliminary | `StressTest` (15:11) | 3,000 | local-only check, 3,000/3,000 captured; server delivery not reconciled |
| 1 | E2E-L1-20261223-152648 | 3,000 | 133377–136376 (contiguous) |
| 2 | E2E-L2-20261223-154223 | 10,000 | 136834–146833 (contiguous) |
| 3 | E2E-L3-20261223-154723 | 15,000 | 146943–161942 (contiguous) |

### Endpoint manifest

The endpoint exported every Sysmon Event 11 whose `TargetFilename` was inside the run directory: record ID, filename and image (`e2e-levelN-local-events.csv`). The sorted record IDs were saved to `e2e-levelN-recordids.txt`. The directory's own creation event, one record immediately before the first file, is excluded from the expected set.

### Server-side reconciliation

Raw archiving (`logall_json`) was enabled on the manager **temporarily** for the test period, so every received event was written to `/var/ossec/logs/archives/archives.json` whether or not it triggered a rule. Records were selected on four conditions:

- agent = the Windows endpoint
- `data.win.system.channel` = `Microsoft-Windows-Sysmon/Operational`
- `eventID` = 11
- the raw event contains the run ID

The selected record IDs were then compared with the endpoint manifest as sets: matched, missing, duplicate and unexpected. Both sides were also compared by SHA256 fingerprint.

**Fingerprint convention:** record IDs sorted numerically, joined with `\n`, UTF-8, no trailing newline, SHA256. Implemented in [`telemetry_common.record_id_digest`](../scripts/python/telemetry_common.py) and [`export-event-manifest.ps1`](../scripts/powershell/export-event-manifest.ps1).

### What was saved at the time, and what was reproduced

| Level | Original server output saved | Reproduction |
|---|---|---|
| 1 | Summary only, recorded in the endpoint file `e2e-level1-results.txt` (3,000 received, 0 missing) | ✓ `evidence/stress-tests/reproduction/level1-reproduction.json` |
| 2 | **Not saved** as a standalone file | ✓ `level2-reproduction.json` |
| 3 | `e2e-level3-results.txt` (initial FAIL), `level3-delivery-monitor.txt`, `e2e-level3-final-results.txt` (PASS) | ✓ `level3-reproduction.json` |

The reproduction ran on 23 Dec 2026 after the experiment, against the raw archive the manager still held. Access was read-only. The archive's `E2E-L` lines were extracted under sudo by the lab owner, and the extract was reconciled with [`reconcile-events.py`](../scripts/python/reconcile-events.py). No services were restarted and no settings changed.

## 6. Level 3 delivery investigation

The first Level 3 check returned 11,332 of 15,000 (FAIL). The check was then repeated every 10 s until the count stopped changing. Evidence: `evidence/stress-tests/level3/`.

Afterwards, the archive's manager-written `timestamp` field was compared with each event's Sysmon `systemTime`. That produced the arrival curves in `evidence/stress-tests/reproduction/delivery-timeline-levelN.csv` and the summary statistics in `delivery-timing-summary.json`.

## 7. Server diagnostics (15:54)

Snapshots of `wazuh-analysisd.state` and `wazuh-remoted.state` were taken after the stress tests: `events_dropped = 0`, `discarded_count = 0`, all queue usage 0.00. See [limitations](limitations.md) for what a snapshot can and cannot show.

## 8. Filtering assessment (14:32 and 15:55–16:00)

| Step | Evidence |
|---|---|
| V2: Defender and telemetry registry candidates counted against the baseline | `hypothesis-v2.csv` |
| A 15-minute non-test profile, excluding stress-test Event 11 records ([original command](../scripts/original-commands/telemetry-profile.4104.txt)) | `telemetry-profile-pre-filter.csv` |
| V3: VMware Tools registry events in that profile | `hypothesis-v3-vmware.csv` |
| WMI named pipe events in that profile | `named-pipe-profile.csv` |
| Decisions | `filtering-final-assessment.txt` |

## 9. Security telemetry regression (16:01–16:04)

A marked run (`REGRESSION-20261223-160116`) produced:

- a directory and a file (Event 11)
- `cmd.exe /c echo` (Event 1)
- a registry key and value under `HKCU\Software\Policies\SOC-Lab\` (Events 12 and 13)
- a DNS query for `example.com` (Event 22) and a TCP connection to the manager (Event 3)
- a named pipe server and client (Events 17 and 18)
- a marked PowerShell script block (4104)

Ten record IDs were recorded locally and all ten were found in the manager's raw archive.
Evidence: `evidence/telemetry-validation/`.

## 10. Final benchmark, cleanup and restoration (16:15–16:29)

- **Final benchmark:** 616.97 s window, 473 events.
- **Cleanup:**
  - Previewed with the regex `^(E2E-L[123]-\d{8}-\d{6}|REGRESSION-\d{8}-\d{6}|StressTest)$` ([original command](../scripts/original-commands/cleanup-preview.4104.txt)), which matched 5 directories.
  - Removed 31,001 files: 3,000 + 10,000 + 15,000 + 3,000 (preliminary) + 1 (regression file).
  - Removed the registry test key.
- **Manager restoration:**
  - The original manager configuration was restored and raw JSON archiving disabled.
  - All three Wazuh services were confirmed active. Re-confirmed read-only on 23 Dec 2026 during repository preparation with `systemctl is-active`.
  - All three agents were reported active.
- **Kept:** the optimized agent queue (20,000).
- **Evidence:** hashed with `Get-FileHash` (28 files) and `sha256sum` (6 files).
