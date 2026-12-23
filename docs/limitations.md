# Limitations

This page lists what the evidence does **not** support. Each item matters when reading the results.

## Scope of the "zero loss" result

- **Zero loss applies only to the selected, reconciled test events:** 28,000 stress-test Event 11 records and 10 regression records. Other telemetry produced during the same windows was not reconciled.
- **The workloads were synthetic file-creation bursts.** Real bursts mix event types and payload sizes. A registry-heavy burst like the historical 1,814 EPS spike was not reproduced.
- **One endpoint, one manager and one day.** No claim is made about other hardware, larger fleets or longer periods.

## No before/after control

- **No identical stress workload was run with the original 5,000-event queue.** The tests show the optimized configuration delivered these bursts. They do not show that the original configuration would have lost them, so the buffer change is not *proven* to have prevented loss.
- **Historical permanent event loss was not quantified.** Queue flooding was observed, but no reconciliation was done at the time, so the number of events lost (if any) is unknown.

## The delivery bottleneck is not identified

- Archive timestamps show a steady **~61 events/s** arrival rate for all three levels, well below the configured 500 EPS. The constraint could be:
  - the agent's Windows Event Log reader
  - agent-side processing
  - network transfer
  - manager-side decoding and archiving
- None was isolated. In particular, **it is not known whether the backlog sat in the agent's `client_buffer` or in the Windows Event Log before being read.** If it was the event log, queue size made no difference to these bursts.
- Arrival times are the manager's archive `timestamp` field, which records when the manager handled an event, not when the agent sent it. Lag figures assume the endpoint and manager clocks were aligned. A minimum observed lag of 0.0–0.1 s is consistent with that but does not prove it.

## Temporary delayed delivery

- Level 3 was incomplete for about 4 minutes. In operations, a detection that depends on these events would have fired up to ~242 s late. "No loss" does not mean "no impact".
- The original monitor's `JSON parse errors: 1` (initial check and the first two polls) most likely came from reading the archive while a line was still being written. It disappeared once writes finished, but this was not proven.
- The monitor's counts at 15:51:17 and 15:51:27 are 22–34 events higher than the archive-timestamp reconstruction for the same clock times. That is consistent with the poll reading slightly after its printed timestamp, and is within one second of arrivals at ~61/s.

## Benchmarks

- **The operational benchmarks are observational.** The three windows had different background activity (Defender, Windows Update, VMware Tools and so on). The buffer change does not affect how many events Sysmon produces, so **the lower EPS in later windows cannot be credited to the buffer change**.
- The windows differ in length (two of 10 minutes, one of 616.97 s) and time of day.

## Diagnostics

- **Manager state snapshots cannot exclude historical congestion.** `events_dropped = 0` and `discarded_count = 0` in `analysisd`/`remoted` describe the counters at 15:54 only. They say nothing about earlier periods or about drops on the agent side.
- **Empty warning files are not conclusive.** `e2e-level2-buffer-health.txt` and `e2e-level3-buffer-health.txt` are empty. That fits "no buffer warnings were found", but an empty file is also what a wrong path, wrong pattern or failed command would produce, and the commands behind them were not retained.

## Telemetry validation

- **Raw telemetry delivery is not detection effectiveness.** The regression shows the nine categories reach the manager. It does not test whether any Wazuh rule decodes, alerts on or correlates them.
- One record per category is a minimal check, not a coverage test of each category's field mapping.
- For Events 3 and 22, Sysmon's `UtcTime` (10:45 UTC) is about 16 minutes earlier than the records' write time (11:01 UTC), while the other regression records match their write times. The cause was not investigated. These records show delivery, not timing accuracy.
- The validation network event is PowerShell's connection to the manager's agent port, not a connection to an external host.

## Filtering assessment

- **Signed status does not mean benign behaviour.** `vmtoolsd.exe` carries a valid Broadcom signature, but signed binaries can be abused (for example through DLL side-loading or living-off-the-land use). That is one reason V3 was rejected rather than accepted on the strength of the signature.
- V1 was rejected for insufficient reduction, but no quantitative artifact for it was retained.
- All estimates assume future noise looks like the sampled windows.

## Evidence

- Three reference values have **no standalone evidence file**: the 1,814 EPS spike, its 80.2% registry share, and the 5,755.9 files/s Level 3 generation rate. The third is corroborated by archive timestamps (15,000 events across 2.598 s of Sysmon `UtcTime`, about 5,773/s). The first two are reported from the lab session only.
- The modified agent configuration file was not exported. The 20,000 / 500 values come from the benchmark and test outputs that recorded them.
- Restoration of the manager configuration and the disabling of `logall_json` were not independently re-verified for this repository. Reading the manager configuration needs root access, which was not used during publication. Service status *was* re-checked.
- Level 1 and Level 2 server-side reconciliations were **reproduced afterwards** from the retained archive, not saved at the time. The reproductions are labelled as such.
- Five public evidence files are sanitized copies. Their hashes differ from the originals by design (see `evidence/integrity/provenance-map.csv`).
