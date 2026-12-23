# Reproduction Guide

Three levels of reproduction, from no lab at all to a full lab rerun.

> **Authorization:** run the endpoint workloads only on systems you own or are explicitly authorized to test. High-volume telemetry can delay other security events from the same agent for minutes.

## Level A: verify the published evidence (no lab needed)

Requirements: Python 3.9+. No third-party packages.

```bash
git clone https://github.com/hafizsyedshahali/sysmon-telemetry-optimization.git
cd sysmon-telemetry-optimization

# 1. Unit tests (synthetic fixtures)
python3 -m unittest discover -s tests -v

# 2. Recompute each level's record-ID fingerprint from the endpoint manifest
for L in 1 2 3; do
  python3 - "$L" <<'PY'
import sys, hashlib
L = sys.argv[1]
ids = sorted({int(x) for x in open(f"evidence/stress-tests/level{L}/e2e-level{L}-recordids.txt") if x.strip()})
print(f"Level {L}: {len(ids)} IDs  sha256={hashlib.sha256(chr(10).join(map(str, ids)).encode()).hexdigest()}")
PY
done

# 3. Verify the published evidence against the public manifest
cd evidence && shasum -a 256 -c integrity/PUBLIC-SHA256SUMS.txt && cd ..

# 4. Regenerate the charts from evidence
python3 diagrams/src/make_charts.py
```

Expected fingerprints:

| Level | SHA256 |
|---|---|
| 1 | `c87e84c45f2b151a1188860c294f8196267fd268edaffd365c98826f121919c8` |
| 2 | `919cecb5f60697b6aa57033468e7c52b6c754dcc8362f104965e014ad028070e` |
| 3 | `71b33e9e5291b0ec5f8d6f4cc6dd9ffe4d49d9e90c1b68b821ca709709777e5a` |

Original files that were published unmodified can also be checked against the *original* manifests: `evidence/integrity/original-windows-evidence-sha256.csv` and `original-server-SHA256SUMS.txt`. Use `provenance-map.csv` to locate each file.

## Level B: reconcile your own Wazuh environment (read-only)

### Prerequisites

- A Wazuh manager with raw archiving available. `<logall_json>yes</logall_json>` in the manager's `ossec.conf` writes `/var/ossec/logs/archives/archives.json`.

  Enabling it is a configuration change that needs a manager restart, and it can use a lot of disk. Do it only in a lab or under change control, and turn it off afterwards.
- Read access to the archive (root or the `wazuh` group).

### Reconcile an endpoint manifest

```bash
python3 scripts/python/reconcile-events.py \
  --expected level1-record-ids.txt \
  --archive /var/ossec/logs/archives/archives.json \
  --agent-id <your-agent-id> --event-id 11 --contains 'ST-3000-20270101-120000' \
  --label "Level 1" --output level1-reconciliation.json
```

Exit codes: `0` means all matched, `1` means records missing, `2` means an input error. Compressed rotated archives (`*.json.gz`) can be passed directly, and several `--archive` files are accepted.

### Monitor a backlog until it clears

```bash
python3 scripts/python/delivery-monitor.py \
  --expected level3-record-ids.txt \
  --archive /var/ossec/logs/archives/archives.json \
  --agent-id <your-agent-id> --event-id 11 --contains '<run-id>' \
  --start-utc 2027-01-01T07:00:00Z --interval 10 --timeout 900 \
  --output level3-delivery.csv
```

### Profile volume

```bash
python3 scripts/python/telemetry-profiler.py --csv final-benchmark-events.csv --window-seconds 600
python3 scripts/python/telemetry-profiler.py --archive archives.json --agent-id <id> --per-second-csv eps.csv
```

## Level C: full lab rerun (Windows endpoint)

Requirements:

- Windows PowerShell 5.1+ as an administrator (reading the Sysmon log needs elevation)
- Sysmon with a config that logs `FileCreate` under your test root. The lab config matches `\SOC-Lab\`.
- Script Block Logging enabled, for the 4104 check

```powershell
cd scripts\powershell
Get-Help .\stress-test.ps1 -Detailed

# 1. Baseline (read-only; waits 10 minutes)
.\benchmark.ps1 -DurationSeconds 600 -OutputPrefix C:\SOC-Lab\Sysmon\baseline

# 2. Dry run, then a small run first
.\stress-test.ps1 -Level 1 -AcknowledgeHighVolume -WhatIf
.\stress-test.ps1 -FileCount 500 -AcknowledgeHighVolume -ExportManifest -OutputDir C:\SOC-Lab\Sysmon

# 3. Levels 1-3 (prompts for confirmation; hard cap 20,000 files)
.\stress-test.ps1 -Level 3 -AcknowledgeHighVolume -ExportManifest -OutputDir C:\SOC-Lab\Sysmon
#    copy <run-id>-record-ids.txt to the manager and run reconcile-events.py / delivery-monitor.py

# 4. Security telemetry regression (benign; removes its own artifacts)
.\telemetry-validation.ps1 -OutputDir C:\SOC-Lab\Sysmon

# 5. Cleanup: preview first, then execute
.\cleanup-test-artifacts.ps1
.\cleanup-test-artifacts.ps1 -Execute -IncludeRegistryTestKey -LogPath C:\SOC-Lab\Sysmon\cleanup-log.json

# 6. Hash your evidence
.\verify-evidence.ps1 -BaseDirectory C:\SOC-Lab\Sysmon -Mode Create
.\verify-evidence.ps1 -BaseDirectory C:\SOC-Lab\Sysmon
```

### Changing the agent buffer (manual, under change control)

The scripts deliberately do **not** edit agent configuration. To apply the change:

1. Back up `C:\Program Files (x86)\ossec-agent\ossec.conf`.
2. Set `<queue_size>` in `<client_buffer>` (see [configs/wazuh-buffer-config.xml](../configs/wazuh-buffer-config.xml)).
3. Restart the agent: `Restart-Service WazuhSvc`.
4. Confirm the agent reconnects in the dashboard.

### Recommended improvement to the original design

To find out whether the backlog forms in the agent buffer, take a VM snapshot and run Level 3 twice: once with `queue_size` 5,000 and once with 20,000. Sample the agent state file (`wazuh-agent.state`) every second during each run, then revert the snapshot. This is the controlled comparison the original project lacked.

## Differences from the original run

| Aspect | Original (23 Dec 2026) | Refactored scripts |
|---|---|---|
| Workload | Inline loop (see `scripts/original-commands/`), directory `E2E-Lx-<ts>`, files `event-N.txt` | `stress-test.ps1`, directory `ST-<count>-<ts>` with a marker file, files `stress_NNNNNN.txt` |
| Endpoint manifest | Ad-hoc `Get-WinEvent` export | `export-event-manifest.ps1` (same fingerprint convention) |
| Server reconciliation | Ad-hoc script on the manager (not retained) | `reconcile-events.py`, also used for this repository's reproduction |
| Delivery monitoring | Manual 10-s polling loop (output retained, code not retained) | `delivery-monitor.py` |
| Cleanup | Preview by regex, then `Remove-Item` | `cleanup-test-artifacts.ps1` (marker-gated, preview by default) |
