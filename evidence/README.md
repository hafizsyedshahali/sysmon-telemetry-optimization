# Evidence

Each file falls into one of four categories:

| Label | Meaning |
|---|---|
| **Original** | Produced during the lab on 23 Dec 2026 and published **byte-for-byte**. Its hash matches the original manifests in `integrity/`. |
| **Sanitized** | Original content with identifiers pseudonymized. It has a new hash, recorded in `integrity/provenance-map.csv`. |
| **Reproduction** | Produced on 23 Dec 2026 *after* the experiment by re-running reconciliation read-only against the manager's retained raw archive. |
| **Derived** | Aggregates computed from the retained archive (per-second counts and timing statistics). Contains no event payloads. |

Text files from Windows PowerShell (`*.txt` produced by `Format-List`) are **UTF-16 LE**, as originally written. GitHub may show them as binary, so open them locally or use `iconv -f UTF-16 -t UTF-8`.

## benchmarks/ (Original)

| File | Content |
|---|---|
| `benchmark-before.txt` | Baseline: 10 min, queue 5,000 (7,282 events, 12.14 avg EPS, 279 peak, 30.24% registry) |
| `benchmark-after-buffer.txt` | Post-change: 10 min, queue 20,000 / 500 EPS, Sysmon v1 unchanged (4,903 events) |
| `benchmark-final.txt` | Final: 616.97 s (473 events, 0.77 avg EPS, 52 peak, 59.83% registry) |
| `benchmark-final-distribution.csv` | Final window by Event ID |

## stress-tests/

| Path | Label | Content |
|---|---|---|
| `preliminary/stress-test-level1.txt` | Original | Earlier local-only 3,000-file run (local capture 100%; server delivery not reconciled) |
| `level{1,2,3}/e2e-levelN-recordids.txt` | Original | Expected Sysmon record IDs (endpoint manifest) |
| `level{1,2,3}/e2e-levelN-local-events.csv` | Original | RecordID, TargetFilename and Image for every local test event |
| `level1/e2e-level1-results.txt` | Original | Level 1 end-to-end summary (includes the server count) |
| `level{2,3}/e2e-levelN-buffer-health.txt` | Original | **Empty**: no buffer-warning lines captured. Not conclusive on its own (see `docs/limitations.md`) |
| `level3/e2e-level3-results.txt` | Original | Initial server check: 11,332/15,000, FAIL |
| `level3/level3-delivery-monitor.txt` | Original | 10-second polls up to 15,000/15,000 |
| `level3/e2e-level3-final-results.txt` | Original | Final server check: 15,000/15,000, fingerprint match, PASS |
| `server-diagnostics/*.txt` | Original | `wazuh-analysisd` / `wazuh-remoted` state snapshots after the stress tests |
| `reproduction/levelN-reproduction.json` | Reproduction | Output of `reconcile-events.py` for each level |
| `reproduction/delivery-timeline-levelN.csv` | Derived | Per-second arrivals at the manager since the run's first event |
| `reproduction/delivery-timing-summary.json` | Derived | Generation span, drain time, arrival rate and lag statistics |

**Level 2 note:** the original server-side reconciliation output for Level 2 was not saved as a file. `reproduction/level2-reproduction.json` is the only server-side record for Level 2.

## telemetry-validation/

| File | Label | Content |
|---|---|---|
| `regression-final-manifest.{csv,json}` | Original | 10 expected records (channel, event ID, record ID, time) |
| `regression-local-results.csv` | Original | Local capture per Event ID (17/18 captured in a separate step, below) |
| `regression-pipe-evidence.csv` | Sanitized | Named pipe Events 17/18 |
| `regression-local-evidence.csv` | Sanitized | Full local messages for the regression events |
| `regression-final-reconciliation.txt` | Sanitized | Server-side check: 10/10 matched, 9/9 categories |

## filtering-assessment/

| File | Label | Content |
|---|---|---|
| `filtering-final-assessment.txt` | Original | V1/V2/V3 and WMI-pipe decisions |
| `hypothesis-v2.csv` | Original | 613 candidate registry events of 2,202 (27.84%) |
| `hypothesis-v3-vmware.csv` | Original | 60 `vmtoolsd.exe` registry events in the recent profile |
| `named-pipe-profile.csv` | Original | 138 WMI named pipe events |
| `registry-baseline.csv` | Sanitized | The 2,202 registry events from the baseline window |
| `telemetry-profile-pre-filter.csv` | Sanitized | 540 non-test events from a 15-minute profile |

## integrity/

| File | Content |
|---|---|
| `original-windows-evidence-sha256.csv` | Original endpoint manifest (28 files, `Get-FileHash`) |
| `original-server-SHA256SUMS.txt` | Original server manifest (6 files, `sha256sum`) |
| `provenance-map.csv` | Every public file: source, original hash, public hash, transformation |
| `PUBLIC-SHA256SUMS.txt` | Hashes of the files exactly as published in `evidence/` |

Verify the published set:

```bash
cd evidence && shasum -a 256 -c integrity/PUBLIC-SHA256SUMS.txt
```

## Sanitization rules

| Item | Replacement |
|---|---|
| Windows username | `<user>` |
| Hostname | `<host>` |
| Domain SID | `S-1-5-21-<redacted>-RID` (RID kept) |
| Manager IP | `<wazuh-manager-ip>` |
| Endpoint IP | `<windows-endpoint-ip>` |
| Other lab IPs | `<lab-ip>` |
| Machine-specific GUIDs (process, logon, interface, script block) | Consistent pseudonyms `GUID-NN`, so related records still correlate |
| Wazuh agent ID | `<windows-agent>` |
| Logon session ID | `<logon-id>` |

Public values were kept unchanged:

- the Sysmon provider GUID
- the public DNS result for `example.com`
- the paths under `C:\SOC-Lab\`

## Not published

- The raw `archives.json` and the filtered extract used for reproduction (they contain full event payloads)
- The baseline Wazuh agent configuration (it includes the manager address and agent name). Its `client_buffer` values are in `configs/wazuh-buffer-config.xml`.
- `sysmon-config-v1-baseline.xml`. It is byte-identical to `configs/sysmon-config.xml`, with SHA256 `5b883ec0171997d9ea11504725ee753376f5c68c11c2a25526b95eeba79598fb` under both names in the original manifest.
