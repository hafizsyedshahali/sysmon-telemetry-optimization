# Sysmon Telemetry Optimization & Event Loss Prevention

**A Wazuh-based SOC engineering lab**: investigating agent queue flooding, resizing the Windows agent buffer, and proving end-to-end delivery by reconciling record IDs.

[![CI](https://github.com/hafizsyedshahali/sysmon-telemetry-optimization/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hafizsyedshahali/sysmon-telemetry-optimization/actions/workflows/ci.yml)
![Wazuh 4.14](https://img.shields.io/badge/Wazuh-4.14-1f6feb)
![Sysmon](https://img.shields.io/badge/Sysmon-schema%204.91-555)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB)
![License: MIT](https://img.shields.io/badge/License-MIT-green)

**Author:** Hafiz Syed Shah Ali · [shahali.dev](https://shahali.dev) · **Lab date:** 23 December 2026

---

## Executive summary

A Windows endpoint in my home SOC lab was flooding its Wazuh agent queue during Sysmon bursts. I changed one setting: the agent buffer went from **5,000 to 20,000 events**, with the 500 EPS forwarding limit unchanged. I then tested whether bursty telemetry actually reached the SIEM, instead of assuming it did.

| What was tested | Result |
|---|---|
| Three bounded file-creation bursts (3,000 / 10,000 / 15,000 events) | **28,000 of 28,000** records reconciled on the manager by record ID. 0 missing, 0 duplicates |
| SHA256 fingerprint of each run's sorted record-ID set | **3 of 3 match** between endpoint and manager |
| Level 3 delayed delivery | Initially only 11,332 of 15,000 had arrived. All 15,000 arrived after **244.6 s**: a temporary backlog, not loss |
| Delivery rate (measured from archive timestamps) | Steady **~61 events/s** in every run, about 8× below the 500 EPS limit |
| Nine security telemetry categories (Sysmon 1/3/11/12/13/17/18/22, PowerShell 4104) | **10 of 10** records delivered, 9 of 9 categories |
| Sysmon filtering hypotheses (V1–V3) | Rejected or deferred for low benefit or visibility cost. **No live exclusions deployed** |

> **Scope:** "Zero loss" applies only to the selected, reconciled test events. No identical workload was run *before* the buffer change, and historical event loss was never quantified. See [Limitations](docs/limitations.md).

---

## Problem statement

Wazuh agents hold events in a bounded in-memory queue (`client_buffer`) before forwarding them to the manager at a capped rate. If a burst exceeds what the queue can hold, events can be lost before they reach the manager. The agent logs a warning, but nothing downstream in the SIEM shows the gap. Sysmon bursts are common: registry churn from Defender, Windows Update or VMware Tools can produce hundreds of events per second.

On this endpoint:

- Queue flooding was observed with the default **5,000-event** queue and **500 EPS** forwarding limit.
- A historical local Sysmon spike of about **1,814 EPS** was recorded, roughly **80.2%** of it registry events (session-reported value; see [evidence availability](#evidence-and-integrity)).
- Wazuh SCA scanning was investigated as a possible contributor.

**The question:** after resizing the buffer, do bursts of Sysmon telemetry reach the SIEM completely, and how could I prove it?

---

## Architecture

```mermaid
flowchart LR
    subgraph HOST["MacBook Pro · VMware Fusion (private NAT lab network)"]
        direction LR
        subgraph WIN["Windows 11 endpoint (system under test)"]
            SYS["Sysmon<br/>Operational log"] --> EVT["Windows Event Log"]
            PSL["PowerShell 4104<br/>script block log"] --> EVT
            EVT --> LC["Wazuh agent<br/>logcollector (eventchannel)"]
            LC --> BUF["client_buffer<br/>queue 5,000 → 20,000<br/>500 EPS"]
        end
        subgraph SRV["Ubuntu 24.04 · Wazuh 4.14 all-in-one"]
            REM["wazuh-remoted<br/>:1514/tcp"] --> ANA["wazuh-analysisd"]
            ANA --> ARC[("archives.json<br/>(raw, enabled only for testing)")]
            ANA --> IDX["Wazuh Indexer"] --> DSH["Wazuh Dashboard"]
        end
        BUF -- "AES-encrypted agent channel" --> REM
        OTH["Other lab systems (not under test):<br/>Ubuntu endpoint · macOS host agent · Kali VM"]
    end
```

The reconciliation method compares the record IDs the endpoint *wrote* with those the manager *archived*:

```mermaid
flowchart LR
    A["Bounded workload<br/>N files in a unique run directory"] --> B["Sysmon Event 11<br/>one per file"]
    B --> C["Endpoint manifest<br/>sorted EventRecordIDs + SHA256"]
    B --> D["Wazuh agent → manager"]
    D --> E["Raw archive<br/>(archives.json)"]
    E --> F["Server manifest<br/>record IDs filtered by agent, channel, event ID, run ID"]
    C --> G{"Reconcile<br/>matched / missing / duplicate<br/>SHA256 equal?"}
    F --> G
```

## Technology stack

| Layer | Components |
|---|---|
| Virtualization | MacBook Pro (Apple silicon), VMware Fusion |
| SIEM | Wazuh 4.14.11 manager, indexer and dashboard on Ubuntu 24.04.5 LTS |
| Endpoint telemetry | Microsoft Sysmon (config schema 4.91), Windows Event Log, PowerShell Script Block Logging (4104) |
| Endpoint | Windows 11 (ARM64) with the Wazuh agent |
| Analysis & automation | Windows PowerShell, Python 3 (standard library only), `sha256sum` / `Get-FileHash` |

---

## Investigation methodology

1. **Baseline:** measured local Sysmon volume over a 10-minute window with the original buffer.
2. **Change one variable:** raised `queue_size` from 5,000 to 20,000 and kept `events_per_second` at 500 and the Sysmon configuration as they were.
3. **Stress with bounded, uniquely marked workloads:** 3,000, 10,000 and 15,000 files, each in its own `E2E-Lx-<timestamp>` directory, so every test event can be told apart from background noise.
4. **Reconcile end to end:** exported the record IDs on the endpoint, extracted the matching records from the manager's raw archive, and compared them as sets and by SHA256 fingerprint.
5. **Investigate anomalies:** Level 3 initially failed. I monitored it every 10 s instead of assuming loss.
6. **Assess noise reduction:** evaluated three Sysmon exclusion hypotheses against their visibility cost.
7. **Regression-test security visibility:** confirmed nine key telemetry categories still arrive.
8. **Restore and preserve:** cleaned up the test artifacts, restored the manager configuration, and hashed all evidence.

Full detail is in [docs/methodology.md](docs/methodology.md).

## Queue optimization

```xml
<client_buffer>
  <disabled>no</disabled>
  <queue_size>20000</queue_size>          <!-- was 5000 -->
  <events_per_second>500</events_per_second>  <!-- unchanged -->
</client_buffer>
```

![Agent buffer capacity](diagrams/buffer-capacity.svg)

That is a fourfold capacity increase (+300%). The forwarding limit stayed at 500 EPS on purpose, so the manager isn't flooded in turn. Only this sanitized fragment is published: [configs/wazuh-buffer-config.xml](configs/wazuh-buffer-config.xml).

## Stress-test design and SHA256 reconciliation

Each workload wrote N small files in a tight loop with `[System.IO.File]::WriteAllText`. The Sysmon config logs `FileCreate` for paths containing `\SOC-Lab\`. The original commands are preserved verbatim in [scripts/original-commands/](scripts/original-commands/), captured by PowerShell Script Block Logging.

| Test | Generated files | Endpoint generation span* | Matched unique records | Missing | Duplicates | SHA256 match |
|---|---:|---:|---:|---:|---:|:--:|
| Level 1 | 3,000 | 0.60 s | 3,000 | 0 | 0 | ✓ |
| Level 2 | 10,000 | 1.90 s | 10,000 | 0 | 0 | ✓ |
| Level 3 | 15,000 | 2.60 s (5,755.9 files/s reported) | 15,000 | 0 | 0 | ✓ |
| **Total** | **28,000** | | **28,000** | **0** | **0** | **3/3** |

![Stress-test reconciliation](diagrams/stress-test-reconciliation.svg)

\* Measured from Sysmon `UtcTime` in the archived events. The 5,755.9 files/s figure is the original PowerShell stopwatch rate; no output file was retained.

**Fingerprint convention:** SHA256 over the record IDs, sorted numerically, joined with LF, UTF-8 encoded, with no trailing newline. It proves both sides hold *the same set of record IDs*. It is **not** a hash of event payloads.

| Level | Record-ID SHA256 |
|---|---|
| 1 | `c87e84c45f2b151a1188860c294f8196267fd268edaffd365c98826f121919c8` |
| 2 | `919cecb5f60697b6aa57033468e7c52b6c754dcc8362f104965e014ad028070e` |
| 3 | `71b33e9e5291b0ec5f8d6f4cc6dd9ffe4d49d9e90c1b68b821ca709709777e5a` |

You can check these yourself with no lab access, because the endpoint manifests are published:

```bash
python3 -c "import hashlib;ids=sorted(int(l) for l in open('evidence/stress-tests/level3/e2e-level3-recordids.txt') if l.strip());print(hashlib.sha256('\n'.join(map(str,ids)).encode()).hexdigest())"
```

## Delivery latency investigation

Level 3's first server-side check **failed**: 11,332 of 15,000 records (75.55%), with 3,668 missing. A failed check at one moment can't distinguish *permanent loss* from *late delivery*, so I polled every 10 seconds instead of concluding loss:

| Local time | Received | Missing | Coverage |
|---|---:|---:|---:|
| ~15:50 (initial check) | 11,332 | 3,668 | 75.55% |
| 15:51:17 | 14,319 | 681 | 95.46% |
| 15:51:27 | 14,939 | 61 | 99.59% |
| **15:51:37** | **15,000** | **0** | **100.00%** |

Every record arrived. The monitor first saw the run complete **~254 s** after the run started. Later analysis of the archive's own timestamps puts the true last arrival at **244.6 s** after the first event; the difference comes from the 10-second polling interval.

![Delivery timeline](diagrams/delivery-timeline.svg)

**What the archive timestamps add:** all three levels drained at almost exactly the same rate, about **61 events/s** on average and up to ~82 in a single second. The endpoint produced events at over 5,000 per second, so the backlog grew in proportion to burst size. Level 1 took 48.9 s, Level 2 164.0 s and Level 3 244.6 s.

The constant rate, roughly 8× below the 500 EPS `client_buffer` limit, suggests a throughput constraint somewhere else in the pipeline. Possible places are the agent's event-log reading, agent-side processing, or manager-side processing. **This project did not establish which.** It also did not establish whether the backlog sat in the agent buffer or in the Windows Event Log waiting to be read. That distinction decides whether queue size matters at all for bursts like these ([limitations](docs/limitations.md#the-delivery-bottleneck-is-not-identified)).

> **Temporary backlog vs permanent loss:** a backlog shows up as a missing count that keeps falling and reaches zero. Permanent loss shows up as a count that stops falling above zero after a reasonable wait, together with a buffer-full or drop indicator. Here the count fell to zero, so this was backlog. A check that finished at ~185 s would have reported a false "25% event loss".

## Telemetry filtering decisions

Reducing noise at source is tempting, but every exclusion is a blind spot. Three hypotheses were tested against the original baseline (7,282 events):

| Hypothesis | Target | Estimated reduction | Decision | Reason |
|---|---|---:|---|---|
| V1 | (initial candidate set) | insufficient | **Rejected** | Too little benefit (no quantitative artifact retained) |
| V2 | Defender and Windows telemetry registry writes (613 events) | 8.42% of baseline | **Deferred** | Would hide certificate-store and policy-key changes |
| V3 | VMware Tools (`vmtoolsd.exe`) registry activity | 11.11% of a recent profile, **0.55%** of baseline | **Rejected** | Benefit was a recent-window artifact; signed binary ≠ benign behaviour |
| WMI named pipes | `wmiprvse.exe` → `\srvsvc`, `\wkssvc` (138 events) | n/a | **Retained** | Relevant to lateral-movement and remote-enumeration investigations |

**No live Sysmon exclusions were deployed.** The exported Sysmon configuration is byte-identical to the v1 baseline ([configs/sysmon-config.xml](configs/sysmon-config.xml)).

V3 shows why this needs care. The same filter looked like an 11% win on a recent 15-minute profile but was worth only 0.55% against the baseline. Measuring against one window would have justified a blind spot that buys almost nothing.

## Security telemetry validation

After all changes I ran a regression test. It generated one benign, uniquely marked event per category and found each one by record ID in the manager's raw archive.

![Validation matrix](diagrams/validation-matrix.svg)

| Category | Event | Result |
|---|---|:--:|
| Process creation | Sysmon 1 | ✓ |
| Network connection | Sysmon 3 | ✓ |
| File creation (directory + file) | Sysmon 11 ×2 | ✓ |
| Registry key creation | Sysmon 12 | ✓ |
| Registry value modification | Sysmon 13 | ✓ |
| Named pipe creation | Sysmon 17 | ✓ |
| Named pipe connection | Sysmon 18 | ✓ |
| DNS query | Sysmon 22 | ✓ |
| Script block logging | PowerShell 4104 | ✓ |

**10/10 records matched · 0 missing · 0 duplicates · 9/9 categories · 100% delivery coverage.** This shows the raw telemetry arrives. It does **not** show that Wazuh rules alert on it.

## Operational benchmarks

| Metric | Original | Post-buffer | Final |
|---|---:|---:|---:|
| Window | 10 min | 10 min | 616.97 s |
| Total events | 7,282 | 4,903 | 473 |
| Average EPS | 12.14 | 8.17 | 0.77 |
| Peak EPS (1 s) | 279 | 260 | 52 |
| Registry events | 2,202 | 1,754 | 283 |
| Registry share | 30.24% | 35.77% | 59.83% |

![EPS benchmarks](diagrams/eps-benchmarks.svg)

These are **observational windows with different background activity**. The buffer change does not alter how many events Sysmon produces, so the lower EPS **cannot** be credited to it. The cause of the decrease was not investigated.

## Results and limitations

**Demonstrated:**
- All 28,000 selected stress-test events and all 10 regression events were delivered to the manager.
- The record-ID sets on endpoint and manager are identical, shown by set comparison and by SHA256.
- A failed delivery check can be a backlog. Here it resolved completely within ~4 minutes.
- Noise-reduction proposals were measured against a baseline and rejected when the visibility cost outweighed the benefit.

**Not demonstrated** (full list in [docs/limitations.md](docs/limitations.md)):
- That the buffer change *prevented* loss. No identical workload was run with the old 5,000-event queue.
- How much historical permanent loss occurred.
- Where the ~61 events/s delivery ceiling comes from.
- Detection-rule effectiveness.

## Evidence and integrity

| Source | Files | Verification |
|---|---:|---|
| Windows endpoint (original) | 28 | All match the endpoint's SHA256 manifest |
| Wazuh server (original) | 6 | All match the server's `SHA256SUMS.txt` |
| Reproduction from the retained raw archive | 7 | New outputs, generated on 23 Dec 2026 with read-only access |

- Original files with no sensitive content are published **byte-for-byte**, so their original hashes still verify.
- Five files were **sanitized**: usernames, hostname, SIDs, lab IPs, GUIDs and the agent ID were pseudonymized. Sanitized files have new hashes, recorded separately and never presented as originals.
- [evidence/integrity/provenance-map.csv](evidence/integrity/provenance-map.csv) maps every public file to its source, original hash, public hash and transformation.
- Three reference values have **no standalone evidence file**: the 1,814 EPS historical spike, its 80.2% registry share, and the 5,755.9 files/s Level 3 rate. They are reported from the lab session. Archive timestamps independently corroborate the third (~5,773 events/s from Sysmon times).

See [evidence/README.md](evidence/README.md).

## Repository navigation

```text
├── configs/                  Sysmon config (as deployed) + sanitized Wazuh buffer fragment
├── scripts/
│   ├── original-commands/    Commands actually executed, captured via PowerShell 4104
│   ├── powershell/           Reusable, safety-checked refactors (written after the lab)
│   └── python/               Reconciliation, delivery monitor, telemetry profiler
├── evidence/                 Benchmarks, stress tests, validation, filtering, integrity
├── diagrams/                 SVG charts + src/make_charts.py (regenerates them from evidence/)
├── docs/                     Methodology, technical report, findings, limitations, reproduction
└── tests/                    Unit tests with synthetic fixtures (no lab required)
```

**Original vs refactored:** only `scripts/original-commands/` was run during the experiment. Everything under `scripts/powershell/` and `scripts/python/` was written afterwards to make the method reusable. The Python reconciler *was* used to reproduce the server-side results from the retained archive, and those outputs are labelled as reproductions.

## Reproduction

```bash
# No lab needed: verify published evidence and run the test suite
python3 -m unittest discover -s tests -v
python3 scripts/python/reconcile-events.py --help
```

Full lab reproduction, including safety controls for high-volume tests, is in [docs/reproduction-guide.md](docs/reproduction-guide.md).

**Continuous integration** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push and pull request. It covers:

- Python tests on 3.9 and 3.14
- Pester and PSScriptAnalyzer on PowerShell 7 (Linux and Windows) and Windows PowerShell 5.1
- SHA256 verification of all published evidence against both the public and original manifests
- XML validation
- A check that the charts regenerate byte-identically from the evidence

CI is offline. It never contacts a lab, runs no stress or telemetry-generating scripts, uses no secrets, and runs with a read-only token.

## Security considerations

- Stress tests are **capped** (20,000 files), require explicit `-AcknowledgeHighVolume` plus confirmation, and write only inside marked run directories.
- Cleanup is **preview-by-default**. It deletes only marked directories under an allowed root, and refuses symlinks, junctions and path escapes.
- No script modifies Wazuh, Sysmon or system configuration.
- Raw archives, full agent configuration, credentials and unredacted payloads are not published. See [SECURITY.md](SECURITY.md).

## Lessons learned

1. **Reconcile; don't infer.** Dashboards and counters show volume. Only record-ID reconciliation shows that *specific* events arrived.
2. **A failed check is a hypothesis, not a verdict.** Polling turned an apparent 25% loss into a measurable backlog.
3. **Measure the drain rate, not just the limit.** The configured 500 EPS was not the effective rate. The archive timestamps showed ~61 events/s.
4. **Judge filters against a baseline.** A filter that removes 11% of a quiet window can remove 0.5% of real load.
5. **Separate evidence from narrative.** Values without a retained artifact are labelled as such.

## Author

**Hafiz Syed Shah Ali**: SOC and detection engineering portfolio · [shahali.dev](https://shahali.dev)

Built in a personal home lab. This is not a production deployment and involves no customer data.

## License

Code and documentation are released under the [MIT License](LICENSE).
