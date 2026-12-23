# Security Policy

## Reporting a vulnerability

If you find a security problem in the scripts, or anything sensitive accidentally published in this repository, please **don't open a public issue**. Use GitHub's [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) for this repository, or the contact details at [shahali.dev](https://shahali.dev).

## Safe use of the scripts

- **Authorization:** run `stress-test.ps1` and `telemetry-validation.ps1` only on systems you own or are explicitly authorized to test. They generate real telemetry that your SOC will receive.
- **Bounded by design:**
  - Stress tests are capped at 20,000 files per run.
  - They need `-AcknowledgeHighVolume` and interactive confirmation, and support `-WhatIf`.
- **Delivery impact:** a 15,000-event burst delayed other telemetry from the same agent by up to ~4 minutes in this lab. Don't run large bursts on monitored production endpoints.
- **Cleanup safety:** `cleanup-test-artifacts.ps1` previews by default. With `-Execute` it deletes only directories that meet all of these conditions:
  - they are direct children of the allowed root
  - they contain the `.soc-stress-test` marker
  - they contain no symlinks or junctions
- **No configuration changes:** no script modifies Wazuh, Sysmon or Windows configuration. Buffer changes are documented as a manual, change-controlled step.
- **Read-only analysis:** the Python tools only read archives. Enabling raw archiving (`logall_json`) on a manager is a configuration change with disk and privacy implications. Do it only temporarily, in a lab or under change control.

## What this repository deliberately leaves out

- Raw Wazuh archives (`archives.json`) and unredacted event payloads
- The full Wazuh agent and manager configuration. Only the `client_buffer` fragment is published.
- Credentials, agent enrollment keys (`client.keys`), SSH keys, API tokens
- Usernames, hostnames, Windows SIDs, internal IP addresses, Wazuh agent IDs and machine-specific GUIDs. These were pseudonymized in the five sanitized evidence files (see `evidence/integrity/provenance-map.csv`).

## Pre-publication review performed

- Pattern scan of every committed file for:
  - private keys
  - AWS, GitHub and Slack tokens
  - password, secret and API-key assignments
  - internal IPs, SIDs and lab identifiers
- Manual review of every evidence file classed as sensitive
- `.gitignore` rules for archives, keys and agent configuration files
