# The Ezekiel Index

How much of ATT&CK can the public SigmaHQ ruleset detect on a host running a
widely deployed sensor config? A technique counts when at least one rule
tagged with it can fire on what the config collects.

Generated 2027-01-01T16:01:51Z by opseclint 1.11.0. Methodology:
[docs/design/ezekiel-index.md](https://github.com/ezekiellabs/opseclint/blob/main/docs/design/ezekiel-index.md).

## Results

The range runs from techniques with a LIVE rule (the floor) to those with a
LIVE or UNKNOWN rule (the ceiling). DARK techniques have rules and the config
provably feeds none of them. UNASSESSED techniques have no rule this sensor
feeds: SigmaHQ has none, or only rules for log sources the config does not
describe.

- **Linux**: 356 ATT&CK techniques and sub-techniques; SigmaHQ tags rules with 90 of them.
- **Windows**: 479 ATT&CK techniques and sub-techniques; SigmaHQ tags rules with 290 of them.

| Config | Sensor | Detectable | Live | Unknown | Dark | Unassessed | Dead rules |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SwiftOnSecurity/sysmon-config | sysmon | **49.7%** – 54.9% | 238 | 25 | 3 | 213 | 129 of 1879 |
| Neo23x0/sysmon-config | sysmon | **49.7%** – 55.5% | 238 | 28 | 0 | 213 | 9 of 1879 |
| olafhartong/sysmon-modular (balanced) | sysmon | **19.2%** – 55.5% | 92 | 174 | 0 | 213 | 3 of 1879 |
| Neo23x0/auditd | auditd | **21.9%** – 23% | 78 | 4 | 0 | 274 | 1 of 176 |
| bfuzzy/auditd-attack | auditd | **5.1%** – 23% | 18 | 64 | 0 | 274 | 2 of 176 |

## Inputs

Every input is pinned. Re-run with `scripts/ezekiel-index.sh --from index.json`.

| Input | Source | Revision |
| --- | --- | --- |
| SigmaHQ | https://github.com/SigmaHQ/sigma | `86223ef` |
| ATT&CK Enterprise 20.1 | https://github.com/mitre-attack/attack-stix-data | `a8db2f5` |
| SwiftOnSecurity/sysmon-config | https://github.com/SwiftOnSecurity/sysmon-config | `1836897` |
| Neo23x0/sysmon-config | https://github.com/Neo23x0/sysmon-config | `48af82e` |
| olafhartong/sysmon-modular (balanced) | https://github.com/olafhartong/sysmon-modular | `configs-a45dedb13a43` |
| Neo23x0/auditd | https://github.com/Neo23x0/auditd | `6111069` |
| bfuzzy/auditd-attack | https://github.com/bfuzzy/auditd-attack | `41d8a13` |

Notes:

- olafhartong/sysmon-modular (balanced): Published as a release asset, not committed. Pinned by tag and SHA-256; --latest leaves it pinned.
- bfuzzy/auditd-attack: Last changed 2018; its README says not every rule is meant to be enabled as shipped.
