# The Ezekiel Index — methodology

The question: across the public SigmaHQ ruleset and the sensor configs people
actually deploy, how much of ATT&CK can a detection rule fire on?

It is the detection-feasibility analysis (`--feasibility`, see
[detection-feasibility.md](detection-feasibility.md)) pointed at public data
and counted per ATT&CK technique instead of per rule. Nothing new is inferred
here; every number traces back to a rule verdict in a saved
`--feasibility --json` report.

## Inputs

All inputs are listed in [`index/sources.json`](../../index/sources.json) and
pinned to an exact revision:

- **Ruleset**: SigmaHQ's `rules/` directory at one commit. The
  `rules-emerging-threats` and `rules-threat-hunting` trees are left out: the
  question is about the baseline a deployment starts from, not hunting content.
- **Denominator**: MITRE's ATT&CK Enterprise STIX bundle, at a pinned version
  and SHA-256. This is the same release the knowledge base and opseclint's
  revoked-id table are written against.
- **Configs**: public Sysmon and auditd configurations that are widely copied as
  a starting point. Git sources are pinned by commit; a config published only
  as a release asset is pinned by tag and SHA-256.

A scheduled run (`--latest`) moves the git sources to upstream HEAD and records
the commits it resolved in the result. `scripts/ezekiel-index.sh --from
index.json` re-runs exactly what a result recorded, so any published number can
be reproduced by anyone with the script.

## What is counted

**The denominator** for a platform is every ATT&CK Enterprise technique and
sub-technique whose `x_mitre_platforms` includes it (Windows for Sysmon, Linux
for auditd), excluding revoked and deprecated entries. A sub-technique is its
own entry.

**The rules** are every SigmaHQ rule for the platform's product. Each carries
the ATT&CK ids from its `attack.tNNNN` tags, with revoked ids mapped to their
replacements (so a rule still tagged with a pre-v19 id counts where MITRE moved
the technique).

**Each technique lands in exactly one band**, from the verdicts of the rules
tagged with it:

| Band | Meaning |
| --- | --- |
| live | At least one tagged rule is `LIVE`: the records it needs are collected unfiltered, so it can fire. |
| unknown | None `LIVE`, at least one `UNKNOWN`: only filtered collection could feed it, and the analysis cannot say whether the filter lets the attack through. |
| dark | Rules exist and were assessed, and every one is `DEAD`: the config provably cannot feed any of them. |
| unassessed | No tagged rule this sensor feeds: SigmaHQ has none, or only ones for log sources the config does not describe (`NOT-ANALYZED`). |

**The headline is a range, not a point.** The floor is `live / denominator`;
the ceiling is `(live + unknown) / denominator`. Reporting only the floor would
grade a config by how much of it this analysis can resolve rather than by what
it collects: an include-list config is mostly `UNKNOWN` for exactly that reason.
Reporting only the ceiling would count techniques no rule may ever see. The
dark share is reported beside both, because it is the only part that is
*proven*.

## What this is not

- **Not "detected".** `LIVE` means a rule *can* fire on what is collected, not
  that it *will* fire on a given attack. A technique in the live band has at
  least one rule with its telemetry in place; how good that rule is, or how
  much of the technique it covers, is out of scope.
- **Not a ruleset grade.** The unassessed band mixes "SigmaHQ has no rule" with
  "this sensor does not describe that log source". The result reports how many
  techniques SigmaHQ tags at all for the platform, so the two can be told apart.
- **Not a sensor grade in isolation.** A config is scored together with one
  ruleset. A different ruleset gives different numbers for the same config.

## Known limits

These move the number, and each is a reason a published result has to carry
its inputs:

- **Exact-id matching.** A rule tagged with a parent technique counts for the
  parent only, never for its sub-techniques, and the reverse. This is the same
  rule opseclint applies elsewhere (see the README's *Next* section); rolling
  parents up would raise every figure and is a deliberate future change, not a
  silent one.
- **Tag quality.** An untagged rule contributes to no technique. A mis-tagged
  rule contributes to the wrong one. Tags on techniques outside the platform's
  denominator are counted (`off_platform_tags`) and otherwise ignored.
- **One sensor per platform.** Windows is scored through Sysmon alone and Linux
  through auditd alone, with auditd execve declared as the source of
  `process_creation`. A host that also ships Windows Security or PowerShell
  logs collects more than this models; those rules read `NOT-ANALYZED`.
- **`DEAD` is a floor.** The feasibility analysis only says `DEAD` when it can
  show it, so the dark band undercounts and the unknown band absorbs the doubt.

## Output

`scripts/ezekiel-index.sh` writes:

- `index.json` — the result: inputs as resolved, per-platform denominators, and
  per config the rule summary, band counts, percentages and the technique ids
  in each band.
- `INDEX.md` — the same result as a table.
- `reports/<config>.json` — the raw `--feasibility --json` report each number
  came from.

The scoring itself is three small jq programs in [`index/`](../../index):
`attack.jq` (the denominator), `score.jq` (bands per config) and `render.jq`
(the table). `scripts/ezekiel-index.sh --self-test` scores a fixture and CI
fails when the output changes, so a change to the scoring rules is a reviewed
diff against `index/fixtures/expected.json`.

## Publishing

The workflow (`.github/workflows/ezekiel-index.yml`) runs monthly and uploads
the result as a build artifact. It publishes nothing. An index that grades
other people's work earns trust only if the code and inputs travel with every
number, so a published result is always the full `index.json`, never a
percentage on its own.

A result that is published is committed under
[`index/results/YYYY-MM/`](../../index/results) as its `index.json` and
`INDEX.md`, so every published number has a permanent, diffable source and the
next month's result can be compared against it.
