# Regression tests for a Sigma ruleset (`--regression`)

Status: shipped behind `--regression`. Core: `opseclint_core::regression`.

## The question

Did this change to a ruleset make a rule stop catching what it used to, or
start firing on ordinary activity? Detection content is edited constantly and
almost never tested. Both hard parts already existed here: an evaluator
(`sigma_eval`) and a known-benign corpus (`explain::benign_corpus`).

## Inputs

- `--sigma DIR`: every Linux, Windows and macOS detection rule under it
  (`logsource.product`), loaded the same way `--feasibility` loads rules.
  Rules for other products are not run.
- `--cases DIR`: YAML case files, any layout, recursive. Unknown keys are
  rejected so a typo such as `matches:` fails loudly instead of testing
  nothing.

  ```yaml
  rule: <sigma id>
  platform: linux        # optional override
  match: [ ... ]         # must fire
  nomatch: [ ... ]       # must not fire
  ```

  The key names follow the Sigma community's `match` / `nomatch` usage. The
  flag name follows SigmaHQ's regression tests, which replay recorded EVTX or
  JSON samples per rule (`regression_tests_path` → `info.yml`). Those test
  that a rule matches a real event; these test command-line logic, and need
  no samples.
- The built-in benign corpus for the rule's platform, plus `--benign FILE`.
- The knowledge base's representative attack command for each entry on the
  rule's platform.

## Verdicts

| Line | Fires | Does not fire | Undecided |
| --- | --- | --- | --- |
| `match:` | PASS | FAIL | UNDECIDED |
| `nomatch:`, benign | FAIL | PASS | UNDECIDED |
| knowledge base | recorded | recorded | recorded |

A line fires when any command on it fires. It is undecided when none fires
and at least one could not be decided (a host-only field, an unimplemented
modifier). UNDECIDED never counts as a pass, and a rule whose every judged
line is undecided is counted as untestable in the summary.

A case file naming an id the ruleset lacks, or a rule whose detection cannot
be parsed, is a *case problem* and fails `--ci`: a renamed or deleted rule is
what a regression suite exists to catch.

## Report size

Shared-corpus lines (benign, knowledge base) are listed per rule only when the
rule fires on them; the rest are counted in the rule's `tally`. On the pinned
SigmaHQ ruleset that keeps a full `--json` report near 1.5 MB instead of
70 MB, small enough to keep as a baseline artifact.

## Baselines

`--baseline REPORT.json` matches lines by rule id, kind and text, so
reordering a case file changes nothing. A shared-corpus line absent from a
rule's baseline entry did not fire then. Regressions are:

- **stopped firing**: a `match:` line or knowledge-base command that fired and
  no longer does;
- **started firing**: a `nomatch:` or benign line that did not fire and now
  does.

Lines going the other way are listed as fixed. With a baseline, `--ci` fails
only on regressions, so a ruleset with known false positives can still be
gated on change. The knowledge-base commands give rules with no case file a
regression signal of their own.

## Seeding

`--init` writes `<id>.yml` for each rule with no case file: the example lines
`--explain` builds and confirms fire, then the knowledge-base commands the
rule fires on, each with a `# generated:` comment. It skips rules that already
have a case file and never overwrites. On the pinned ruleset: 1,032 of 2,686
rules. Generated lines prove only that the rule fires today.

## Not in v1

- Recorded events as cases (would let host-field rules be tested, through the
  existing telemetry ingest). SigmaHQ's own JSON regression samples are the
  obvious input.
- `--strict`, failing `--ci` on undecided `match:` lines.
- An MCP tool.
- Auto-baselining from a pull request's base branch in the GitHub Action.
