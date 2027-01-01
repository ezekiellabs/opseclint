# Static analysis of Sigma rules (`--lint`)

Status: implemented behind `--lint PATH`. Core: `opseclint_core::lint`. This is
the roadmap's `sigmalint` entry.

## The question

Does each rule's logic do what its author meant? A rule can parse, validate
and carry perfect metadata while its own filter excludes everything it
selects.

## Why a flag, and why not `sigmalint`

- The roadmap's other entries of this size shipped as flags first
  (`--explain`, `--regression`), and this one reuses the parser and condition
  logic those do. It splits out if people reach for it on its own.
- The name is taken. `sigmalint-cli` on PyPI, an unrelated project, installs a
  `sigmalint` command.

## What already exists

`sigma check` runs pySigma's validators, with SigmaHQ's as a plugin. They
cover metadata, naming, tags, modifiers, dangling searches and field names
against the SigmaHQ taxonomy, one rule at a time. SigmaHQ's own test suite
finds rules with textually identical detections. Neither asks what a condition
can match, or whether two differently written rules match the same records.
That is the part built here; the tag, syntax and modifier checks are included
because they were cheap, not because they are better.

## How it works

Each rule's condition is expanded into *terms*: the separate ways it can fire,
each a conjunction of literals (a field, or a keyword, against a set of
patterns; or the negation of a conjunction). Selections referenced through
`1 of` and `all of` are expanded too. More than 256 terms and the rule is
counted as not analyzed.

Everything else is two questions about Sigma globs:

- **Containment**: does every value matching `a` match `b`? Conservative: a
  yes is a proof, a no may be a failure to find one.
- **Intersection**: can one value match both? Exact.

From those:

| Check | Test |
| --- | --- |
| `never-fires` | every term is dead |
| `dead-branch` | a term is dead, along with every term sharing its selection |
| `inert-filter` | an exclusion requires a field the log source lacks |
| `broad` | a term has no requirement beyond `*`, existence or one common character |
| `duplicate` | two rules cover each other |
| `covered` | one rule's every term implies some term of the other |

A term is dead when it requires a field the log source never carries, when a
negated part of it contains the rest, or when two requirements on one
single-valued field do not intersect.

## Judgement calls

- **The field table is generous.** `data/logsource-fields.json` is a union
  over known sensors, cross-checked against SigmaHQ's taxonomy. A missing
  field is read as "no known sensor emits it", so a doubtful field goes in.
  A log source with no list, or any rule with a `service`, is not checked and
  is counted in `fields_unchecked`.
- **Contradictions need single-valued fields.** They are reported only for
  Windows, Linux and macOS, and not auditd, where one event spans several
  records. Two different `EventID`s in one record is the common case, and the
  message points at correlation rules.
- **`covered` respects level.** A specific `high` rule over a generic `low`
  one is ordinary layering: counted as `layered`, not reported.
- **Exclusion-only rules are counted, not reported.** Selecting everything and
  excluding what is normal is a legitimate hunting shape.
- **`--ci` fails on errors only**: a rule that cannot work as a detection.
  Everything else is a judgement for the rule's owner.
- **No "deprecated modifier" check.** The roadmap asked for one, but Sigma
  specification 2.1.0 deprecates none. What it did replace is aggregation in
  the condition and `timeframe`, hence `old-syntax`.

## Measured

On the pinned SigmaHQ revision (`.ci/sigma-ref`):

| Directory | Rules | Errors | Dead branches | Covered | No technique |
| --- | --- | --- | --- | --- | --- |
| `rules` | 3,141 | 0 | 1 | 30 | 346 |
| `rules-emerging-threats` | 473 | 0 | 1 | 1 | 108 |
| `rules-threat-hunting` | 140 | 0 | 0 | 0 | 14 |

903 of the 3,141 are on log sources whose fields were not checked. A full run takes about
a second. Smaller, less reviewed public rulesets do have errors, mostly
conditions that need two event ids in one record and rules filed under the
wrong category.

## Not in v1

- SARIF output, baselines, and inline suppression.
- Duplicates across log sources.
- Value checks: an `EventID` that its category never produces.
- Comparing regexes, CIDRs and encoded modifiers beyond equality.
- An MCP tool.
