# Design: Detection feasibility

**Status:** current for auditd (`--feasibility`). Sysmon and ESF not started.
**Scope:** given a ruleset and a description of what a host collects, find the
rules that can never fire there.

## The question

opseclint asks "what would a defender see?" about a command. This asks the
inverse, one layer down: given what you collect, which rules can never fire,
no matter how many you deploy? Counting rules is the coverage metric everyone
uses, and a rule keyed on a record the sensor never writes counts the same as
one that works.

## Verdicts

Four, mirroring the evaluator's refusal to collapse uncertainty:

| Verdict | Meaning |
|---|---|
| `DEAD` | Provably cannot fire with this collection. Carries the reason and, where one config line is responsible (an exclusion, a `never` rule), its citation. |
| `LIVE` | Some path through the condition needs only records collected without filtering. *Can* fire, not *will*. |
| `UNKNOWN` | Not provably dead, but every path runs through filtered collection: a rule's own `-F` filter, a path watch, a user-space record type. |
| `NOT-ANALYZED` | The rule was never put to this config: its log source is not one the config describes, it is a correlation or filter rule, or its detection did not parse. |

The asymmetry is the design. A false `DEAD` tells a defender to ignore a rule
that works, so `DEAD` is produced only when it can be shown and every doubtful
case is `UNKNOWN`. The headline is "at least N rules can never fire", never
"exactly". Unknown-from-filters and not-analyzed are reported separately
because they are fixed by different things: a config change, versus work on
this tool.

## The engine evaluates the condition, not the field list

"Does the rule mention something we don't collect?" gives false `DEAD`s:
`selection_a or selection_b` is live if only `selection_a` is dead, and
`selection and not filter` is live when the filter can never match, because a
filter that is always false makes `not filter` always true.

So each search (selection) is judged first. It is **never** if no record the
config produces can satisfy it, **filtered** if only filtered collection can,
**yes** otherwise. A list of maps is an OR of its maps; a map is an AND of its
clauses. Then the condition is evaluated twice with the evaluator's Kleene
logic (`DetectionRule::eval_condition_by`, sharing its quantifier rules):

1. never = `False`, anything else `Unknown`. If the condition is still
   `False`, every completion of it is false: `DEAD`. Kleene logic can fail to
   prove a dead rule dead (`a and not a` stays `Unknown`), but cannot prove a
   live one dead.
2. never and filtered = `False`, yes = `Unknown`. If the condition can still
   hold, an unfiltered path exists: `LIVE`.

Everything else is `UNKNOWN`.

A clause turns into lowercase globs (`contains` → `*v*`, and so on). A clause
that cannot (a regex, a CIDR, an unsupported modifier, a `null` match, `|all`
over several values) is *unconstrained*: it could match anything, which keeps
step 1 sound. A keyword search matches the whole record, so it needs only that
some record exists.

## auditd

Sigma's auditd rules (`product: linux`, `service: auditd`) are judged on the
three things an `audit.rules` file controls:

- **Record type.** `SYSCALL`, `PATH`, `CWD`, `PROCTITLE` and the like exist
  only for an audited syscall event. `EXECVE` and `BPRM_FCAPS` need `execve` or
  `execveat` (or a `-p x` watch); `SOCKADDR` needs a socket syscall;
  `KERN_MODULE` needs a module syscall; and so on. Every other type
  (`USER_LOGIN`, `TTY`, `SERVICE_STOP`, `AVC`, …) comes from user space or a
  kernel subsystem the file does not control, so it is never dead. The
  exceptions are an `-a always,exclude -F msgtype=` rule that drops it, or an
  unfiltered `-a never,user`.
- **Syscall** (`SYSCALL` / `syscall`). It must be covered by an exit rule (an
  exit rule with no `-S` covers all of them), or be a file syscall a watch can
  report. A numeric syscall is architecture-specific and constrains nothing.
- **Key.** Some rule must set it (`-k` or `-F key=`). Keys are local naming
  conventions, which makes this the most common surprise: SigmaHQ's
  "Suspicious C2 Activities" keys on `susp_activity`, which the current
  version of the Neo23x0 config it cites no longer sets.

Content fields (`a0`, `exe`, `name`, …) say what a record contains, not
whether it exists, so they never make a rule dead. Fields are treated as
belonging to the whole event, the way SIEMs merge an event's records. That
only widens what counts as feasible.

Ordering follows the kernel: the first matching rule in the exit list wins,
so an unfiltered `-a never,exit` before an `always` rule removes its syscalls
from it, and `-A` prepends. `-D` resets; `-W` removes a watch; an unfiltered
`-a never,task` switches syscall auditing off (a common distribution
default); `-e 0` disables auditing until a later `-e 1|2`. A rules directory
is read in name order, as `augenrules` concatenates it.

What is deliberately *not* used as evidence:

- A `never` or `exclude` rule **with** filters (`-F exe=/usr/bin/vmtoolsd`,
  `-F dir=/dev/shm/`) drops a slice of events. Whether a detection's events
  fall in that slice depends on content this pass does not compare, so it
  changes no verdict. It is listed as unmodeled in the report.
- A `never` rule scoped to one ABI (`-F arch=b64`) is treated as filtered,
  because the other ABI's events still get through.
- `filesystem` and `io_uring` lists, and lines the parser does not understand,
  which are reported as warnings.

Rules whose log source an auditd config does not describe are `NOT-ANALYZED`,
including Linux `process_creation`. In practice a SIEM often maps auditd
execve records onto it, but the config file cannot say whether one does, or
whether another sensor supplies it.

## Where it lives

The analysis is `opseclint_core::feasibility`: a rule loader that keeps every
rule with its full `logsource` (the technique index sets aside rules with no
ATT&CK tag, which would make the count wrong), the auditd model, and the
engine. Rendering is `opseclint --feasibility`. It started as a mode of the
existing binary rather than a new tool, so it shares the render layer and
release pipeline. It splits out only if people reach for it on its own.

## Testing

- Unit tests for each mechanism: branches, `not` over a dead filter, keys,
  ordering and `-A`, `never,task`, `-e`, excludes, user-space types, keyword
  searches, `-D`.
- A monotonicity property: adding an `always` rule never turns a non-dead
  rule dead.
- CI runs the mode against the pinned SigmaHQ ruleset with two fixture configs
  (`tests/fixtures/feasibility/`): no rules must leave some dead and none live,
  and an execve rule must bring some to life.

## Next

1. A per-category declaration of how process creation is collected, so Linux
   `process_creation` rules can be analyzed through an auditd → Sigma field
   mapping.
2. Record-level field carriage: `a1` exists only on `EXECVE` and `SYSCALL`, so
   a rule keyed on it with no `type` could be narrowed, and today reads
   `UNKNOWN` on a config with no rules.
3. An index field dump as a sensor-agnostic input. It never yields `DEAD`:
   search-time extraction and dynamic mappings mean a field can exist without
   appearing in a mapping.
4. Sysmon: Event ID to Sigma category, include/exclude, `RuleGroup`, and
   `onmatch`. Then ESF.
5. An MCP tool over the same API.
