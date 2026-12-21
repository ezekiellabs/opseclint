# Design: Detection feasibility

**Status:** current for auditd (`--audit-rules`, with Linux `process_creation` behind `--process-creation auditd`) and Sysmon (`--sysmon-config`). Drift (`--diff`), an ATT&CK layer (`--navigator`) and an MCP tool (`check_feasibility`) shipped in 1.8.0. ESF not started.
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

Rules whose log source an auditd config does not describe are `NOT-ANALYZED`.

### Linux process creation

SigmaHQ's Linux `process_creation` rules (about 120, the largest Linux
bucket) have no `service:`. A SIEM often feeds them from auditd execve
events, but the config file cannot say whether one does, or whether another
sensor supplies them. So they are assessed only when the caller declares it:
`--process-creation auditd`. Without it they stay `NOT-ANALYZED`, and the
reason names the flag.

Under the declaration, a search needs an execve event, and its fields are read
through a fixed mapping, stated in every report:

| Sigma field | auditd source |
|---|---|
| `Image` | `SYSCALL` `exe` |
| `CommandLine` | `EXECVE` `a0`..`aN` |
| `CurrentDirectory` | `CWD` `cwd` |
| `User` | `SYSCALL` `uid` / `auid` |
| `ProcessId` / `ParentProcessId` | `SYSCALL` `pid` / `ppid` |

- **The event.** Some `always,exit` rule must cover `execve` or `execveat`,
  after `never` rules are applied, or a `-p x` watch must exist. None: `DEAD`,
  cited to the unfiltered `never` rule when one took `execve` away, or to the
  `never,task` rule. Only watches, or only filtered rules: `UNKNOWN`.
- **Content never makes it dead.** A `-p x` watch records executions of one
  path, but the path resolves through symlinks: a watch on `/bin/nc` fires
  for an `Image` of `/usr/bin/nc.openbsd`. Comparing a watch path with a
  rule's `Image`, even by basename, would produce false `DEAD`s.
- **Fields outside the mapping.** `ParentImage`, `ParentCommandLine` and
  `ParentUser` are not in an auditd record; a pipeline adds them by joining
  the parent's exec (Laurel does). Any other field (`LogonId`) has no agreed
  source. A search that needs one is filtered, so the rule reads `UNKNOWN`
  unless another path is live. A clause with no usable pattern (a regex, a
  `null` match) is not held against the search, and a field that only appears
  in a `not filter` does not hold the rule back.

Against the pinned SigmaHQ ruleset, a stock distribution config leaves 122 of
these dead, all for want of an execve rule. Neo23x0's config audits `execve`
unfiltered, which leaves 9 of them `UNKNOWN` for parent or `LogonId` fields
and the rest `LIVE`.

## Sysmon

Windows rules are put to a Sysmon configuration XML (`--sysmon-config`). A
rule's log source category names the Sysmon event that feeds it:
`process_creation` is `ProcessCreate` (1), `file_event` is `FileCreate` (11),
the `registry_*` categories are `RegistryEvent` (12–14) with the `EventType`
each implies, `file_delete` is `FileDelete` (23) or `FileDeleteDetected` (26),
and so on. `service: sysmon` rules are routed by their own `EventID`.
`sysmon_status` and `sysmon_error`, and Event IDs 4, 16 and 255, cannot be
filtered, so they are always live. Other Windows log sources (`ps_script`,
`service: security`, `file_access`, …) are `NOT-ANALYZED`.

The configuration decides which of those events are logged:

- An `onmatch="include"` filter logs only what one of its include rules
  matches; an empty one logs nothing. An `onmatch="exclude"` filter logs
  everything except what one of its rules matches. Exclude wins over include,
  as Sysmon documents. Filters for one event type are merged across rule
  groups.
- `groupRelation="or"` (on a `RuleGroup` or a `Rule`) makes each condition its
  own rule; `"and"` makes them one. Where the relation is not stated, the
  reading is chosen to be safe for each use: include conditions are split
  (which includes more), exclude conditions are kept together (which excludes
  less).
- An event type the configuration does not mention is `UNKNOWN`. Sysmon's
  documentation does not pin down what it does with an unconfigured event
  type, so this pass does not guess.

Unlike auditd, a Sysmon filter is written against event content (`Image`,
`TargetFilename`, `QueryName`), the same fields Sigma rules key on, so this
model compares content, and that is where the roadmap's risk lived. Each
Sysmon condition becomes two sets of lowercase globs:

- an over-approximation (everything it could match), used to show an include
  rule *cannot* match a search: some condition's field is constrained by the
  search to values disjoint from it;
- an under-approximation (only what it certainly matches), used to show an
  exclude rule drops *everything* a search matches, or that an include rule
  keeps all of it: every condition's field is constrained by the search to
  values inside it.

`image` matches a full path or an image name, so `lsass.exe` is over
`{lsass.exe, *\lsass.exe}` and under `{*\lsass.exe}`. `contains all` has an
over-approximation (contains the first) and no under-approximation. Negated
and lexicographic conditions (`is not`, `excludes`, `not begin with`,
`less than`, …) have neither, so they never prove anything; exclude rules that
carry one are reported as unmodeled, like auditd's filtered `never` rules.
Disjointness and containment are only decided for shapes that are easy to get
right (exact, prefix, suffix, contains, and prefix-plus-suffix); anything else
is "may overlap" and "not contained".

That gives, per event type and search:

| Config | Search | Verdict for the search |
|---|---|---|
| exclude rule covers it | any | never (cited to the exclude rule) |
| empty include filter | any | never (cited to the filter) |
| every include rule disjoint from it | any | never (cited to the filter) |
| an include rule (stated relation) covers it | any | yes |
| some include rule may match | | filtered |
| exclude filter only | not covered | yes |
| event type not mentioned | | filtered |

Then the condition is evaluated as for auditd, so `selection and not filter`
with a filter the config excludes stays live.

One assumption is stated in every report rather than modeled: Sysmon is taken
to be the only source of the categories it maps. `process_creation` can also
come from Security 4688 and `registry_*` from 4657, which a Sysmon config does
not describe; a rule dead here may still fire on those.

Against the pinned SigmaHQ ruleset, SwiftOnSecurity's config leaves at least
128 of 1,864 Sysmon-fed rules dead: 100 image-load and 23 process-access rules
because it switches those events off, and five more by content (two registry
rules under its `CreateKey` and `\Control\WMI\Autologger\` exclusions, two
named-pipe rules its include rules cannot match, and "DNS Query Request By
QuickAssist.EXE", whose query name falls under its `.microsoft.com`
exclusion). Neo23x0's config logs image loads and process access, and leaves
at least 9 dead, all by content.

## Where it lives

The analysis is `opseclint_core::feasibility`: a rule loader that keeps every
rule with its full `logsource` (the technique index sets aside rules with no
ATT&CK tag, which would make the count wrong), the auditd model, and the
engine, plus the Sysmon model (`feasibility::sysmon`); both implement
`feasibility::Collection`, which is what the renderer takes. Rendering is
`opseclint --feasibility`. It started as a mode of the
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

## SIEM field lists

`--siem-fields PATH --siem-scope SCOPE` (`opseclint_core::feasibility::siem`)
answers the same question without a sensor config: given the fields a SIEM has
indexed, which rules can never match there?

- **Input.** An Elasticsearch `_mapping` (every `properties` and `runtime`
  object, flattened, multi-fields included) or `_field_caps` response; a Splunk
  `| fieldsummary` export as CSV (the `field` column), `output_mode=json` lines,
  or a `results` document; or one field per line, `#` comments allowed.
- **Scope.** The caller says which rules a list describes
  (`windows/process_creation`, `linux`, `windows/*/security`); one product per
  run, because the ruleset is loaded per product. Rules outside it are
  `NOT-ANALYZED`.
- **Verdict.** Per AND-group, every clause must name a field the list carries,
  unless the clause can match without one (`null`, `''`, `|exists: false`,
  tracked as `absent_ok` from the raw YAML, since `null` inside a value list is
  otherwise dropped by parsing). A missing field makes the group `Never`; the
  same two Kleene passes as auditd and Sysmon decide the rule, so a missing
  field under `not` cannot kill it. Keyword searches need only that some
  record exists. There is no filtered collection here, so nothing is
  `UNKNOWN`.
- **Why `DEAD` is allowed.** The earlier plan was never to yield `DEAD`,
  because search-time extraction and dynamic mapping mean a field can exist
  without appearing in some index-time list. The inputs chosen avoid that: an
  Elastic mapping gains a field when a document carrying it is indexed, runtime
  fields are listed, and `fieldsummary` runs a search, so its fields are
  search-time fields over its window. `DEAD` is therefore stated as "never seen
  in the data the list came from", and the report says so.
- **Names.** Compared case-insensitively, whole or by last dotted segment, and
  through a table of ECS and Splunk CIM names (`ALIASES` in `siem.rs`), plus
  `--siem-field-map`. Aliases only widen matches. The one false `DEAD` left is a
  rename nothing here knows, which is why every reason names the field and the
  names tried.
- **Pinned SigmaHQ, `windows/process_creation`:** a list of only `Image` and
  `CommandLine` leaves 242 of 1,183 dead (173 for `ParentImage`); an
  ECS-mapped Sysmon process index (`tests/fixtures/feasibility/`) leaves none.

## Next

1. ~~A per-category declaration of how process creation is collected, so Linux
   `process_creation` rules can be analyzed through an auditd → Sigma field
   mapping.~~ Done for auditd: `--process-creation auditd`. Other sources
   (Sysmon for Linux, an EDR) are not modeled.
2. Record-level field carriage: `a1` exists only on `EXECVE` and `SYSCALL`, so
   a rule keyed on it with no `type` could be narrowed, and today reads
   `UNKNOWN` on a config with no rules.
3. ~~An index field dump as a sensor-agnostic input.~~ Done:
   `--siem-fields` (see "SIEM field lists" below). This note used to say it
   would never yield `DEAD`; it does, as a claim about the indexed data.
4. ESF, deprioritized: 67 of SigmaHQ's 69 macOS rules are
   `process_creation`, so a subscription list would move little. For Sysmon:
   a way to say Security 4688 / 4657 are also collected, and a merge of
   sysmon-modular's per-technique fragments.
5. ~~An MCP tool over the same API.~~ Done: `check_feasibility` in
   `opseclint-mcp`, taking config and rule text inline.
6. ~~Config drift and a technique view.~~ Done: `--diff BASELINE.json`
   compares against a saved `--json` report (`--ci` fails on newly dead
   rules), and `--navigator` emits an ATT&CK layer scored by the share of
   each technique's checked rules not proven dead.
