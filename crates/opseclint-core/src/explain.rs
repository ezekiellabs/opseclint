//! "Explain this rule": what a single Sigma rule actually keys on, which
//! command shapes satisfy it, and what it hits.
//!
//! A Sigma rule is a small boolean program, and the question a triager asks
//! about one — *why did this fire?* or *what would make this fire?* — is a
//! question about that program's shape, not about any one event. This module
//! answers it three ways:
//!
//! 1. **Trigger shapes.** The rule's `condition` rewritten in disjunctive
//!    normal form over its searches: each [`Shape`] is one way for the rule to
//!    fire (these searches match, those do not). Each shape says which of the
//!    fields it needs a command line can carry and which only a host sensor
//!    can, so "would this fire on that command?" has an honest answer before
//!    anyone asks it.
//! 2. **Known actions it fires on.** Every knowledge-base action's
//!    representative command line, evaluated against the rule. These are the
//!    concrete examples of the shapes above.
//! 3. **False-positive surface.** A known-benign corpus of ordinary admin and
//!    developer command lines — the same corpus the knowledge base is tested
//!    against for false positives — plus any lines the caller supplies,
//!    evaluated against the rule. A firing here is a false positive the rule
//!    author did or did not anticipate; the rule's own `falsepositives:` list
//!    is carried alongside for comparison.
//!
//! Evaluation is the three-valued [`sigma_eval`] evaluator, so the same
//! contract holds: an `Indeterminate` line is not a line the rule spares.
//!
//! ```
//! use opseclint_core::{explain, kb};
//!
//! let yaml = r#"
//! title: Certutil URL Cache
//! id: 66666666-7777-8888-9999-000000000000
//! logsource: { category: process_creation, product: windows }
//! detection:
//!   selection:
//!     Image|endswith: '\certutil.exe'
//!     CommandLine|contains: 'urlcache'
//!   condition: selection
//! "#;
//! let ex = explain::explain(yaml, kb::Platform::WindowsSysmon).unwrap();
//! assert_eq!(ex.shapes.len(), 1);
//! assert!(ex.shapes[0].decidable_from_command_line);
//!
//! let benign = explain::benign_corpus(ex.platform);
//! let run = explain::run_corpus(&ex.rule, benign.iter().map(|l| (String::new(), l.to_string())), ex.platform);
//! assert!(run.fires.is_empty());
//! ```

use serde::Serialize;
use serde_norway::Value;

use crate::kb::Platform;
use crate::model::KnowledgeBase;
use crate::parser;
use crate::sigma_eval::{self, ClauseDesc, DetectionRule, Outcome, SearchDesc};

/// The most shapes [`explain`] enumerates before saying it stopped. A rule
/// like `3 of selection_*` over a dozen selections has hundreds of ways to
/// fire; past this many, a list stops being an explanation.
pub const MAX_SHAPES: usize = 32;

/// Where a field's value would come from when the rule is asked about a
/// command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldSource {
    /// A command line carries it exactly (`CommandLine`, auditd's `a1`…).
    CommandLine,
    /// A command line carries only part of it: `Image` is known to its final
    /// path segment, `a0` and a relative `name` the same way.
    Partial,
    /// Only a host sensor records it (`ParentImage`, `User`, a hash, a
    /// registry value). A rule that needs one cannot be decided from a
    /// command line, which is not the same as not firing.
    Host,
}

impl FieldSource {
    /// A short human label.
    pub fn label(self) -> &'static str {
        match self {
            FieldSource::CommandLine => "from the command line",
            FieldSource::Partial => "partly from the command line",
            FieldSource::Host => "host telemetry only",
        }
    }
}

/// Where `field` would come from for a rule of this shape on `platform`.
fn field_source(field: &str, auditd: bool) -> FieldSource {
    if auditd {
        match field {
            "type" | "comm" | "CommandLine" => FieldSource::CommandLine,
            "a0" | "name" => FieldSource::Partial,
            f if f
                .strip_prefix('a')
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())) =>
            {
                FieldSource::CommandLine
            }
            _ => FieldSource::Host,
        }
    } else {
        match field {
            "CommandLine" => FieldSource::CommandLine,
            // `OriginalFileName` is synthesized from the program name, which is
            // an approximation of the PE header's value, not a reading of it.
            "Image" | "OriginalFileName" => FieldSource::Partial,
            _ => FieldSource::Host,
        }
    }
}

/// Whether a clause on a partially-known field (`Image`, `a0`, `name`) asks
/// only about the part a command line carries: its final path segment, or —
/// for auditd's `name` — an absolute path given as an operand.
fn final_segment_suffices(d: &ClauseDesc) -> bool {
    if d.null || d.values.is_empty() {
        return false;
    }
    let has = |m: &str| d.modifiers.iter().any(|x| x == m);
    let comparison = ["contains", "startswith", "endswith", "re", "cidr"]
        .iter()
        .find(|m| has(m))
        .copied();
    let sep = |c: char| c == '/' || c == '\\';
    d.values.iter().all(|v| match comparison {
        // `\certutil.exe`: one leading separator, then the basename.
        Some("endswith") => !v.trim_start_matches(sep).contains(sep),
        None if d.field == "name" => v.starts_with('/') && !v.contains('*'),
        None => !v.contains(sep),
        _ => false,
    })
}

/// One `field|mods: values` clause.
#[derive(Debug, Clone, Serialize)]
pub struct Clause {
    /// The field name as written. Empty for a keyword search.
    pub field: String,
    /// Modifier tokens after the field, in order (`contains`, `all`, …).
    pub modifiers: Vec<String>,
    /// The authored values. Empty for a `null` (field-absent) clause.
    pub values: Vec<String>,
    /// Every value must match, rather than any one.
    pub all: bool,
    /// The clause asserts the field is absent.
    pub null: bool,
    /// Whether opseclint's evaluator can decide the clause: false for a
    /// modifier it does not implement or a pattern it cannot compile.
    pub evaluable: bool,
    /// Where the field's value would come from for a command line.
    pub source: FieldSource,
}

impl Clause {
    fn from_desc(d: ClauseDesc, auditd: bool) -> Self {
        let mut source = field_source(&d.field, auditd);
        if source == FieldSource::Partial && !final_segment_suffices(&d) {
            // The rule asks about the part of the value a command line does
            // not carry: a directory, a prefix, a renamed binary's real path.
            source = FieldSource::Host;
        }
        Clause {
            field: d.field,
            modifiers: d.modifiers,
            values: d.values,
            all: d.all,
            null: d.null,
            evaluable: d.evaluable,
            source,
        }
    }

    /// The clause as a sentence fragment: `Image ends with \certutil.exe`.
    pub fn describe(&self) -> String {
        if self.null {
            return format!("{} is absent", self.field);
        }
        let verb = if self.modifiers.iter().any(|m| m == "contains") {
            "contains"
        } else if self.modifiers.iter().any(|m| m == "startswith") {
            "starts with"
        } else if self.modifiers.iter().any(|m| m == "endswith") {
            "ends with"
        } else if self.modifiers.iter().any(|m| m == "re") {
            "matches regex"
        } else if self.modifiers.iter().any(|m| m == "cidr") {
            "is in"
        } else {
            "is"
        };
        let extra: Vec<&str> = self
            .modifiers
            .iter()
            .map(String::as_str)
            .filter(|m| {
                !matches!(
                    *m,
                    "contains" | "startswith" | "endswith" | "re" | "cidr" | "all" | "i"
                )
            })
            .collect();
        let quantifier = match (self.values.len(), self.all) {
            (0 | 1, _) => "",
            (_, true) => "all of ",
            (_, false) => "any of ",
        };
        let values = self
            .values
            .iter()
            .map(|v| format!("'{v}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut out = format!("{} {verb} {quantifier}{values}", self.field);
        if !extra.is_empty() {
            out.push_str(&format!(" ({})", extra.join(", ")));
        }
        out
    }
}

/// One named search in the rule's `detection:` block.
#[derive(Debug, Clone, Serialize)]
pub struct Search {
    /// The search's name (`selection_img`, `filter_main`, …).
    pub name: String,
    /// For a field search: OR across the outer list, AND within each inner
    /// list. Empty for a keyword search.
    pub groups: Vec<Vec<Clause>>,
    /// For a keyword search: the terms, matched against the whole record.
    pub keywords: Vec<String>,
    /// For a keyword search: every term must appear (`|all`), not any one.
    pub keywords_all: bool,
}

impl Search {
    fn clauses(&self) -> impl Iterator<Item = &Clause> {
        self.groups.iter().flatten()
    }
}

/// One way the rule can fire.
#[derive(Debug, Clone, Serialize)]
pub struct Shape {
    /// Searches that must match.
    pub requires: Vec<String>,
    /// Searches that must not match.
    pub excludes: Vec<String>,
    /// Fields the required searches read that only a host sensor records.
    /// Non-empty means a command line alone cannot settle this shape.
    pub host_fields: Vec<String>,
    /// Fields the excluding searches read that only a host sensor records.
    /// A command line still settles such a filter when its command-line part
    /// already fails to match; when that part matches, the filter is
    /// undecided.
    pub filter_host_fields: Vec<String>,
    /// Modifiers in this shape's clauses the evaluator does not implement.
    pub unevaluable_modifiers: Vec<String>,
    /// Whether every clause this shape reads can be decided from a command
    /// line: no host-only field, no unimplemented modifier, no `null` match.
    pub decidable_from_command_line: bool,
    /// A command line built from this shape's required values that the
    /// evaluator confirms fires the rule. `None` when no such line could be
    /// built — the shape needs host telemetry, a regex, or values that do not
    /// compose into one command — which says nothing about whether the shape
    /// is reachable in practice.
    pub example: Option<String>,
}

/// A Sigma rule, explained.
#[derive(Debug, Clone, Serialize)]
pub struct Explanation {
    /// The rule's `id`.
    pub id: String,
    /// The rule's `title`.
    pub title: String,
    /// `level`, if the rule states one.
    pub level: Option<String>,
    /// `status`, if the rule states one.
    pub status: Option<String>,
    /// `description`, if the rule states one.
    pub description: Option<String>,
    /// `logsource.product`.
    pub product: Option<String>,
    /// `logsource.category`.
    pub category: Option<String>,
    /// `logsource.service`.
    pub service: Option<String>,
    /// The platform the rule was evaluated under: the rule's
    /// `logsource.product` when it names one, otherwise the caller's.
    #[serde(serialize_with = "ser_platform")]
    pub platform: Platform,
    /// `tags`, as written (`attack.t1105`, …).
    pub tags: Vec<String>,
    /// The rule author's own `falsepositives:` list.
    pub falsepositives: Vec<String>,
    /// The `condition` exactly as written.
    pub condition: String,
    /// Whether the rule is written against auditd records rather than a
    /// process-creation event.
    pub auditd_records: bool,
    /// Each search, by name.
    pub searches: Vec<Search>,
    /// The ways the rule can fire. At most [`MAX_SHAPES`].
    pub shapes: Vec<Shape>,
    /// More shapes exist than were listed.
    pub shapes_truncated: bool,
    /// Names the condition uses that no search defines. Such a name never
    /// matches, and is usually a typo in the rule.
    pub undefined_searches: Vec<String>,
    /// The parsed rule, for [`run_corpus`] and [`known_actions`].
    #[serde(skip)]
    pub rule: DetectionRule,
}

fn ser_platform<S: serde::Serializer>(p: &Platform, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(match p {
        Platform::LinuxAuditd => "linux-auditd",
        Platform::WindowsSysmon => "windows-sysmon",
        Platform::MacosEs => "macos-es",
    })
}

/// Why a rule could not be explained.
#[derive(Debug)]
pub enum ExplainError {
    /// The text is not YAML.
    Yaml(String),
    /// The YAML has no usable `detection:` block and `condition:`.
    NoDetection,
}

impl std::fmt::Display for ExplainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExplainError::Yaml(e) => write!(f, "not valid YAML: {e}"),
            ExplainError::NoDetection => {
                f.write_str("no Sigma detection: expected a `detection:` block with a `condition:`")
            }
        }
    }
}

impl std::error::Error for ExplainError {}

fn str_at(doc: &Value, path: &[&str]) -> Option<String> {
    let mut v = doc;
    for k in path {
        v = v.get(*k)?;
    }
    v.as_str().map(str::to_string)
}

fn str_list(doc: &Value, key: &str) -> Vec<String> {
    match doc.get(key) {
        Some(Value::Sequence(seq)) => seq
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn platform_for(product: Option<&str>, fallback: Platform) -> Platform {
    match product.map(str::to_ascii_lowercase).as_deref() {
        Some("windows") => Platform::WindowsSysmon,
        Some("linux") => Platform::LinuxAuditd,
        Some("macos") => Platform::MacosEs,
        _ => fallback,
    }
}

/// Explain one Sigma rule (the YAML text of a single rule document).
///
/// `platform` is used only when the rule's `logsource.product` does not name
/// one of opseclint's three platforms.
pub fn explain(yaml: &str, platform: Platform) -> Result<Explanation, ExplainError> {
    let doc: Value = serde_norway::from_str(yaml).map_err(|e| ExplainError::Yaml(e.to_string()))?;
    let rule = sigma_eval::parse_rule_value(&doc).ok_or(ExplainError::NoDetection)?;

    let product = str_at(&doc, &["logsource", "product"]);
    let platform = platform_for(product.as_deref(), platform);
    let auditd = platform == Platform::LinuxAuditd && rule.is_auditd_shaped();

    let searches: Vec<Search> = rule
        .search_descs()
        .into_iter()
        .map(|(name, d)| match d {
            SearchDesc::Groups(groups) => Search {
                name,
                groups: groups
                    .into_iter()
                    .map(|g| {
                        g.into_iter()
                            .map(|c| Clause::from_desc(c, auditd))
                            .collect()
                    })
                    .collect(),
                keywords: Vec::new(),
                keywords_all: false,
            },
            SearchDesc::Keywords { values, all } => Search {
                name,
                groups: Vec::new(),
                keywords: values,
                keywords_all: all,
            },
        })
        .collect();

    let (conjs, shapes_truncated) = rule.condition_dnf(MAX_SHAPES);
    let mut undefined: Vec<String> = Vec::new();
    let shapes = conjs
        .into_iter()
        .map(|c| {
            let mut requires = Vec::new();
            let mut excludes = Vec::new();
            let mut host = Vec::new();
            let mut filter_host = Vec::new();
            let mut mods = Vec::new();
            let mut has_null = false;
            for (name, positive) in c {
                match searches.iter().find(|s| s.name == name) {
                    Some(s) => {
                        for cl in s.clauses() {
                            let into = if positive {
                                &mut host
                            } else {
                                &mut filter_host
                            };
                            if cl.source == FieldSource::Host && !into.contains(&cl.field) {
                                into.push(cl.field.clone());
                            }
                            if !cl.evaluable {
                                if cl.null {
                                    has_null = true;
                                }
                                for m in &cl.modifiers {
                                    if !mods.contains(m) {
                                        mods.push(m.clone());
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        if !undefined.contains(&name) {
                            undefined.push(name.clone());
                        }
                    }
                }
                if positive {
                    requires.push(name);
                } else {
                    excludes.push(name);
                }
            }
            host.sort();
            filter_host.sort();
            mods.sort();
            let decidable =
                host.is_empty() && filter_host.is_empty() && mods.is_empty() && !has_null;
            let example = example_for(&rule, &searches, &requires, platform);
            Shape {
                requires,
                excludes,
                host_fields: host,
                filter_host_fields: filter_host,
                unevaluable_modifiers: mods,
                decidable_from_command_line: decidable,
                example,
            }
        })
        .collect();
    undefined.sort();

    Ok(Explanation {
        id: rule.id.clone(),
        title: rule.title.clone(),
        level: str_at(&doc, &["level"]),
        status: str_at(&doc, &["status"]),
        description: str_at(&doc, &["description"]).map(|d| d.trim().to_string()),
        product,
        category: str_at(&doc, &["logsource", "category"]),
        service: str_at(&doc, &["logsource", "service"]),
        platform,
        tags: str_list(&doc, "tags"),
        falsepositives: str_list(&doc, "falsepositives"),
        condition: str_at(&doc, &["detection", "condition"]).unwrap_or_default(),
        auditd_records: auditd,
        searches,
        shapes,
        shapes_truncated,
        undefined_searches: undefined,
        rule,
    })
}

/// The parts of a command line a set of clauses asks for.
#[derive(Default, Clone)]
struct Parts {
    program: Option<String>,
    prefix: Option<String>,
    middle: Vec<String>,
    suffix: Option<String>,
    /// auditd `aN` arguments by position.
    argv: Vec<(usize, String)>,
}

/// A glob value with its wildcards filled in: `*` by nothing, `?` by `x`.
fn fill(v: &str) -> String {
    v.replace('*', "").replace('?', "x")
}

/// Fold one clause into `parts`, or `false` when it cannot be expressed in a
/// command line.
fn absorb(c: &Clause, parts: &mut Parts) -> bool {
    if !c.evaluable || c.null || c.source == FieldSource::Host || c.values.is_empty() {
        return false;
    }
    if c.modifiers
        .iter()
        .any(|m| matches!(m.as_str(), "re" | "cidr"))
    {
        return false;
    }
    let op = |m: &str| c.modifiers.iter().any(|x| x == m);
    // `|all` needs every value; otherwise the first one is enough.
    let values: Vec<String> = if c.all {
        c.values.iter().map(|v| fill(v)).collect()
    } else {
        vec![fill(&c.values[0])]
    };
    match c.field.as_str() {
        "Image" | "OriginalFileName" | "a0" | "comm" | "exe" => {
            let v = &values[0];
            let base = v.rsplit(['\\', '/']).next().unwrap_or(v).to_string();
            if base.is_empty() {
                return false;
            }
            if parts.program.is_none() {
                parts.program = Some(base);
            }
            true
        }
        "CommandLine" | "" => {
            if op("startswith") {
                parts.prefix = Some(values[0].clone());
            } else if op("endswith") {
                parts.suffix = Some(values[0].clone());
            } else if op("contains") || c.field.is_empty() {
                parts.middle.extend(values);
            } else {
                // An exact (glob) CommandLine is the whole line.
                parts.prefix = Some(values[0].clone());
            }
            true
        }
        "type" => true,
        "name" if !op("contains") && !op("startswith") && !op("endswith") => {
            parts.middle.push(values[0].clone());
            true
        }
        // An argument that must contain, start or end with a value can be
        // exactly that value.
        f => match f.strip_prefix('a').and_then(|n| n.parse::<usize>().ok()) {
            Some(n) => {
                parts.argv.push((n, values[0].clone()));
                true
            }
            None => false,
        },
    }
}

fn compose(parts: &Parts) -> Vec<String> {
    let mut lines = Vec::new();
    let tail = {
        let mut t: Vec<String> = Vec::new();
        let mut argv = parts.argv.clone();
        argv.sort();
        t.extend(argv.into_iter().map(|(_, v)| v));
        t.extend(parts.middle.iter().cloned());
        if let Some(s) = &parts.suffix {
            t.push(s.clone());
        }
        t.join(" ")
    };
    let join = |head: &str| {
        if tail.is_empty() {
            head.to_string()
        } else {
            format!("{head} {tail}")
        }
    };
    if let Some(prefix) = &parts.prefix {
        lines.push(join(prefix));
    }
    match &parts.program {
        Some(p) => {
            lines.push(join(p));
            // The rule may name `certutil.exe` where a command line says
            // `certutil`, or the reverse; try both.
            if let Some(stem) = p.strip_suffix(".exe").or_else(|| p.strip_suffix(".EXE")) {
                lines.push(join(stem));
            } else {
                lines.push(join(&format!("{p}.exe")));
            }
        }
        None if !tail.is_empty() && parts.prefix.is_none() => lines.push(tail.clone()),
        None => {}
    }
    lines
}

/// Build a command line satisfying the required searches of one shape and
/// keep it only if the evaluator agrees it fires.
fn example_for(
    rule: &DetectionRule,
    searches: &[Search],
    requires: &[String],
    platform: Platform,
) -> Option<String> {
    // One clause group per required search: the first that composes.
    let mut choices: Vec<Vec<Parts>> = Vec::new();
    for name in requires {
        let s = searches.iter().find(|s| &s.name == name)?;
        let mut opts = Vec::new();
        if !s.keywords.is_empty() {
            let words = if s.keywords_all {
                s.keywords.clone()
            } else {
                vec![s.keywords[0].clone()]
            };
            opts.push(Parts {
                middle: words.iter().map(|w| fill(w)).collect(),
                ..Parts::default()
            });
        }
        for g in &s.groups {
            let mut p = Parts::default();
            if g.iter().all(|c| absorb(c, &mut p)) {
                opts.push(p);
            }
        }
        if opts.is_empty() {
            return None;
        }
        choices.push(opts);
    }
    let shell = match platform {
        Platform::WindowsSysmon => "cmd.exe",
        _ => "sh",
    };
    // Try the first few combinations of alternatives.
    let mut tried = 0;
    let mut idx = vec![0usize; choices.len()];
    loop {
        let mut merged = Parts::default();
        for (i, opts) in choices.iter().enumerate() {
            let p = &opts[idx[i]];
            if merged.program.is_none() {
                merged.program.clone_from(&p.program);
            }
            if merged.prefix.is_none() {
                merged.prefix.clone_from(&p.prefix);
            }
            if merged.suffix.is_none() {
                merged.suffix.clone_from(&p.suffix);
            }
            merged.middle.extend(p.middle.iter().cloned());
            merged.argv.extend(p.argv.iter().cloned());
        }
        for raw in compose(&merged) {
            // Values like `'urlcache '` carry their own spacing; a tidy line
            // is tried first, the literal one if tidying broke the match.
            let tidy = raw.split_whitespace().collect::<Vec<_>>().join(" ");
            let mut candidates = vec![tidy.clone()];
            if raw != tidy {
                // A value's trailing space survives only if something follows
                // it, and a leading one only if something precedes it.
                candidates.push(format!("{} x", raw.trim_start()));
                candidates.push(format!("{shell} {raw} x"));
            }
            if merged.program.is_none() && merged.prefix.is_none() {
                candidates.push(format!("{shell} {tidy}"));
            }
            for line in candidates {
                for cmd in parser::parse_line(&line) {
                    if sigma_eval::evaluate(rule, &cmd, platform).outcome == Outcome::Fires {
                        return Some(line);
                    }
                }
            }
        }
        tried += 1;
        if tried >= 64 {
            return None;
        }
        // next combination, odometer-style
        let mut i = 0;
        loop {
            if i == idx.len() {
                return None;
            }
            idx[i] += 1;
            if idx[i] < choices[i].len() {
                break;
            }
            idx[i] = 0;
            i += 1;
        }
    }
}

/// One corpus line the rule fires on.
#[derive(Debug, Clone, Serialize)]
pub struct CorpusHit {
    /// Where the line came from: a knowledge-base entry id, `benign`, or a
    /// caller-supplied label such as `file:line`.
    pub source: String,
    /// The command line.
    pub line: String,
}

/// The outcome of evaluating a rule against a corpus of command lines.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CorpusRun {
    /// Commands evaluated. A line holding a pipeline counts each command.
    pub evaluated: usize,
    /// Lines the rule fires on.
    pub fires: Vec<CorpusHit>,
    /// Commands the rule definitely does not fire on.
    pub no_fire: usize,
    /// Commands the rule could not be decided on from a command line. Not
    /// spared: undecided.
    pub indeterminate: usize,
    /// Host-only fields that left commands undecided, across the corpus.
    pub missing_fields: Vec<String>,
}

/// Evaluate `rule` against each `(source, line)`. Blank and `#` lines are
/// skipped. A line fires when any command parsed from it fires.
pub fn run_corpus<I>(rule: &DetectionRule, lines: I, platform: Platform) -> CorpusRun
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut run = CorpusRun::default();
    for (source, line) in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fired = false;
        for cmd in parser::parse_line(trimmed) {
            run.evaluated += 1;
            let v = sigma_eval::evaluate(rule, &cmd, platform);
            match v.outcome {
                Outcome::Fires => fired = true,
                Outcome::NoFire => run.no_fire += 1,
                Outcome::Indeterminate => {
                    run.indeterminate += 1;
                    for f in v.missing_fields {
                        if !run.missing_fields.contains(&f) {
                            run.missing_fields.push(f);
                        }
                    }
                }
            }
        }
        if fired {
            run.fires.push(CorpusHit {
                source,
                line: trimmed.to_string(),
            });
        }
    }
    run.missing_fields.sort();
    run
}

/// Evaluate `rule` against every knowledge-base action's representative
/// command line. The hits are concrete attacker commands the rule catches.
pub fn known_actions(rule: &DetectionRule, kb: &KnowledgeBase, platform: Platform) -> CorpusRun {
    run_corpus(
        rule,
        kb.entries
            .iter()
            .filter_map(|e| e.representative_line().map(|l| (e.id.clone(), l))),
        platform,
    )
}

/// Ordinary, security-irrelevant Linux command lines.
const BENIGN_LINUX: &[&str] = &[
    "ls -la /home/user",
    "cd /var/log",             // reads and navigation under /var/log must not
    "tail -f /var/log/syslog", // be read as anti-forensic log clearing
    "ls /var/log/nginx",
    "cat /var/log/app.log",
    "cd /var/log && rm -rf target/debug", // rm not targeting /var/log, even
    "cd /var/log && ls -la",              // when the line also mentions it
    "pwd",
    "echo build complete",
    "cat README.md",
    "mkdir -p build/output",
    "cp config.example config.local",
    "mv old.txt new.txt",
    "rm -rf target/debug",
    "grep -rn TODO src/",
    "sed -i s/foo/bar/g file.txt",
    "git status",
    "git commit -m fix",
    "git push origin main",
    "cargo build --release",
    "cargo test --all",
    "npm install",
    "make -j4",
    "head -n 20 file.log",
    "df -h",
    "docker build -t app .",
    "systemctl status nginx",
    "systemctl restart nginx",
    "journalctl -u nginx --since today",
    "python3 -m venv .venv",
    "pip install -r requirements.txt",
    "go build ./...",
    "go test ./...",
    "vim notes.txt",
    "less CHANGELOG.md",
    "chmod 644 index.html",
    "rsync -av src/ backup/src/",
    "docker compose up -d",
    "npm run build",
    "diff -u a.txt b.txt",
    "sort -u names.txt",
    "wc -l src/main.rs",
    "touch .env.example",
];

/// Ordinary, security-irrelevant Windows command lines.
const BENIGN_WINDOWS: &[&str] = &[
    "dir C:\\Users",
    "type readme.txt",
    "copy a.txt b.txt",
    "del old.log",
    "mkdir builds",
    "Get-ChildItem -Path .",
    "Get-Content log.txt",
    "Write-Output done",
    "git status",
    "cargo build",
    "Get-Process",
    "Set-Location C:\\src",
    "Copy-Item a b",
    "New-Item -ItemType Directory build",
    "Remove-Item -Recurse target",
    "notepad.exe readme.txt",
    "dotnet build",
    "dotnet test",
    "npm run build",
    "Test-Path C:\\src",
    "Select-String -Pattern TODO -Path *.cs",
    "robocopy src dst /E",
    "code .",
    "py -m pip install requests",
];

/// Ordinary, security-irrelevant macOS command lines.
const BENIGN_MACOS: &[&str] = &[
    "ls -la /Users",
    "cd /Applications",
    "pwd",
    "cat ~/notes.txt",
    "open .",
    "mkdir -p ~/dev/project",
    "cp a.txt b.txt",
    "git status",
    "brew list",
    "defaults read com.apple.dock",
    "diskutil list",
    "softwareupdate --list",
    "brew update",
    "swift build",
    "xcodebuild -scheme App build",
    "npm run build",
    "python3 -m venv .venv",
    "make -j8",
];

/// The known-benign corpus for `platform`: ordinary admin and developer
/// command lines that the knowledge base is tested to produce no finding on.
///
/// It is deliberately small and deliberately ordinary. It is a smoke test for
/// a rule's false-positive surface, not a model of any real environment —
/// the caller's own command history is the corpus that matters, and
/// [`run_corpus`] takes one.
pub fn benign_corpus(platform: Platform) -> &'static [&'static str] {
    match platform {
        Platform::LinuxAuditd => BENIGN_LINUX,
        Platform::WindowsSysmon => BENIGN_WINDOWS,
        Platform::MacosEs => BENIGN_MACOS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(yaml: &str) -> Explanation {
        explain(yaml, Platform::LinuxAuditd).expect("explains")
    }

    const RUNDLL: &str = r#"
title: Rundll32 JS
id: 0000-rundll
status: test
level: high
description: rundll32 running javascript
logsource: { category: process_creation, product: windows }
tags: [attack.defense-evasion, attack.t1218.011]
falsepositives:
  - Unknown
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|contains|all:
      - 'javascript:'
      - '.RegisterXLL'
  filter_parent:
    ParentImage|endswith: '\explorer.exe'
  condition: all of selection_* and not filter_parent
"#;

    #[test]
    fn reads_metadata_and_takes_the_platform_from_the_rule() {
        let e = ex(RUNDLL);
        assert_eq!(e.title, "Rundll32 JS");
        assert_eq!(e.platform, Platform::WindowsSysmon);
        assert_eq!(e.level.as_deref(), Some("high"));
        assert_eq!(e.category.as_deref(), Some("process_creation"));
        assert_eq!(e.falsepositives, vec!["Unknown"]);
        assert!(e.tags.contains(&"attack.t1218.011".to_string()));
    }

    #[test]
    fn a_negated_filter_on_a_host_field_makes_the_shape_undecidable() {
        let e = ex(RUNDLL);
        assert_eq!(e.shapes.len(), 1);
        let s = &e.shapes[0];
        assert_eq!(s.requires, vec!["selection_cli", "selection_img"]);
        assert_eq!(s.excludes, vec!["filter_parent"]);
        assert!(s.host_fields.is_empty());
        assert_eq!(s.filter_host_fields, vec!["ParentImage"]);
        assert!(!s.decidable_from_command_line);
        // The filter's ParentImage cannot be known, so no example can be
        // confirmed to fire: the evaluator reads it as undecided.
        assert_eq!(s.example, None);
    }

    #[test]
    fn one_of_expands_into_a_shape_per_search() {
        let e = ex(r#"
title: t
id: x
logsource: { product: linux, category: process_creation }
detection:
  sel_a: { CommandLine|contains: 'a' }
  sel_b: { CommandLine|contains: 'b' }
  filter: { CommandLine|contains: 'c' }
  condition: 1 of sel_* and not filter
"#);
        let req: Vec<_> = e.shapes.iter().map(|s| s.requires.clone()).collect();
        assert_eq!(req, vec![vec!["sel_a"], vec!["sel_b"]]);
        assert!(e.shapes.iter().all(|s| s.excludes == vec!["filter"]));
        assert!(e.shapes.iter().all(|s| s.decidable_from_command_line));
    }

    #[test]
    fn de_morgan_turns_a_negated_or_into_two_exclusions() {
        let e = ex(r#"
title: t
id: x
logsource: { product: linux }
detection:
  sel: { CommandLine|contains: 'a' }
  f1: { CommandLine|contains: 'b' }
  f2: { CommandLine|contains: 'c' }
  condition: sel and not (f1 or f2)
"#);
        assert_eq!(e.shapes.len(), 1);
        assert_eq!(e.shapes[0].excludes, vec!["f1", "f2"]);
    }

    #[test]
    fn negated_n_of_needs_enough_searches_false() {
        // not (2 of x*) over three searches: at least two of them false.
        let e = ex(r#"
title: t
id: x
logsource: { product: linux }
detection:
  sel: { CommandLine|contains: 'z' }
  x1: { CommandLine|contains: 'a' }
  x2: { CommandLine|contains: 'b' }
  x3: { CommandLine|contains: 'c' }
  condition: sel and not 2 of x*
"#);
        assert_eq!(e.shapes.len(), 3);
        assert!(e.shapes.iter().all(|s| s.excludes.len() == 2));
    }

    #[test]
    fn a_runaway_condition_is_capped_and_says_so() {
        let mut yaml = String::from("title: t\nid: x\nlogsource: { product: linux }\ndetection:\n");
        for i in 0..12 {
            yaml.push_str(&format!("  s{i:02}: {{ CommandLine|contains: 'v{i}' }}\n"));
        }
        yaml.push_str("  condition: 4 of s*\n");
        let e = ex(&yaml);
        assert_eq!(e.shapes.len(), MAX_SHAPES);
        assert!(e.shapes_truncated);
    }

    #[test]
    fn an_undefined_search_is_reported() {
        let e = ex(r#"
title: t
id: x
logsource: { product: linux }
detection:
  selection: { CommandLine|contains: 'a' }
  condition: selection and not fitler
"#);
        assert_eq!(e.undefined_searches, vec!["fitler"]);
    }

    #[test]
    fn auditd_rules_classify_their_own_fields() {
        let e = ex(r#"
title: t
id: x
logsource: { product: linux, service: auditd }
detection:
  sel:
    type: 'EXECVE'
    a0: 'insmod'
  sel_key:
    key: 'modules'
  condition: sel or sel_key
"#);
        assert!(e.auditd_records);
        let sources: Vec<_> = e.searches[0].groups[0].iter().map(|c| c.source).collect();
        assert_eq!(
            sources,
            vec![FieldSource::CommandLine, FieldSource::Partial]
        );
        assert!(e.shapes[0].decidable_from_command_line);
        assert_eq!(e.shapes[1].host_fields, vec!["key"]);
    }

    #[test]
    fn clauses_read_as_sentences() {
        let e = ex(RUNDLL);
        let cli = e
            .searches
            .iter()
            .find(|s| s.name == "selection_cli")
            .unwrap();
        assert_eq!(
            cli.groups[0][0].describe(),
            "CommandLine contains all of 'javascript:', '.RegisterXLL'"
        );
        let img = e
            .searches
            .iter()
            .find(|s| s.name == "selection_img")
            .unwrap();
        assert_eq!(img.groups.len(), 2, "a list of maps is two alternatives");
        assert_eq!(
            img.groups[0][0].describe(),
            "Image ends with '\\rundll32.exe'"
        );
    }

    #[test]
    fn corpus_runs_report_fires_and_abstentions_apart() {
        let e = ex(r#"
title: t
id: x
logsource: { product: linux, category: process_creation }
detection:
  sel: { CommandLine|contains: 'build' }
  par: { ParentImage|endswith: '/sshd' }
  condition: sel or par
"#);
        let lines = ["make build", "# comment", "", "ls"]
            .iter()
            .map(|l| ("t".to_string(), l.to_string()));
        let run = run_corpus(&e.rule, lines, e.platform);
        assert_eq!(run.evaluated, 2);
        assert_eq!(run.fires.len(), 1);
        assert_eq!(run.fires[0].line, "make build");
        // `ls` does not contain build, but ParentImage is unknown.
        assert_eq!(run.indeterminate, 1);
        assert_eq!(run.missing_fields, vec!["ParentImage"]);
    }

    #[test]
    fn known_actions_find_the_attacks_a_rule_catches() {
        let e = ex(r#"
title: Shadow read
id: x
logsource: { product: linux, category: process_creation }
detection:
  sel: { CommandLine|contains: '/etc/shadow' }
  condition: sel
"#);
        let kb = crate::kb::load(Platform::LinuxAuditd).unwrap();
        let run = known_actions(&e.rule, &kb, e.platform);
        assert!(!run.fires.is_empty(), "the KB models reading /etc/shadow");
    }

    #[test]
    fn rejects_what_is_not_a_rule() {
        assert!(matches!(
            explain("title: x\n", Platform::LinuxAuditd),
            Err(ExplainError::NoDetection)
        ));
        assert!(matches!(
            explain(": : :\n\t-", Platform::LinuxAuditd),
            Err(ExplainError::Yaml(_))
        ));
    }
}
