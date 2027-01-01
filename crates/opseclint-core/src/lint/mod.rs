//! Static analysis of Sigma rules, by what their logic can match.
//!
//! Existing Sigma linters (`sigma check` and its SigmaHQ validators among
//! them) check a rule's metadata, syntax and field names one rule at a time.
//! This module works on the condition itself, and across the ruleset: a rule
//! whose own filter excludes everything it selects, a filter that can never
//! exclude anything, a rule another rule already covers. Run both.
//!
//! Every finding about logic is a proof over the rule's patterns, so silence
//! is not a clean bill of health: a regex, a CIDR or a modifier the evaluator
//! does not model is never compared with anything but itself, and rules that
//! could not be analyzed are counted in [`Summary::not_analyzed`]. See
//! `docs/design/lint.md`.

mod logic;
mod pattern;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_norway::Value;

use crate::feasibility::LogSource;
use crate::sigma_eval::{self, DetectionRule};
use logic::{Lit, Term};

/// What a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Check {
    /// No way the rule can fire is satisfiable.
    NeverFires,
    /// One way the rule can fire is unsatisfiable; others are not.
    DeadBranch,
    /// An exclusion needs a field the log source never carries, so it never
    /// excludes anything.
    InertFilter,
    /// One way the rule can fire requires next to nothing of the record.
    Broad,
    /// Another rule for the same log source matches exactly the same records.
    Duplicate,
    /// Another rule for the same log source, at the same level or higher,
    /// matches everything this one does.
    Covered,
    /// Sigma v1 syntax the current specification dropped: a `| count()`
    /// aggregation in the condition, or `timeframe`.
    OldSyntax,
    /// A modifier the Sigma specification does not define.
    UnknownModifier,
    /// A detection rule with no ATT&CK technique tag.
    NoTechnique,
    /// A tag naming an ATT&CK technique id that has been revoked.
    RevokedTechnique,
}

impl Check {
    /// Every check, in report order.
    pub const ALL: [Check; 10] = [
        Check::NeverFires,
        Check::UnknownModifier,
        Check::DeadBranch,
        Check::InertFilter,
        Check::Broad,
        Check::Duplicate,
        Check::OldSyntax,
        Check::RevokedTechnique,
        Check::NoTechnique,
        Check::Covered,
    ];

    /// The name used in reports and to skip the check.
    pub fn name(self) -> &'static str {
        match self {
            Check::NeverFires => "never-fires",
            Check::DeadBranch => "dead-branch",
            Check::InertFilter => "inert-filter",
            Check::Broad => "broad",
            Check::Duplicate => "duplicate",
            Check::Covered => "covered",
            Check::OldSyntax => "old-syntax",
            Check::UnknownModifier => "unknown-modifier",
            Check::NoTechnique => "no-technique",
            Check::RevokedTechnique => "revoked-technique",
        }
    }

    /// The check called `name`, if there is one.
    pub fn parse(name: &str) -> Option<Check> {
        Check::ALL.into_iter().find(|c| c.name() == name)
    }

    /// How much the finding matters.
    pub fn severity(self) -> Severity {
        match self {
            Check::NeverFires | Check::UnknownModifier => Severity::Error,
            Check::NoTechnique | Check::Covered => Severity::Info,
            _ => Severity::Warning,
        }
    }
}

/// How much a finding matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// The rule does not work as a detection.
    Error,
    /// Part of the rule does not do what it says.
    Warning,
    /// Worth knowing; may well be intended.
    Info,
}

/// One thing found in one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Which check.
    pub check: Check,
    /// That check's severity.
    pub severity: Severity,
    /// The rule's `id:`, empty when it has none.
    pub id: String,
    /// The rule's `title:`.
    pub title: String,
    /// The rule's file, relative to the directory loaded.
    pub path: String,
    /// What is wrong, in one sentence.
    pub message: String,
    /// For [`Check::Duplicate`] and [`Check::Covered`]: the other rule's file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other: Option<String>,
}

/// Totals for a run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Detection rules linted.
    pub rules: usize,
    /// Findings of [`Severity::Error`].
    pub errors: usize,
    /// Findings of [`Severity::Warning`].
    pub warnings: usize,
    /// Findings of [`Severity::Info`].
    pub info: usize,
    /// Rules whose logic could not be analyzed: the detection did not parse,
    /// or expands to too many alternatives. Their tags and syntax still were.
    pub not_analyzed: usize,
    /// Rules whose log source has no field list here, so that field
    /// availability was not checked.
    pub fields_unchecked: usize,
    /// Rules a broader rule covers at a *lower* level: ordinary layering of a
    /// specific rule over a generic one, counted rather than reported.
    pub layered: usize,
    /// Rules on a high-volume log source that select everything and then
    /// exclude what is normal. A legitimate way to hunt for anomalies, and
    /// only as good as the exclusions, which this cannot judge.
    pub exclusion_only: usize,
    /// YAML documents that did not parse or held no rule.
    pub unreadable: usize,
    /// Findings per check name.
    pub by_check: BTreeMap<&'static str, usize>,
}

/// A lint run over a ruleset.
#[derive(Debug, Clone, Serialize)]
pub struct Run {
    /// Report format marker.
    pub format: &'static str,
    /// Totals.
    pub summary: Summary,
    /// Findings, by severity, check, then path.
    pub findings: Vec<Finding>,
    /// Files of the rules counted in [`Summary::not_analyzed`].
    pub not_analyzed: Vec<String>,
}

/// The current report format.
pub const FORMAT: &str = "opseclint-lint/1";

/// A detection rule as the linter reads it: every product, tags as written.
#[derive(Debug, Clone)]
pub struct Rule {
    id: String,
    title: String,
    level: String,
    path: String,
    logsource: LogSource,
    tags: Vec<String>,
    /// Every modifier used, as written.
    modifiers: BTreeSet<String>,
    old_syntax: Vec<&'static str>,
    detection: Option<DetectionRule>,
}

/// Rules read for linting.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    rules: Vec<Rule>,
    unreadable: usize,
}

impl Rules {
    /// Read every rule in `path`: one file, or a directory, recursively.
    pub fn load(path: &Path) -> std::io::Result<Rules> {
        let mut out = Rules::default();
        if path.is_file() {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            out.add_text(&name, &std::fs::read_to_string(path)?);
            return Ok(out);
        }
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let p = entry?.path();
                if p.is_dir() {
                    stack.push(p);
                } else if matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")) {
                    let rel = p
                        .strip_prefix(path)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    match std::fs::read_to_string(&p) {
                        Ok(text) => out.add_text(&rel, &text),
                        Err(_) => out.unreadable += 1,
                    }
                }
            }
        }
        out.rules
            .sort_by(|a, b| a.path.cmp(&b.path).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Add the rules in `text`, as though read from `path`. Correlation and
    /// filter documents are skipped: neither has detection logic of its own.
    pub fn add_text(&mut self, path: &str, text: &str) {
        for doc in serde_norway::Deserializer::from_str(text) {
            let Ok(doc) = Value::deserialize(doc) else {
                self.unreadable += 1;
                // A broken document leaves the stream with nowhere to resume.
                break;
            };
            if doc.get("correlation").is_some() || doc.get("filter").is_some() {
                continue;
            }
            let Some(detection) = doc.get("detection").and_then(Value::as_mapping) else {
                self.unreadable += 1;
                continue;
            };
            let text = |k: &str| {
                let v = doc.get(k).and_then(Value::as_str);
                v.unwrap_or_default().to_string()
            };
            let source = |k: &str| {
                let v = doc.get("logsource").and_then(|l| l.get(k));
                v.and_then(Value::as_str).unwrap_or_default().to_lowercase()
            };
            let mut modifiers = BTreeSet::new();
            let mut old_syntax = Vec::new();
            for (k, v) in detection {
                match k.as_str() {
                    Some("condition") => {
                        if v.as_str().is_some_and(|c| c.contains('|')) {
                            old_syntax.push("an aggregation in the condition");
                        }
                    }
                    Some("timeframe") => old_syntax.push("`timeframe`"),
                    _ => collect_modifiers(v, &mut modifiers),
                }
            }
            self.rules.push(Rule {
                id: text("id"),
                title: text("title"),
                level: text("level").to_lowercase(),
                path: path.to_string(),
                logsource: LogSource {
                    product: source("product"),
                    category: source("category"),
                    service: source("service"),
                },
                tags: doc
                    .get("tags")
                    .and_then(Value::as_sequence)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
                modifiers,
                old_syntax,
                detection: sigma_eval::parse_rule_value(&doc),
            });
        }
    }

    /// Whether no rule was read.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

fn collect_modifiers(search: &Value, out: &mut BTreeSet<String>) {
    match search {
        Value::Mapping(m) => {
            for key in m.keys().filter_map(Value::as_str) {
                out.extend(key.split('|').skip(1).map(str::to_string));
            }
        }
        Value::Sequence(items) => items.iter().for_each(|i| collect_modifiers(i, out)),
        _ => {}
    }
}

/// The modifiers in Sigma specification 2.1.0, with the `re` flags.
const MODIFIERS: &[&str] = &[
    "all",
    "base64",
    "base64offset",
    "cased",
    "cidr",
    "contains",
    "day",
    "endswith",
    "exists",
    "expand",
    "fieldref",
    "gt",
    "gte",
    "hour",
    "i",
    "lt",
    "lte",
    "m",
    "minute",
    "month",
    "neq",
    "re",
    "s",
    "startswith",
    "utf16",
    "utf16be",
    "utf16le",
    "week",
    "wide",
    "windash",
    "year",
];

/// Log sources with enough volume that a selection asking for nothing is a
/// mistake. Elsewhere the source itself can be the signal: any record of
/// `sysmon_error` is worth seeing.
const HIGH_VOLUME: &[&str] = &[
    "create_stream_hash",
    "dns_query",
    "file_access",
    "file_delete",
    "file_event",
    "file_rename",
    "image_load",
    "network_connection",
    "pipe_created",
    "process_access",
    "process_creation",
    "process_termination",
    "ps_module",
    "ps_script",
    "registry_event",
    "registry_set",
];

/// The fields a log source's records can carry, or `None` when this crate has
/// no list for it.
fn known_fields(ls: &LogSource) -> Option<&'static HashSet<String>> {
    static TABLE: OnceLock<HashMap<String, HashSet<String>>> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let raw: HashMap<String, Value> =
            serde_json::from_str(include_str!("../../data/logsource-fields.json"))
                .expect("embedded field table parses");
        let list = |v: &Value| -> Vec<String> {
            let names = v.as_sequence().into_iter().flatten();
            names
                .filter_map(Value::as_str)
                .map(str::to_lowercase)
                .collect()
        };
        raw.iter()
            .filter_map(|(key, v)| {
                let (product, category) = key.split_once('/')?;
                if category == "_common" {
                    return None;
                }
                let mut fields: HashSet<String> = list(v).into_iter().collect();
                if let Some(common) = raw.get(&format!("{product}/_common")) {
                    fields.extend(list(common));
                }
                Some((key.clone(), fields))
            })
            .collect()
    });
    // A service alongside the category may add fields of its own.
    if !ls.service.is_empty() {
        return None;
    }
    table.get(&format!("{}/{}", ls.product, ls.category))
}

/// Whether a record of this source holds one value per field, which is what
/// makes two disjoint requirements on a field a contradiction. Cloud and
/// application logs carry arrays, and auditd folds several records into one
/// event.
fn single_valued(ls: &LogSource) -> bool {
    matches!(ls.product.as_str(), "windows" | "linux" | "macos") && ls.service != "auditd"
}

fn level_rank(level: &str) -> u8 {
    match level {
        "informational" => 0,
        "low" => 1,
        "high" => 3,
        "critical" => 4,
        _ => 2,
    }
}

/// Why `t` can never match a record of this source.
fn unsatisfiable(t: &Term, ls: &LogSource, fields: Option<&HashSet<String>>) -> Option<String> {
    if let Some(known) = fields
        && let Some(f) = logic::required_fields(t).find(|f| !known.contains(&f.to_lowercase()))
    {
        return Some(format!(
            "it needs `{f}`, which {} never carries",
            ls.label()
        ));
    }
    if let Some(name) = logic::swallowed_by(t) {
        return Some(format!("`{name}` excludes everything it selects"));
    }
    if single_valued(ls)
        && let Some(f) = logic::contradiction(t)
    {
        return Some(if f.eq_ignore_ascii_case("EventID") {
            "it needs two different `EventID`s in one record; matching separate events takes a \
             correlation rule"
                .to_string()
        } else {
            format!("no single value of `{f}` meets all it asks of it")
        });
    }
    None
}

/// Exclusions in `terms` that can never match, with the field each lacks.
fn inert_filters<'t>(terms: &'t [Term], known: &HashSet<String>) -> BTreeSet<(&'t str, &'t str)> {
    let missing =
        |g: &'t Term| logic::required_fields(g).find(|f| !known.contains(&f.to_lowercase()));
    terms
        .iter()
        .flatten()
        .filter_map(|l| match l {
            Lit::Not { name, search } if !search.is_empty() => {
                let lacking: Option<Vec<&str>> = search.iter().map(missing).collect();
                Some((name.as_str(), *lacking?.first()?))
            }
            _ => None,
        })
        .collect()
}

/// Whether `t` selects nearly everything: each thing it requires is met by a
/// pattern that matches anything, or almost.
fn selects_everything(t: &Term) -> bool {
    t.iter().all(|l| match l {
        Lit::Not { .. } => true,
        Lit::Opaque {
            modifiers, values, ..
        } => {
            matches!(modifiers.as_slice(), [m] if m == "exists")
                && matches!(values.as_slice(), [v] if v.eq_ignore_ascii_case("true"))
        }
        Lit::Field { any, .. } | Lit::Text { any } => any
            .iter()
            .any(|p| p.matches_anything() || p.is_one_common_char()),
    })
}

/// A log source's product, category and service.
type SourceKey<'a> = (&'a str, &'a str, &'a str);

/// Lint `rules`, leaving out the checks in `skip`.
pub fn run(rules: &Rules, skip: &[Check]) -> Run {
    let mut summary = Summary {
        rules: rules.rules.len(),
        unreadable: rules.unreadable,
        ..Summary::default()
    };
    let mut findings = Vec::new();
    let mut not_analyzed = Vec::new();
    // Rules to compare with each other, by log source.
    let mut comparable: BTreeMap<SourceKey, Vec<(&Rule, Vec<Term>)>> = BTreeMap::new();

    for r in &rules.rules {
        let mut report = |check, message| findings.push(finding(r, check, message, None));
        lint_document(r, &mut report);

        let fields = known_fields(&r.logsource);
        if fields.is_none() {
            summary.fields_unchecked += 1;
        }
        let Some(terms) = r.detection.as_ref().and_then(logic::terms) else {
            summary.not_analyzed += 1;
            not_analyzed.push(r.path.clone());
            continue;
        };
        let (dead, alive): (Vec<_>, Vec<_>) = terms
            .iter()
            .map(|t| (t, unsatisfiable(t, &r.logsource, fields)))
            .partition(|(_, why)| why.is_some());
        // A selection is only lost when every term it appears in is dead.
        let survivors: BTreeSet<Vec<&Lit>> =
            alive.iter().map(|(t, _)| logic::selection(t)).collect();
        let reasons: BTreeSet<String> = dead
            .into_iter()
            .filter(|(t, _)| !survivors.contains(&logic::selection(t)))
            .filter_map(|(_, why)| why)
            .collect();
        if alive.is_empty() {
            let why = if reasons.is_empty() {
                "the condition contradicts itself or names no selection".to_string()
            } else {
                reasons.into_iter().collect::<Vec<_>>().join("; ")
            };
            report(Check::NeverFires, format!("can never fire: {why}"));
            // Comparing a rule that matches nothing would call it covered by
            // everything.
            continue;
        }
        for why in reasons {
            report(
                Check::DeadBranch,
                format!("one way to fire can never happen: {why}"),
            );
        }
        if let Some(known) = fields {
            for (name, field) in inert_filters(&terms, known) {
                report(
                    Check::InertFilter,
                    format!(
                        "`{name}` never excludes anything: it needs `{field}`, which {} never carries",
                        r.logsource.label()
                    ),
                );
            }
        }
        if HIGH_VOLUME.contains(&r.logsource.category.as_str()) {
            let everything = || alive.iter().filter(|(t, _)| selects_everything(t));
            let excludes = |t: &Term| t.iter().any(|l| matches!(l, Lit::Not { .. }));
            if everything().any(|(t, _)| !excludes(t)) {
                report(
                    Check::Broad,
                    format!(
                        "can fire on nearly any {} record: one way to match asks for nothing specific",
                        r.logsource.label()
                    ),
                );
            } else if everything().next().is_some() {
                summary.exclusion_only += 1;
            }
        }
        let alive = alive.into_iter().map(|(t, _)| t.clone()).collect();
        comparable
            // Not the label, which reads the same for a category and a
            // service of one name.
            .entry((
                r.logsource.product.as_str(),
                r.logsource.category.as_str(),
                r.logsource.service.as_str(),
            ))
            .or_default()
            .push((r, alive));
    }

    for group in comparable.values() {
        compare(group, &mut findings, &mut summary.layered);
    }

    findings.retain(|f| !skip.contains(&f.check));
    let order = |c: Check| Check::ALL.iter().position(|x| *x == c);
    findings.sort_by(|a, b| {
        (a.severity, order(a.check), &a.path, &a.message).cmp(&(
            b.severity,
            order(b.check),
            &b.path,
            &b.message,
        ))
    });
    for f in &findings {
        *summary.by_check.entry(f.check.name()).or_default() += 1;
        match f.severity {
            Severity::Error => summary.errors += 1,
            Severity::Warning => summary.warnings += 1,
            Severity::Info => summary.info += 1,
        }
    }
    Run {
        format: FORMAT,
        summary,
        findings,
        not_analyzed,
    }
}

fn finding(r: &Rule, check: Check, message: String, other: Option<String>) -> Finding {
    Finding {
        check,
        severity: check.severity(),
        id: r.id.clone(),
        title: r.title.clone(),
        path: r.path.clone(),
        message,
        other,
    }
}

/// The checks that read the document rather than its logic.
fn lint_document(r: &Rule, report: &mut dyn FnMut(Check, String)) {
    for what in &r.old_syntax {
        report(
            Check::OldSyntax,
            format!("uses {what}, which Sigma v2 replaced with correlation rules"),
        );
    }
    for m in &r.modifiers {
        if !MODIFIERS.contains(&m.as_str()) {
            report(
                Check::UnknownModifier,
                format!("`|{m}` is not a modifier in the Sigma specification"),
            );
        }
    }
    let mut tagged = false;
    for tag in &r.tags {
        if crate::sigma::technique_from_tag(tag).is_none() {
            continue;
        }
        tagged = true;
        let id = tag.trim_start_matches("attack.").to_uppercase();
        if let Some(new) = crate::attack::replacement(&id) {
            report(
                Check::RevokedTechnique,
                format!("tagged {id}, which ATT&CK revoked in favor of {new}"),
            );
        }
    }
    if !tagged {
        report(
            Check::NoTechnique,
            "has no ATT&CK technique tag, so coverage maps leave it out".to_string(),
        );
    }
}

/// Compare every pair of rules for one log source. A rule is reported once per
/// kind, against the first rule that duplicates it or the broadest-level rule
/// that covers it, rather than once per pair.
fn compare(group: &[(&Rule, Vec<Term>)], findings: &mut Vec<Finding>, layered: &mut usize) {
    let named = |r: &Rule| format!("\"{}\" ({})", r.title, r.level);
    for (i, (r, terms)) in group.iter().enumerate() {
        let mut duplicate: Option<&Rule> = None;
        let mut covering: Option<&Rule> = None;
        for (j, (other, other_terms)) in group.iter().enumerate() {
            if i == j || !logic::covers(other_terms, terms) {
                continue;
            }
            if logic::covers(terms, other_terms) {
                // Each duplicate set is reported against its first rule.
                if j < i && duplicate.is_none() {
                    duplicate = Some(other);
                }
            } else if covering.is_none_or(|c| level_rank(&c.level) < level_rank(&other.level)) {
                covering = Some(other);
            }
        }
        if let Some(o) = duplicate {
            findings.push(finding(
                r,
                Check::Duplicate,
                format!("matches exactly what {} matches", named(o)),
                Some(o.path.clone()),
            ));
        }
        match covering {
            Some(o) if level_rank(&o.level) >= level_rank(&r.level) => findings.push(finding(
                r,
                Check::Covered,
                format!(
                    "everything this matches ({}), {} already matches",
                    r.level,
                    named(o)
                ),
                Some(o.path.clone()),
            )),
            Some(_) => *layered += 1,
            None => {}
        }
    }
}

#[cfg(test)]
mod tests;
