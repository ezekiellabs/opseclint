//! Detection feasibility: which rules can never fire, given what a host
//! actually collects.
//!
//! opseclint asks *"what would a defender see?"* about a command. This module
//! asks the question one layer down: given a ruleset and a description of the
//! sensor configuration, which rules are dead on arrival because the sensor
//! never produces the records they key on — no matter what an attacker does?
//!
//! The answer is four-valued, and the values are not interchangeable:
//!
//! - [`Verdict::Dead`] — *provably* cannot fire with this collection. Every
//!   path through the rule's condition needs a record the configuration never
//!   produces. Carries the reasons, with the config line where one exists.
//! - [`Verdict::Live`] — some path through the condition needs only records
//!   the configuration produces without filtering. *Can* fire, not *will*.
//! - [`Verdict::Unknown`] — not provably dead, but every path runs through
//!   collection that is filtered (an `auid` filter, a path-scoped watch, a
//!   user-space record type) in a way this analysis cannot resolve.
//! - [`Verdict::NotAnalyzed`] — the question was never put to this
//!   configuration: the rule reads a log source the configuration does not
//!   describe, or its detection could not be parsed.
//!
//! The asymmetry is the design. A false `Dead` tells a defender to ignore a
//! rule that works, so `Dead` is only produced when it can be shown, and every
//! doubtful case lands in `Unknown`. Read the dead count as "at least this
//! many", never "exactly this many". See `docs/design/detection-feasibility.md`.
//!
//! Two collection models, auditd ([`auditd`]) and Sysmon ([`sysmon`]), and a
//! sensor-agnostic one: the fields a SIEM has indexed ([`siem`]). All three
//! implement [`Collection`], which is what a report renders.

pub mod auditd;
pub mod siem;
pub mod sysmon;

use std::collections::BTreeSet;
use std::path::Path;

use serde::Serialize;
use serde_norway::Value;

use crate::sigma_eval::{self, DetectionRule, Ternary};

/// A rule's `logsource:` block, lowercase, empty where a key is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LogSource {
    /// `logsource.product` (`linux`, `windows`, …).
    pub product: String,
    /// `logsource.category` (`process_creation`, `file_event`, …).
    pub category: String,
    /// `logsource.service` (`auditd`, `sysmon`, …).
    pub service: String,
}

impl LogSource {
    /// A short `product/category/service` label, skipping empty parts.
    pub fn label(&self) -> String {
        [&self.product, &self.category, &self.service]
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("/")
    }
}

/// What kind of Sigma document a rule file held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// An ordinary detection rule (`detection:` / `condition:`).
    Detection,
    /// A correlation rule: it aggregates other rules' matches and has no
    /// detection of its own.
    Correlation,
    /// A filter (meta) rule: it modifies other rules rather than matching.
    Filter,
}

/// One Sigma document, loaded for a feasibility check.
///
/// Unlike [`crate::sigma::SigmaIndex`], this keeps every rule — including ones
/// with no ATT&CK tag — because a feasibility count over a ruleset has to be a
/// count over the whole ruleset.
#[derive(Debug, Clone)]
pub struct LoadedRule {
    /// The rule's `id:`.
    pub id: String,
    /// The rule's `title:`.
    pub title: String,
    /// The rule's `level:`, lowercase, `medium` when absent.
    pub level: String,
    /// The file the rule came from, relative to the directory loaded.
    pub path: String,
    /// The rule's log source.
    pub logsource: LogSource,
    /// What kind of document this is.
    pub kind: RuleKind,
    /// The parsed detection logic; `None` for correlation and filter rules and
    /// for a detection the evaluator could not parse.
    pub rule: Option<DetectionRule>,
    /// ATT&CK technique ids from the rule's `attack.tNNNN` tags, revoked ids
    /// mapped to their replacements, in tag order. Empty for an untagged rule.
    pub techniques: Vec<String>,
}

/// Every rule for one product under a directory.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    /// The rules, sorted by path then id so output is stable.
    pub rules: Vec<LoadedRule>,
    /// YAML files read.
    pub files_scanned: usize,
    /// YAML documents that failed to parse or had no `id`/`title`. Counted,
    /// not silently dropped.
    pub unreadable: usize,
}

/// Recursively load every Sigma document under `dir` whose
/// `logsource.product` is `product` (case-insensitive). Rules for other
/// products, and rules with no product, are left out: a Linux feasibility
/// count is a count over Linux rules.
pub fn load_rules(dir: &Path, product: &str) -> std::io::Result<RuleSet> {
    let mut set = RuleSet::default();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path)? {
            let p = entry?.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if !matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("yml") | Some("yaml")
            ) {
                continue;
            }
            set.files_scanned += 1;
            let Ok(content) = std::fs::read_to_string(&p) else {
                set.unreadable += 1;
                continue;
            };
            let rel = p
                .strip_prefix(dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            ingest(&content, &rel, product, &mut set);
        }
    }
    set.sort();
    Ok(set)
}

impl RuleSet {
    /// Add the Sigma documents in `content`, as though read from a file at
    /// `path`, keeping those whose `logsource.product` is `product` — the
    /// in-memory counterpart of [`load_rules`], for callers that hold rule
    /// text rather than a directory. Counts as one file scanned. Returns how
    /// many rules were added; documents for another product are skipped, not
    /// counted as unreadable. Call [`RuleSet::sort`] once done adding.
    pub fn add_text(&mut self, path: &str, content: &str, product: &str) -> usize {
        let before = self.rules.len();
        self.files_scanned += 1;
        ingest(content, path, product, self);
        self.rules.len() - before
    }

    /// Sort rules by path then id, the order [`load_rules`] returns.
    pub fn sort(&mut self) {
        self.rules
            .sort_by(|a, b| a.path.cmp(&b.path).then(a.id.cmp(&b.id)));
    }
}

fn ingest(content: &str, path: &str, product: &str, set: &mut RuleSet) {
    use serde::Deserialize;
    for doc in serde_norway::Deserializer::from_str(content) {
        let Ok(value) = Value::deserialize(doc) else {
            set.unreadable += 1;
            continue;
        };
        let get = |k: &str| {
            value
                .get("logsource")
                .and_then(|ls| ls.get(k))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_lowercase()
        };
        let logsource = LogSource {
            product: get("product"),
            category: get("category"),
            service: get("service"),
        };
        if !logsource.product.eq_ignore_ascii_case(product) {
            continue;
        }
        let (Some(id), Some(title)) = (
            value.get("id").and_then(|v| v.as_str()),
            value.get("title").and_then(|v| v.as_str()),
        ) else {
            set.unreadable += 1;
            continue;
        };
        let kind = if value.get("correlation").is_some() {
            RuleKind::Correlation
        } else if value.get("filter").is_some() && value.get("detection").is_none() {
            RuleKind::Filter
        } else {
            RuleKind::Detection
        };
        let rule = match kind {
            RuleKind::Detection => sigma_eval::parse_rule_value(&value),
            _ => None,
        };
        let mut techniques: Vec<String> = Vec::new();
        for t in value
            .get("tags")
            .and_then(|t| t.as_sequence())
            .into_iter()
            .flatten()
            .filter_map(|t| t.as_str())
            .filter_map(crate::sigma::technique_from_tag)
        {
            if !techniques.contains(&t) {
                techniques.push(t);
            }
        }
        set.rules.push(LoadedRule {
            id: id.to_string(),
            title: title.to_string(),
            level: value
                .get("level")
                .and_then(|l| l.as_str())
                .unwrap_or("medium")
                .to_lowercase(),
            path: path.to_string(),
            logsource,
            kind,
            rule,
            techniques,
        });
    }
}

/// Where in a configuration a reason comes from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Citation {
    /// The config file, as it was given.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
}

impl std::fmt::Display for Citation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.file, self.line)
    }
}

/// Why a rule got its verdict.
///
/// `summary` is phrased so that identical causes read identically across
/// rules — "no audit rule covers syscall `mknod`" — which is what lets a
/// report group rules by cause.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Reason {
    /// One line, groupable.
    pub summary: String,
    /// The config line responsible, when one is (an exclusion, a `never`
    /// rule, a filter). A reason about something *absent* has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cite: Option<Citation>,
}

/// The four-valued result. See the module docs; do not collapse it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Provably cannot fire with this collection.
    Dead,
    /// Can fire on unfiltered collection.
    Live,
    /// Not provably dead; every path runs through filtered collection.
    Unknown,
    /// The rule was not checked against this configuration.
    NotAnalyzed,
}

impl Verdict {
    /// Upper-case label for reports.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Dead => "DEAD",
            Verdict::Live => "LIVE",
            Verdict::Unknown => "UNKNOWN",
            Verdict::NotAnalyzed => "NOT-ANALYZED",
        }
    }
}

/// A rule's verdict together with why.
#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    /// The verdict.
    pub verdict: Verdict,
    /// For `Dead`: what the configuration never produces. For `Unknown`: the
    /// filters that might drop the records. For `NotAnalyzed`: why it was not
    /// checked. Empty for `Live`. Sorted and deduplicated.
    pub reasons: Vec<Reason>,
}

impl Assessment {
    pub(crate) fn not_analyzed(summary: impl Into<String>) -> Self {
        Assessment {
            verdict: Verdict::NotAnalyzed,
            reasons: vec![Reason {
                summary: summary.into(),
                cite: None,
            }],
        }
    }
}

/// What a configuration says about one conjunction of clauses (or one search).
#[derive(Debug, Clone)]
pub(crate) enum Feasible {
    /// No record this configuration produces can satisfy it.
    Never(Vec<Reason>),
    /// A record can satisfy it, but only through filtered collection.
    Filtered(Vec<Reason>),
    /// An unfiltered record can satisfy it.
    Yes,
}

impl Feasible {
    /// OR across alternatives: the best one wins; reasons merge within a tier.
    fn any(items: impl IntoIterator<Item = Feasible>) -> Feasible {
        let mut never = Vec::new();
        let mut filtered: Option<Vec<Reason>> = None;
        for f in items {
            match f {
                Feasible::Yes => return Feasible::Yes,
                Feasible::Filtered(r) => filtered.get_or_insert_with(Vec::new).extend(r),
                Feasible::Never(r) => never.extend(r),
            }
        }
        match filtered {
            Some(r) => Feasible::Filtered(r),
            None => Feasible::Never(never),
        }
    }
}

/// Decide a rule against a collection model, given a function that judges one
/// AND-group of clauses (`None` = a keyword search, which needs only that
/// *some* record exists).
///
/// Two Kleene passes over the condition:
///
/// 1. A search that can never match is `False`; anything else `Unknown`. If
///    the condition is still `False`, every completion of it is false — the
///    rule is dead. Kleene logic is sound here: it can fail to prove a rule
///    dead (`a and not a` stays `Unknown`), but never proves a live one dead.
/// 2. Filtered searches are also treated as `False`. If the condition can
///    still be satisfied, a path through unfiltered collection exists: live.
///
/// What is left is unknown.
pub(crate) fn decide(
    rule: &DetectionRule,
    group: &dyn Fn(Option<&[sigma_eval::ClauseView]>) -> Feasible,
) -> Assessment {
    let per_search: Vec<(String, Feasible)> = rule
        .search_views()
        .into_iter()
        .map(|(name, view)| {
            let f = match view {
                sigma_eval::SearchView::Keywords => group(None),
                sigma_eval::SearchView::Groups(groups) => {
                    if groups.is_empty() {
                        group(Some(&[]))
                    } else {
                        Feasible::any(groups.iter().map(|g| group(Some(g))))
                    }
                }
            };
            (name.to_string(), f)
        })
        .collect();
    let lookup = |name: &str| per_search.iter().find(|(n, _)| n == name).map(|(_, f)| f);

    let sound = rule.eval_condition_by(&|name| match lookup(name) {
        Some(Feasible::Never(_)) => Ternary::False,
        _ => Ternary::Unknown,
    });
    if sound == Ternary::False {
        let reasons = per_search.iter().filter_map(|(_, f)| match f {
            Feasible::Never(r) => Some(r.clone()),
            _ => None,
        });
        return Assessment {
            verdict: Verdict::Dead,
            reasons: tidy(reasons.flatten()),
        };
    }
    let unfiltered = rule.eval_condition_by(&|name| match lookup(name) {
        Some(Feasible::Yes) => Ternary::Unknown,
        _ => Ternary::False,
    });
    if unfiltered != Ternary::False {
        return Assessment {
            verdict: Verdict::Live,
            reasons: Vec::new(),
        };
    }
    let reasons = per_search.iter().filter_map(|(_, f)| match f {
        Feasible::Filtered(r) => Some(r.clone()),
        _ => None,
    });
    Assessment {
        verdict: Verdict::Unknown,
        reasons: tidy(reasons.flatten()),
    }
}

fn tidy(reasons: impl Iterator<Item = Reason>) -> Vec<Reason> {
    reasons.collect::<BTreeSet<_>>().into_iter().collect()
}

/// Totals over a set of assessments.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Summary {
    /// Rules assessed.
    pub total: usize,
    /// [`Verdict::Dead`] count.
    pub dead: usize,
    /// [`Verdict::Live`] count.
    pub live: usize,
    /// [`Verdict::Unknown`] count.
    pub unknown: usize,
    /// [`Verdict::NotAnalyzed`] count.
    pub not_analyzed: usize,
}

impl Summary {
    /// Count the verdicts in `assessments`.
    pub fn of<'a>(assessments: impl IntoIterator<Item = &'a Assessment>) -> Summary {
        let mut s = Summary::default();
        for a in assessments {
            s.total += 1;
            match a.verdict {
                Verdict::Dead => s.dead += 1,
                Verdict::Live => s.live += 1,
                Verdict::Unknown => s.unknown += 1,
                Verdict::NotAnalyzed => s.not_analyzed += 1,
            }
        }
        s
    }
}

/// A description of what a host collects, put to a ruleset.
pub trait Collection {
    /// Short name of the sensor (`auditd`, `sysmon`).
    fn kind(&self) -> &'static str;
    /// The config files read, in order.
    fn files(&self) -> &[String];
    /// How many collection rules the config holds.
    fn rule_count(&self) -> usize;
    /// Config lines that could not be understood. Never used as evidence.
    fn warnings(&self) -> &[(Citation, String)];
    /// Filters that drop a slice of events this analysis does not compare
    /// against rule content. They never change a verdict.
    fn unmodeled_filters(&self) -> Vec<&Citation>;
    /// Assumptions a report should state next to the counts.
    fn notes(&self) -> Vec<String> {
        Vec::new()
    }
    /// Assess one rule.
    fn assess(&self, rule: &LoadedRule) -> Assessment;
}

impl Collection for auditd::AuditConfig {
    fn kind(&self) -> &'static str {
        "auditd"
    }
    fn files(&self) -> &[String] {
        &self.files
    }
    fn rule_count(&self) -> usize {
        auditd::AuditConfig::rule_count(self)
    }
    fn warnings(&self) -> &[(Citation, String)] {
        &self.warnings
    }
    fn unmodeled_filters(&self) -> Vec<&Citation> {
        auditd::AuditConfig::unmodeled_filters(self)
    }
    fn notes(&self) -> Vec<String> {
        auditd::AuditConfig::notes(self)
    }
    fn assess(&self, rule: &LoadedRule) -> Assessment {
        auditd::AuditConfig::assess(self, rule)
    }
}

impl Collection for sysmon::SysmonConfig {
    fn kind(&self) -> &'static str {
        "sysmon"
    }
    fn files(&self) -> &[String] {
        &self.files
    }
    fn rule_count(&self) -> usize {
        sysmon::SysmonConfig::rule_count(self)
    }
    fn warnings(&self) -> &[(Citation, String)] {
        &self.warnings
    }
    fn unmodeled_filters(&self) -> Vec<&Citation> {
        sysmon::SysmonConfig::unmodeled_filters(self)
    }
    fn notes(&self) -> Vec<String> {
        sysmon::SysmonConfig::notes(self)
    }
    fn assess(&self, rule: &LoadedRule) -> Assessment {
        sysmon::SysmonConfig::assess(self, rule)
    }
}

impl Collection for siem::FieldList {
    fn kind(&self) -> &'static str {
        "siem"
    }
    fn files(&self) -> &[String] {
        &self.files
    }
    fn rule_count(&self) -> usize {
        self.len()
    }
    fn warnings(&self) -> &[(Citation, String)] {
        &self.warnings
    }
    fn unmodeled_filters(&self) -> Vec<&Citation> {
        Vec::new()
    }
    fn notes(&self) -> Vec<String> {
        siem::FieldList::notes(self)
    }
    fn assess(&self, rule: &LoadedRule) -> Assessment {
        siem::FieldList::assess(self, rule)
    }
}
