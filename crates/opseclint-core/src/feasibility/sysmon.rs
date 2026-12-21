//! Sysmon: read a Sysmon configuration XML and decide which Windows Sigma
//! rules it can ever feed.
//!
//! A Sigma rule's log source category names the Sysmon event it reads
//! (`file_event` is `FileCreate`, Event ID 11; `registry_set` is
//! `RegistryEvent`, Event ID 13; and so on). The configuration's
//! `<EventFiltering>` decides which of those events are logged:
//!
//! - An event type with an `onmatch="include"` filter logs only what one of
//!   its include rules matches. An empty include filter logs nothing.
//! - An `onmatch="exclude"` filter logs everything except what one of its
//!   exclude rules matches. Exclude takes precedence over include.
//! - Within an event filter, rules combine by the enclosing `<RuleGroup
//!   groupRelation=…>` or `<Rule groupRelation=…>`: `or` makes each condition
//!   its own rule, `and` makes them one.
//!
//! Unlike auditd, a Sysmon filter is written against event *content* (`Image`,
//! `TargetFilename`, …), the same fields a Sigma rule keys on. So the model
//! compares them, and every comparison errs toward *not* calling a rule dead:
//!
//! - Each Sysmon condition is turned into lowercase globs twice: an
//!   over-approximation (every value it could match, and more) used to show an
//!   include rule *cannot* match a Sigma search, and an under-approximation
//!   (only values it certainly matches) used to show an exclude rule *does*
//!   drop everything a search matches. Negated and lexicographic conditions
//!   (`is not`, `excludes`, `less than`, …) have neither, so they never prove
//!   anything.
//! - Glob disjointness and containment are decided only for the shapes that
//!   are easy to get right (exact, prefix, suffix, contains); anything else is
//!   "may overlap" and "not contained".
//! - Where a configuration leaves the combination ambiguous (bare conditions
//!   with no `groupRelation`), include conditions are read as separate rules
//!   (which includes more) and exclude conditions as one rule (which excludes
//!   less).
//! - An event type the configuration does not mention is `Unknown`: Sysmon's
//!   default for an unconfigured event type is not modeled.
//! - Event IDs 4 (service state), 16 (configuration change) and 255 (error)
//!   cannot be filtered and are always logged.
//!
//! The model assumes Sysmon is the source of every category it maps. Some
//! categories can also be fed by the Security log (`process_creation` by 4688,
//! `registry_*` by 4657); [`SysmonConfig::notes`] says so for the report.

use std::collections::BTreeMap;
use std::path::Path;

use super::{Assessment, Citation, Feasible, LoadedRule, Reason, RuleKind, decide};
use crate::sigma_eval::{ClauseView, glob};

/// Sysmon's filterable event types: the `<EventFiltering>` element name and
/// the Event IDs it governs.
const EVENTS: &[(&str, &[u32])] = &[
    ("ProcessCreate", &[1]),
    ("FileCreateTime", &[2]),
    ("NetworkConnect", &[3]),
    ("ProcessTerminate", &[5]),
    ("DriverLoad", &[6]),
    ("ImageLoad", &[7]),
    ("CreateRemoteThread", &[8]),
    ("RawAccessRead", &[9]),
    ("ProcessAccess", &[10]),
    ("FileCreate", &[11]),
    ("RegistryEvent", &[12, 13, 14]),
    ("FileCreateStreamHash", &[15]),
    ("PipeEvent", &[17, 18]),
    ("WmiEvent", &[19, 20, 21]),
    ("DnsQuery", &[22]),
    ("FileDelete", &[23]),
    ("ClipboardChange", &[24]),
    ("ProcessTampering", &[25]),
    ("FileDeleteDetected", &[26]),
    ("FileBlockExecutable", &[27]),
    ("FileBlockShredding", &[28]),
    ("FileExecutableDetected", &[29]),
];

/// Event IDs Sysmon always logs: service state change, configuration change,
/// error.
const UNFILTERED_IDS: &[u32] = &[4, 16, 255];

/// What a Sigma log source reads from Sysmon.
enum Feed {
    /// One of these event types (OR), each with an implied constraint on the
    /// event's own fields (the registry categories imply an `EventType`).
    Events(
        &'static [&'static str],
        Option<(&'static str, &'static [&'static str])>,
    ),
    /// An event Sysmon cannot filter: always logged.
    Always,
    /// `service: sysmon`: the rule's own `EventID` says which event.
    ByEventId,
}

fn feed(category: &str, service: &str) -> Option<Feed> {
    use Feed::*;
    if category.is_empty() {
        return (service == "sysmon").then_some(ByEventId);
    }
    let f = match category {
        "process_creation" => Events(&["ProcessCreate"], None),
        "file_change" => Events(&["FileCreateTime"], None),
        "network_connection" => Events(&["NetworkConnect"], None),
        "process_termination" => Events(&["ProcessTerminate"], None),
        "driver_load" => Events(&["DriverLoad"], None),
        "image_load" => Events(&["ImageLoad"], None),
        "create_remote_thread" => Events(&["CreateRemoteThread"], None),
        "raw_access_thread" | "raw_access_read" => Events(&["RawAccessRead"], None),
        "process_access" => Events(&["ProcessAccess"], None),
        "file_event" => Events(&["FileCreate"], None),
        "registry_event" => Events(&["RegistryEvent"], None),
        "registry_add" => Events(&["RegistryEvent"], Some(("EventType", &["createkey"]))),
        "registry_delete" => Events(
            &["RegistryEvent"],
            Some(("EventType", &["deletekey", "deletevalue"])),
        ),
        "registry_set" => Events(&["RegistryEvent"], Some(("EventType", &["setvalue"]))),
        "registry_rename" => Events(&["RegistryEvent"], Some(("EventType", &["renamekey"]))),
        "create_stream_hash" => Events(&["FileCreateStreamHash"], None),
        "pipe_created" => Events(&["PipeEvent"], None),
        "wmi_event" => Events(&["WmiEvent"], None),
        "dns_query" => Events(&["DnsQuery"], None),
        "file_delete" => Events(&["FileDelete", "FileDeleteDetected"], None),
        "clipboard_capture" => Events(&["ClipboardChange"], None),
        "process_tampering" => Events(&["ProcessTampering"], None),
        "file_block_executable" => Events(&["FileBlockExecutable"], None),
        "file_block_shredding" => Events(&["FileBlockShredding"], None),
        "file_executable_detected" => Events(&["FileExecutableDetected"], None),
        "sysmon_status" | "sysmon_error" => Always,
        _ => return None,
    };
    Some(f)
}

/// Categories with a well-known non-Sysmon source, for the report's notes.
const OTHER_SOURCES: &[(&str, &str)] = &[
    ("process_creation", "Security 4688"),
    ("registry_*", "Security 4657"),
];

// --- globs ------------------------------------------------------------------

fn literal(p: &str) -> bool {
    !p.contains(['*', '?'])
}

fn prefix(p: &str) -> &str {
    p.split('*').next().unwrap_or("")
}

fn suffix(p: &str) -> &str {
    p.rsplit('*').next().unwrap_or("")
}

/// No string matches both `a` and `b` — or `false` when that cannot be shown
/// cheaply. Patterns are lowercase globs over `*` and `?`.
fn disjoint(a: &str, b: &str) -> bool {
    if literal(a) {
        return !glob(a, b);
    }
    if literal(b) {
        return !glob(b, a);
    }
    if a.contains('?') || b.contains('?') {
        return false;
    }
    let (ap, bp) = (prefix(a), prefix(b));
    let (as_, bs) = (suffix(a), suffix(b));
    !(ap.starts_with(bp) || bp.starts_with(ap)) || !(as_.ends_with(bs) || bs.ends_with(as_))
}

/// Every string matching `a` also matches `b` — or `false` when that cannot be
/// shown cheaply.
fn subset(a: &str, b: &str) -> bool {
    if literal(a) {
        return glob(a, b);
    }
    if a.contains('?') || b.contains('?') || !b.contains('*') {
        return false;
    }
    let segs: Vec<&str> = b.split('*').collect();
    let (bp, bs) = (segs[0], segs[segs.len() - 1]);
    let middle = &segs[1..segs.len() - 1];
    let ends_ok = prefix(a).starts_with(bp) && suffix(a).ends_with(bs);
    match middle {
        [] => ends_ok,
        // `*m*`: some literal run every match of `a` contains holds `m`.
        [m] if bp.is_empty() && bs.is_empty() => a.split('*').any(|seg| seg.contains(m)),
        _ => false,
    }
}

// --- configuration ----------------------------------------------------------

/// One Sysmon filter condition, e.g. `<Image condition="end with">\x.exe</Image>`.
#[derive(Debug, Clone)]
struct Cond {
    /// Lowercase field name.
    field: String,
    /// Globs covering every value the condition could match; `None` = could
    /// match anything.
    over: Option<Vec<String>>,
    /// Globs covering only values the condition certainly matches; `None` =
    /// nothing is certain.
    under: Option<Vec<String>>,
}

impl Cond {
    fn new(field: &str, condition: &str, value: &str) -> Result<Cond, String> {
        let v = value.trim().to_lowercase();
        let split = || -> Vec<String> {
            v.split(';')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };
        let both = |g: Vec<String>| (Some(g.clone()), Some(g));
        let (over, mut under) = match condition.trim().to_lowercase().as_str() {
            "is" => both(vec![v.clone()]),
            "is any" => both(split()),
            "contains" => both(vec![format!("*{v}*")]),
            "contains any" => both(split().iter().map(|s| format!("*{s}*")).collect()),
            // All of them: certainly matches nothing on its own, and could
            // only match what contains the first.
            "contains all" => (split().first().map(|s| vec![format!("*{s}*")]), None),
            "begin with" => both(vec![format!("{v}*")]),
            "end with" => both(vec![format!("*{v}")]),
            // A bare name matches the image name or the full path; a path
            // matches itself.
            "image" => {
                if v.contains('\\') {
                    both(vec![v.clone()])
                } else {
                    (
                        Some(vec![v.clone(), format!("*\\{v}")]),
                        Some(vec![format!("*\\{v}")]),
                    )
                }
            }
            "is not" | "excludes" | "excludes any" | "excludes all" | "not begin with"
            | "not end with" | "less than" | "more than" => (None, None),
            other => return Err(format!("unrecognized condition '{other}' on {field}")),
        };
        // Sysmon has no wildcards: a literal `*` or `?` in a value would read
        // as one here. That widens `over` (harmless) but would make `under`
        // claim too much.
        if v.contains(['*', '?']) {
            under = None;
        }
        Ok(Cond {
            field: field.to_lowercase(),
            over,
            under,
        })
    }
}

/// An AND of conditions: one rule in an include or exclude filter.
#[derive(Debug, Clone)]
struct Filter {
    conds: Vec<Cond>,
    /// `false` when the configuration did not say how conditions combine and
    /// this one was split out of a group as an over-approximation: it may be
    /// used to show an include *cannot* match, never that one *does*.
    exact: bool,
    cite: Citation,
}

/// Every include (or exclude) filter for one event type, merged across rule
/// groups.
#[derive(Debug, Clone, Default)]
struct Side {
    /// Where the filter elements are.
    cites: Vec<Citation>,
    filters: Vec<Filter>,
}

#[derive(Debug, Clone, Default)]
struct EventFilters {
    include: Option<Side>,
    exclude: Option<Side>,
}

/// How conditions combine within a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relation {
    And,
    Or,
    /// Not stated.
    Unstated,
}

fn relation(node: roxmltree::Node) -> Result<Relation, String> {
    match node.attribute("groupRelation").map(|s| s.to_lowercase()) {
        None => Ok(Relation::Unstated),
        Some(r) if r == "and" => Ok(Relation::And),
        Some(r) if r == "or" => Ok(Relation::Or),
        Some(r) => Err(format!("unrecognized groupRelation '{r}'")),
    }
}

/// A parsed Sysmon configuration.
#[derive(Debug, Clone, Default)]
pub struct SysmonConfig {
    events: BTreeMap<&'static str, EventFilters>,
    /// The `schemaversion` attribute, if present.
    pub schema: Option<String>,
    /// The files read.
    pub files: Vec<String>,
    /// Elements that could not be understood, with where. They are reported,
    /// and none of them is ever used as evidence that a rule is dead.
    pub warnings: Vec<(Citation, String)>,
}

impl SysmonConfig {
    /// Read a Sysmon configuration XML file.
    pub fn load(path: &Path) -> std::io::Result<SysmonConfig> {
        let text = std::fs::read_to_string(path)?;
        SysmonConfig::parse(&path.to_string_lossy(), &text)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Parse configuration XML. `file` is the name citations use. Fails only
    /// when the text is not XML or has no `<Sysmon>` root; anything inside it
    /// that is not understood becomes a warning.
    pub fn parse(file: &str, text: &str) -> Result<SysmonConfig, String> {
        let text = text.trim_start_matches('\u{feff}');
        let doc = roxmltree::Document::parse(text).map_err(|e| format!("{file}: {e}"))?;
        let root = doc.root_element();
        if !root.has_tag_name("Sysmon") {
            return Err(format!(
                "{file}: root element is <{}>, not <Sysmon>",
                root.tag_name().name()
            ));
        }
        let mut cfg = SysmonConfig {
            schema: root.attribute("schemaversion").map(str::to_string),
            files: vec![file.to_string()],
            ..Default::default()
        };
        let cite = |n: roxmltree::Node| Citation {
            file: file.to_string(),
            line: doc.text_pos_at(n.range().start).row as usize,
        };
        for ef in root.children().filter(|n| n.has_tag_name("EventFiltering")) {
            for child in ef.children().filter(|n| n.is_element()) {
                if child.has_tag_name("RuleGroup") {
                    let rel = match relation(child) {
                        Ok(r) => r,
                        Err(e) => {
                            cfg.warnings.push((cite(child), e));
                            Relation::Unstated
                        }
                    };
                    for ev in child.children().filter(|n| n.is_element()) {
                        cfg.event(ev, rel, &cite);
                    }
                } else {
                    cfg.event(child, Relation::Unstated, &cite);
                }
            }
        }
        Ok(cfg)
    }

    fn event(
        &mut self,
        node: roxmltree::Node,
        rel: Relation,
        cite: &dyn Fn(roxmltree::Node) -> Citation,
    ) {
        let name = node.tag_name().name();
        let Some((name, _)) = EVENTS.iter().find(|(n, _)| *n == name) else {
            self.warnings
                .push((cite(node), format!("unrecognized event filter <{name}>")));
            return;
        };
        let include = match node.attribute("onmatch").map(|s| s.to_lowercase()) {
            Some(m) if m == "include" => true,
            Some(m) if m == "exclude" => false,
            other => {
                self.warnings.push((
                    cite(node),
                    format!(
                        "<{name}> needs onmatch=\"include\" or \"exclude\" (found {})",
                        other.as_deref().unwrap_or("none")
                    ),
                ));
                return;
            }
        };
        let mut filters = Vec::new();
        let mut bare: Vec<(Cond, Citation)> = Vec::new();
        for c in node.children().filter(|n| n.is_element()) {
            if c.has_tag_name("Rule") {
                let r = match relation(c) {
                    Ok(r) => r,
                    Err(e) => {
                        self.warnings.push((cite(c), e));
                        Relation::Unstated
                    }
                };
                let mut conds = Vec::new();
                for f in c.children().filter(|n| n.is_element()) {
                    if let Some(cond) = self.cond(f, cite) {
                        conds.push((cond, cite(f)));
                    }
                }
                group(&mut filters, conds, r, include, cite(c));
            } else if let Some(cond) = self.cond(c, cite) {
                bare.push((cond, cite(c)));
            }
        }
        if let Some((_, first)) = bare.first() {
            let at = first.clone();
            group(&mut filters, bare, rel, include, at);
        }
        let entry = self.events.entry(name).or_default();
        let side = if include {
            entry.include.get_or_insert_with(Side::default)
        } else {
            entry.exclude.get_or_insert_with(Side::default)
        };
        side.cites.push(cite(node));
        side.filters.extend(filters);
    }

    fn cond(
        &mut self,
        node: roxmltree::Node,
        cite: &dyn Fn(roxmltree::Node) -> Citation,
    ) -> Option<Cond> {
        let field = node.tag_name().name();
        let condition = node.attribute("condition").unwrap_or("is");
        let value = node.text().unwrap_or("");
        match Cond::new(field, condition, value) {
            Ok(c) => Some(c),
            Err(e) => {
                self.warnings.push((cite(node), e));
                None
            }
        }
    }

    /// How many filter rules (after splitting `or` groups) are in effect.
    pub fn rule_count(&self) -> usize {
        self.events
            .values()
            .flat_map(|e| [&e.include, &e.exclude])
            .flatten()
            .map(|s| s.filters.len())
            .sum()
    }

    /// Exclude rules with a condition this analysis cannot use (`is not`,
    /// `excludes`, `less than`, …). They drop a slice of events that is never
    /// compared against rule content, so they never change a verdict.
    pub fn unmodeled_filters(&self) -> Vec<&Citation> {
        self.events
            .values()
            .filter_map(|e| e.exclude.as_ref())
            .flat_map(|s| &s.filters)
            .filter(|f| f.conds.iter().any(|c| c.under.is_none()))
            .map(|f| &f.cite)
            .collect()
    }

    /// Assumptions a report should state alongside the counts.
    pub fn notes(&self) -> Vec<String> {
        let others = OTHER_SOURCES
            .iter()
            .map(|(c, s)| format!("{c} can also come from {s}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut notes = vec![format!(
            "Sysmon is taken to be the only source of the categories it maps; {others}, which this config does not describe."
        )];
        let missing: Vec<&str> = EVENTS
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| !self.events.contains_key(n))
            .collect();
        if !missing.is_empty() {
            notes.push(format!(
                "Event types the config does not mention read UNKNOWN (Sysmon's default for them is not modeled): {}.",
                missing.join(", ")
            ));
        }
        notes
    }

    /// Assess one rule. Only Windows rules whose log source maps to a Sysmon
    /// event are put to the configuration; anything else is
    /// [`Verdict::NotAnalyzed`](super::Verdict::NotAnalyzed).
    pub fn assess(&self, rule: &LoadedRule) -> Assessment {
        match rule.kind {
            RuleKind::Correlation => {
                return Assessment::not_analyzed("correlation rule (no detection of its own)");
            }
            RuleKind::Filter => {
                return Assessment::not_analyzed("filter rule (modifies other rules)");
            }
            RuleKind::Detection => {}
        }
        let ls = &rule.logsource;
        let Some(feed) = feed(&ls.category, &ls.service) else {
            let what = if ls.category.is_empty() && ls.service.is_empty() {
                "no category or service".to_string()
            } else {
                ls.label()
            };
            return Assessment::not_analyzed(format!(
                "log source not described by a Sysmon config: {what}"
            ));
        };
        let Some(det) = &rule.rule else {
            return Assessment::not_analyzed("detection could not be parsed");
        };
        decide(det, &|clauses| self.group(&feed, clauses.unwrap_or(&[])))
    }

    fn group(&self, feed: &Feed, clauses: &[ClauseView]) -> Feasible {
        match feed {
            Feed::Always => Feasible::Yes,
            Feed::Events(names, implied) => {
                let mut owned: Vec<ClauseView> = Vec::new();
                if let Some((field, values)) = implied {
                    owned.push(ClauseView {
                        field,
                        patterns: Some(values.iter().map(|v| v.to_string()).collect()),
                        absent_ok: false,
                    });
                }
                let all: Vec<&ClauseView> = clauses.iter().chain(owned.iter()).collect();
                Feasible::any(names.iter().map(|n| self.event_feasible(n, &all)))
            }
            Feed::ByEventId => {
                let ids: Option<Vec<u32>> = clauses
                    .iter()
                    .filter(|c| c.field.eq_ignore_ascii_case("EventID"))
                    .filter_map(|c| c.patterns.as_ref())
                    .map(|p| {
                        p.iter()
                            .map(|v| v.parse::<u32>().ok())
                            .collect::<Option<Vec<_>>>()
                    })
                    .next()
                    .flatten();
                let Some(ids) = ids else {
                    // No usable EventID: could be an event Sysmon always logs.
                    return Feasible::Yes;
                };
                let all: Vec<&ClauseView> = clauses.iter().collect();
                Feasible::any(ids.iter().map(|id| {
                    if UNFILTERED_IDS.contains(id) {
                        return Feasible::Yes;
                    }
                    match EVENTS.iter().find(|(_, ids)| ids.contains(id)) {
                        Some((n, _)) => self.event_feasible(n, &all),
                        None => Feasible::Never(vec![Reason {
                            summary: format!("Sysmon has no Event ID {id}"),
                            cite: None,
                        }]),
                    }
                }))
            }
        }
    }

    /// Can a logged `name` event satisfy every clause in `group`?
    fn event_feasible(&self, name: &str, group: &[&ClauseView]) -> Feasible {
        let Some(ev) = self.events.get(name) else {
            return Feasible::Filtered(vec![Reason {
                summary: format!(
                    "the config has no {name} filter; Sysmon's default for it is not modeled"
                ),
                cite: None,
            }]);
        };
        if let Some(ex) = &ev.exclude
            && let Some(f) = ex.filters.iter().find(|f| covers(f, group))
        {
            return Feasible::Never(vec![Reason {
                summary: format!("{name} events it needs are excluded"),
                cite: Some(f.cite.clone()),
            }]);
        }
        let Some(inc) = &ev.include else {
            return Feasible::Yes;
        };
        let element = inc.cites.first().cloned();
        if inc.filters.is_empty() {
            return Feasible::Never(vec![Reason {
                summary: format!("{name} is not logged (empty include filter)"),
                cite: element,
            }]);
        }
        let candidates: Vec<&Filter> = inc
            .filters
            .iter()
            .filter(|f| !excludes_all(f, group))
            .collect();
        if candidates.is_empty() {
            return Feasible::Never(vec![Reason {
                summary: format!("no {name} include rule can match"),
                cite: element,
            }]);
        }
        if candidates.iter().any(|f| f.exact && covers(f, group)) {
            return Feasible::Yes;
        }
        Feasible::Filtered(vec![Reason {
            summary: format!("{name} logs only what its include rules match"),
            cite: element,
        }])
    }
}

/// Push the rules one group of conditions makes onto `out`.
fn group(
    out: &mut Vec<Filter>,
    conds: Vec<(Cond, Citation)>,
    rel: Relation,
    include: bool,
    at: Citation,
) {
    if conds.is_empty() {
        return;
    }
    let split = match rel {
        Relation::Or => Some(true),
        Relation::And => None,
        // Unstated: include rules split (includes more, so an include can
        // only look *more* reachable); exclude rules stay together (excludes
        // less). Split include rules are not exact.
        Relation::Unstated if include && conds.len() > 1 => Some(false),
        Relation::Unstated => None,
    };
    match split {
        Some(exact) => out.extend(conds.into_iter().map(|(c, cite)| Filter {
            conds: vec![c],
            exact,
            cite,
        })),
        None => out.push(Filter {
            conds: conds.into_iter().map(|(c, _)| c).collect(),
            exact: true,
            cite: at,
        }),
    }
}

fn clauses_on<'g, 'a>(
    group: &'g [&'g ClauseView<'a>],
    field: &'g str,
) -> impl Iterator<Item = &'g Vec<String>> + 'g {
    group
        .iter()
        .filter(move |c| c.field.eq_ignore_ascii_case(field))
        .filter_map(|c| c.patterns.as_ref())
}

/// Every event `group` matches also matches `filter` (so an exclude drops it,
/// or an include keeps it).
fn covers(filter: &Filter, group: &[&ClauseView]) -> bool {
    filter.conds.iter().all(|c| {
        let Some(under) = &c.under else { return false };
        clauses_on(group, &c.field)
            .any(|pats| pats.iter().all(|p| under.iter().any(|u| subset(p, u))))
    })
}

/// No event `group` matches can match `filter`.
fn excludes_all(filter: &Filter, group: &[&ClauseView]) -> bool {
    filter.conds.iter().any(|c| {
        let Some(over) = &c.over else { return false };
        clauses_on(group, &c.field)
            .any(|pats| pats.iter().all(|p| over.iter().all(|o| disjoint(p, o))))
    })
}

/// Convenience: assess every rule in `rules` against `cfg`.
pub fn assess_all<'r>(
    cfg: &SysmonConfig,
    rules: &'r [LoadedRule],
) -> Vec<(&'r LoadedRule, Assessment)> {
    rules.iter().map(|r| (r, cfg.assess(r))).collect()
}

#[cfg(test)]
mod tests;
