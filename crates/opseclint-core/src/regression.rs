//! Regression tests for Sigma rules, run against command lines.
//!
//! A ruleset is paired with labeled command lines: lines a rule must fire on
//! (`match:`) and lines it must not (`nomatch:`), kept in small YAML case
//! files keyed by the rule's Sigma `id`. Every rule is also run against a
//! known-benign corpus and against the knowledge base's modeled attack
//! commands for its platform. The result answers one question per rule edit:
//! did a rule stop catching what it used to, or start firing on ordinary
//! activity?
//!
//! The name follows SigmaHQ's own: its rules carry `regression_tests_path`,
//! pointing at sample events its CI replays. This module does the same thing
//! one layer up, with command lines rather than recorded events, so it can be
//! run on any ruleset with no sensor samples at all.
//!
//! # Three verdicts, not two
//!
//! A command line is not a host event. A rule keyed on a field a command line
//! cannot carry is [`Outcome::Indeterminate`] on every line, and so every one
//! of its cases is [`CaseVerdict::Undecided`]. Undecided is never a pass:
//! [`Summary`] counts it apart, and counts the rules whose every case was
//! undecided, so "0 failures" cannot hide "0 rules actually tested".
//!
//! # Case files
//!
//! ```yaml
//! rule: 0e2d2a8f-1b6a-4b1e-9c7a-2f6f0c1d2e3f   # the rule's Sigma id
//! platform: linux        # optional; otherwise the rule's logsource.product
//! match:
//!   - "rm -rf /var/log/auth.log"
//! nomatch:
//!   - "rm -rf target/debug"
//! ```
//!
//! A case file that names a rule the ruleset does not contain is reported as
//! an orphan and counted as a failure: a renamed or deleted rule is exactly
//! the kind of change a regression suite exists to catch.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::feasibility::{self, LoadedRule, RuleKind};
use crate::kb::Platform;
use crate::model::KnowledgeBase;
use crate::parser::{self, Command};
use crate::sigma_eval::{self, DetectionRule, Outcome};

/// The Sigma `logsource.product` values regression runs cover, with the
/// platform each is evaluated under.
pub const PRODUCTS: [(&str, Platform); 3] = [
    ("linux", Platform::LinuxAuditd),
    ("windows", Platform::WindowsSysmon),
    ("macos", Platform::MacosEs),
];

/// One case file, as written.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CaseFile {
    /// The Sigma `id` of the rule these cases test.
    pub rule: String,
    /// Optional platform override: `linux`, `windows`, `macos`, or an
    /// opseclint platform name such as `linux-auditd`.
    #[serde(default)]
    pub platform: Option<String>,
    /// Command lines the rule must fire on.
    #[serde(default, rename = "match")]
    pub matches: Vec<String>,
    /// Command lines the rule must not fire on.
    #[serde(default)]
    pub nomatch: Vec<String>,
}

/// Parse a case file's text.
pub fn parse_case_file(text: &str) -> Result<CaseFile, String> {
    let cf: CaseFile = serde_norway::from_str(text).map_err(|e| e.to_string())?;
    if cf.rule.trim().is_empty() {
        return Err("`rule:` is empty".to_string());
    }
    if let Some(p) = &cf.platform {
        parse_platform(p).ok_or_else(|| format!("unknown platform `{p}`"))?;
    }
    Ok(cf)
}

/// `linux` / `windows` / `macos`, or an opseclint platform name.
pub fn parse_platform(s: &str) -> Option<Platform> {
    match s.trim().to_ascii_lowercase().as_str() {
        "linux" | "linux-auditd" => Some(Platform::LinuxAuditd),
        "windows" | "windows-sysmon" => Some(Platform::WindowsSysmon),
        "macos" | "macos-es" => Some(Platform::MacosEs),
        _ => None,
    }
}

/// The opseclint name of a platform, as it appears in reports.
pub fn platform_name(p: Platform) -> &'static str {
    match p {
        Platform::LinuxAuditd => "linux-auditd",
        Platform::WindowsSysmon => "windows-sysmon",
        Platform::MacosEs => "macos-es",
    }
}

/// What a case line is expected to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseKind {
    /// From a case file's `match:` — the rule must fire.
    Match,
    /// From a case file's `nomatch:` — the rule must not fire.
    Nomatch,
    /// From the known-benign corpus — the rule must not fire.
    Benign,
    /// A knowledge-base attack command. No expectation of its own: it is
    /// recorded so a baseline comparison can see a rule stop catching it.
    Known,
}

impl CaseKind {
    /// Whether the rule is expected to fire on a line of this kind. `None`
    /// for [`CaseKind::Known`], which carries no expectation.
    pub fn expects_fire(self) -> Option<bool> {
        match self {
            CaseKind::Match => Some(true),
            CaseKind::Nomatch | CaseKind::Benign => Some(false),
            CaseKind::Known => None,
        }
    }
}

/// The verdict on one case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseVerdict {
    /// The rule did what the case expects.
    Pass,
    /// The rule did the opposite.
    Fail,
    /// The rule could not be decided from a command line. Not a pass.
    Undecided,
    /// A [`CaseKind::Known`] line: recorded, not judged.
    Recorded,
}

/// The three-valued outcome of one line, as reports spell it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineOutcome {
    /// Some command on the line fires the rule.
    Fires,
    /// Every command on the line definitely does not.
    NoFire,
    /// No command fires and at least one could not be decided.
    Indeterminate,
}

/// One evaluated case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseResult {
    /// What the line is expected to do.
    pub kind: CaseKind,
    /// Where it came from: `file:line`, `benign`, or a knowledge-base entry id.
    pub source: String,
    /// The command line.
    pub line: String,
    /// What the rule did on it.
    pub outcome: LineOutcome,
    /// The judgement.
    pub verdict: CaseVerdict,
    /// For an undecided line: fields a command line cannot carry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_fields: Vec<String>,
}

/// One rule's results.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleResult {
    /// The rule's Sigma `id`.
    pub id: String,
    /// The rule's `title`.
    pub title: String,
    /// The rule file, relative to the ruleset directory.
    pub path: String,
    /// The platform it was evaluated under.
    pub platform: String,
    /// The case files that named it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub case_files: Vec<String>,
    /// Cases, in the order run: every `match` and `nomatch` line, then only
    /// the benign lines and knowledge-base attack commands the rule fires on.
    /// Lines from the shared corpora that do not fire are counted in
    /// [`RuleResult::tally`] but not listed, which keeps a whole-ruleset
    /// report small enough to commit as a baseline.
    pub cases: Vec<CaseResult>,
    /// Verdict counts over every judged line, listed or not.
    pub tally: Tally,
    /// Whether the rule had judged lines and every one was undecided: it was
    /// not actually tested.
    pub untestable: bool,
}

/// Verdict counts for one rule.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Tally {
    /// Judged lines that passed.
    pub pass: usize,
    /// Judged lines that failed.
    pub fail: usize,
    /// Judged lines a command line could not decide.
    pub undecided: usize,
}

impl RuleResult {
    /// Cases that failed.
    pub fn failures(&self) -> impl Iterator<Item = &CaseResult> {
        self.cases.iter().filter(|c| c.verdict == CaseVerdict::Fail)
    }
}

/// A case file that could not be used.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseProblem {
    /// The case file.
    pub file: String,
    /// The rule id it names, when it could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// What is wrong.
    pub problem: String,
}

/// Totals for a run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Summary {
    /// Rules run.
    pub rules: usize,
    /// Rules named by at least one case file.
    pub rules_with_cases: usize,
    /// Judged cases that passed.
    pub pass: usize,
    /// Judged cases that failed.
    pub fail: usize,
    /// Judged cases that could not be decided from a command line.
    pub undecided: usize,
    /// Rules with judged cases, every one of them undecided.
    pub untestable_rules: usize,
    /// Case files that could not be used (unreadable, or naming no rule).
    pub case_problems: usize,
}

/// A whole run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Run {
    /// Report format, for baselines.
    pub format: String,
    /// Per-rule results, sorted by path then id.
    pub rules: Vec<RuleResult>,
    /// Case files that could not be used.
    pub case_problems: Vec<CaseProblem>,
    /// Totals.
    pub summary: Summary,
}

/// The `format` stamped into a [`Run`], so a baseline from another kind of
/// report is refused rather than misread.
pub const FORMAT: &str = "opseclint-regression/1";

impl Run {
    /// Judged failures plus unusable case files: what `--ci` fails on.
    pub fn failures(&self) -> usize {
        self.summary.fail + self.summary.case_problems
    }
}

/// A command line split into commands once, for reuse across rules.
#[derive(Debug, Clone)]
pub struct Line {
    /// Where it came from.
    pub source: String,
    /// The line as written (trimmed).
    pub text: String,
    commands: Vec<Command>,
}

impl Line {
    /// Parse one line. `None` for blank and `#` lines.
    pub fn new(source: impl Into<String>, text: &str) -> Option<Line> {
        let t = text.trim();
        if t.is_empty() || t.starts_with('#') {
            return None;
        }
        Some(Line {
            source: source.into(),
            text: t.to_string(),
            commands: parser::parse_line(t),
        })
    }
}

/// Evaluate `rule` on one line. A line fires when any of its commands fires;
/// it is indeterminate when none fires and any could not be decided.
pub fn line_outcome(
    rule: &DetectionRule,
    line: &Line,
    platform: Platform,
) -> (LineOutcome, Vec<String>) {
    let mut indeterminate = false;
    let mut missing: Vec<String> = Vec::new();
    for cmd in &line.commands {
        let v = sigma_eval::evaluate(rule, cmd, platform);
        match v.outcome {
            Outcome::Fires => return (LineOutcome::Fires, Vec::new()),
            Outcome::NoFire => {}
            Outcome::Indeterminate => {
                indeterminate = true;
                for f in v.missing_fields {
                    if !missing.contains(&f) {
                        missing.push(f);
                    }
                }
            }
        }
    }
    if indeterminate {
        missing.sort();
        (LineOutcome::Indeterminate, missing)
    } else {
        (LineOutcome::NoFire, Vec::new())
    }
}

fn judge(kind: CaseKind, outcome: LineOutcome) -> CaseVerdict {
    match (kind.expects_fire(), outcome) {
        (None, _) => CaseVerdict::Recorded,
        (Some(_), LineOutcome::Indeterminate) => CaseVerdict::Undecided,
        (Some(true), LineOutcome::Fires) | (Some(false), LineOutcome::NoFire) => CaseVerdict::Pass,
        (Some(_), _) => CaseVerdict::Fail,
    }
}

/// Per-platform corpora shared by every rule of that platform.
#[derive(Debug, Clone, Default)]
pub struct Corpora {
    /// Known-benign lines (the built-in corpus plus any the caller adds).
    pub benign: Vec<Line>,
    /// Knowledge-base attack commands, sourced by entry id.
    pub known: Vec<Line>,
}

impl Corpora {
    /// The built-in benign corpus and the knowledge base's attack commands for
    /// `platform`, plus `extra_benign` `(source, line)` pairs.
    pub fn for_platform(
        platform: Platform,
        kb: Option<&KnowledgeBase>,
        extra_benign: &[(String, String)],
    ) -> Corpora {
        let mut benign: Vec<Line> = crate::explain::benign_corpus(platform)
            .iter()
            .filter_map(|l| Line::new("benign", l))
            .collect();
        benign.extend(
            extra_benign
                .iter()
                .filter_map(|(s, l)| Line::new(s.clone(), l)),
        );
        let known = kb
            .map(|kb| {
                kb.entries
                    .iter()
                    .filter_map(|e| {
                        let l = e.representative_line()?;
                        Line::new(e.id.clone(), l.as_str())
                    })
                    .collect()
            })
            .unwrap_or_default();
        Corpora { benign, known }
    }
}

/// Run one rule against its case files and the shared corpora.
pub fn run_rule(
    loaded: &LoadedRule,
    rule: &DetectionRule,
    platform: Platform,
    cases: &[(String, CaseFile)],
    corpora: &Corpora,
) -> RuleResult {
    let mut out = Vec::new();
    let mut push = |kind: CaseKind, line: &Line| {
        let (outcome, missing_fields) = line_outcome(rule, line, platform);
        out.push(CaseResult {
            kind,
            source: line.source.clone(),
            line: line.text.clone(),
            outcome,
            verdict: judge(kind, outcome),
            missing_fields,
        });
    };
    for (file, cf) in cases {
        for (i, l) in cf.matches.iter().enumerate() {
            if let Some(line) = Line::new(format!("{file}:match[{i}]"), l) {
                push(CaseKind::Match, &line);
            }
        }
        for (i, l) in cf.nomatch.iter().enumerate() {
            if let Some(line) = Line::new(format!("{file}:nomatch[{i}]"), l) {
                push(CaseKind::Nomatch, &line);
            }
        }
    }
    for l in &corpora.benign {
        push(CaseKind::Benign, l);
    }
    for l in &corpora.known {
        push(CaseKind::Known, l);
    }
    let mut tally = Tally::default();
    for c in &out {
        match c.verdict {
            CaseVerdict::Pass => tally.pass += 1,
            CaseVerdict::Fail => tally.fail += 1,
            CaseVerdict::Undecided => tally.undecided += 1,
            CaseVerdict::Recorded => {}
        }
    }
    let untestable = tally.undecided > 0 && tally.pass == 0 && tally.fail == 0;
    out.retain(|c| {
        matches!(c.kind, CaseKind::Match | CaseKind::Nomatch) || c.outcome == LineOutcome::Fires
    });
    RuleResult {
        id: loaded.id.clone(),
        title: loaded.title.clone(),
        path: loaded.path.clone(),
        platform: platform_name(platform).to_string(),
        case_files: cases.iter().map(|(f, _)| f.clone()).collect(),
        cases: out,
        tally,
        untestable,
    }
}

/// Readable case files by path, and the ones that could not be used.
pub type LoadedCases = (Vec<(String, CaseFile)>, Vec<CaseProblem>);

/// Load every case file under `dir` (`*.yml` / `*.yaml`, recursively).
/// Returns the readable ones by path, and a problem for each that is not.
pub fn load_case_files(dir: &Path) -> std::io::Result<LoadedCases> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(p) = stack.pop() {
        if p.is_dir() {
            for e in std::fs::read_dir(&p)? {
                stack.push(e?.path());
            }
        } else if matches!(
            p.extension().and_then(|e| e.to_str()),
            Some("yml") | Some("yaml")
        ) {
            files.push(p);
        }
    }
    files.sort();
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for p in files {
        let name = p
            .strip_prefix(dir)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        match std::fs::read_to_string(&p)
            .map_err(|e| e.to_string())
            .and_then(|t| parse_case_file(&t))
        {
            Ok(cf) => ok.push((name, cf)),
            Err(e) => bad.push(CaseProblem {
                file: name,
                rule: None,
                problem: e,
            }),
        }
    }
    Ok((ok, bad))
}

/// Run a whole suite: every detection rule for the three platforms in
/// `rulesets`, each paired with the case files that name it.
///
/// `rulesets` pairs each platform with its loaded rules (see
/// [`load_rulesets`]) and `corpora` each platform with its shared lines. A
/// case file naming a rule not found, or a rule whose detection could not be
/// parsed, becomes a [`CaseProblem`].
pub fn run_suite(
    rulesets: &[(Platform, &[LoadedRule])],
    case_files: Vec<(String, CaseFile)>,
    mut case_problems: Vec<CaseProblem>,
    corpora: &[(Platform, Corpora)],
) -> Run {
    let mut by_id: BTreeMap<String, Vec<(String, CaseFile)>> = BTreeMap::new();
    for (f, cf) in case_files {
        by_id
            .entry(cf.rule.trim().to_string())
            .or_default()
            .push((f, cf));
    }
    let empty = Corpora::default();
    let mut rules = Vec::new();
    for (platform, set) in rulesets {
        for loaded in set.iter() {
            if loaded.kind != RuleKind::Detection {
                continue;
            }
            let cases = by_id.remove(&loaded.id).unwrap_or_default();
            let Some(rule) = &loaded.rule else {
                for (f, _) in &cases {
                    case_problems.push(CaseProblem {
                        file: f.clone(),
                        rule: Some(loaded.id.clone()),
                        problem: format!(
                            "the detection of {} could not be parsed, so it cannot be tested",
                            loaded.path
                        ),
                    });
                }
                continue;
            };
            let platform = cases
                .iter()
                .find_map(|(_, cf)| cf.platform.as_deref().and_then(parse_platform))
                .unwrap_or(*platform);
            let corp = corpora
                .iter()
                .find(|(p, _)| *p == platform)
                .map(|(_, c)| c)
                .unwrap_or(&empty);
            rules.push(run_rule(loaded, rule, platform, &cases, corp));
        }
    }
    for (id, files) in by_id {
        for (f, _) in files {
            case_problems.push(CaseProblem {
                file: f,
                rule: Some(id.clone()),
                problem: "no Linux, Windows or macOS detection rule in the ruleset has this id"
                    .to_string(),
            });
        }
    }
    rules.sort_by(|a, b| a.path.cmp(&b.path).then(a.id.cmp(&b.id)));
    case_problems.sort_by(|a, b| a.file.cmp(&b.file));

    let mut s = Summary {
        rules: rules.len(),
        case_problems: case_problems.len(),
        ..Summary::default()
    };
    for r in &rules {
        if !r.case_files.is_empty() {
            s.rules_with_cases += 1;
        }
        if r.untestable {
            s.untestable_rules += 1;
        }
        s.pass += r.tally.pass;
        s.fail += r.tally.fail;
        s.undecided += r.tally.undecided;
    }
    Run {
        format: FORMAT.to_string(),
        rules,
        case_problems,
        summary: s,
    }
}

/// Load the rules for every product in [`PRODUCTS`] under `dir`.
pub fn load_rulesets(dir: &Path) -> std::io::Result<Vec<(Platform, feasibility::RuleSet)>> {
    PRODUCTS
        .iter()
        .map(|(product, platform)| Ok((*platform, feasibility::load_rules(dir, product)?)))
        .collect()
}

// ---------------------------------------------------------------- scaffold

/// A starter case file for one rule, for `--regression --init`.
///
/// Its `match:` lines are the example command lines `--explain` builds and
/// confirms fire, one per way the rule's condition can be met, followed by
/// the knowledge base's attack commands the rule fires on. Each line carries
/// a comment saying where it came from. Generated lines prove only that the
/// rule fires today: they catch a regression, not a wrong rule.
///
/// `None` when the rule yields no line that fires (it needs host telemetry,
/// or no example could be built), or when it cannot be parsed.
pub fn scaffold_case(
    yaml: &str,
    fallback: Platform,
    kb: Option<&KnowledgeBase>,
) -> Option<(String, String)> {
    let ex = crate::explain::explain(yaml, fallback).ok()?;
    let mut lines: Vec<(String, String)> = Vec::new();
    for (i, shape) in ex.shapes.iter().enumerate() {
        if let Some(e) = &shape.example
            && !lines.iter().any(|(l, _)| l == e)
        {
            lines.push((e.clone(), format!("example for way {} (--explain)", i + 1)));
        }
    }
    if let Some(kb) = kb {
        for hit in crate::explain::known_actions(&ex.rule, kb, ex.platform).fires {
            if !lines.iter().any(|(l, _)| *l == hit.line) {
                lines.push((hit.line, format!("knowledge base: {}", hit.source)));
            }
        }
    }
    if lines.is_empty() {
        return None;
    }
    let mut out = String::new();
    out.push_str(&format!("# {}\n", ex.title.replace('\n', " ")));
    out.push_str("# Generated by `opseclint --regression --init`. These lines prove only that\n");
    out.push_str("# the rule fires today. Review them, and add `nomatch:` lines of your own.\n");
    out.push_str(&format!("rule: {}\n", ex.id));
    out.push_str("match:\n");
    for (line, why) in &lines {
        let quoted = serde_json::to_string(line).unwrap_or_default();
        out.push_str(&format!("  # generated: {why}\n  - {quoted}\n"));
    }
    out.push_str("nomatch: []\n");
    Some((ex.id, out))
}

// ---------------------------------------------------------------- baseline

/// A line whose outcome moved in a direction that matters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    /// The rule's Sigma `id`.
    pub rule: String,
    /// The rule's `title`.
    pub title: String,
    /// The rule file.
    pub path: String,
    /// What kind of line it is.
    pub kind: CaseKind,
    /// Where the line came from.
    pub source: String,
    /// The command line.
    pub line: String,
    /// The outcome in the baseline.
    pub before: LineOutcome,
    /// The outcome now.
    pub after: LineOutcome,
}

/// What changed since a saved run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Delta {
    /// Lines a rule fired on in the baseline and no longer does: `match`
    /// lines and knowledge-base attack commands. Regressions.
    pub stopped_firing: Vec<Change>,
    /// `nomatch` and benign lines a rule now fires on and did not before.
    /// Regressions.
    pub started_firing: Vec<Change>,
    /// Lines that went from failing to passing: a `match` line that now
    /// fires, or a `nomatch`/benign line that no longer does.
    pub fixed: Vec<Change>,
    /// Rules in the baseline that are gone now, by id.
    pub rules_removed: Vec<String>,
    /// Rules new since the baseline, by id.
    pub rules_added: Vec<String>,
}

impl Delta {
    /// What `--ci` fails on with a baseline.
    pub fn regressions(&self) -> usize {
        self.stopped_firing.len() + self.started_firing.len()
    }
}

/// Compare `now` against a saved `baseline`. Lines are matched by rule id,
/// kind and text, so reordering a case file changes nothing.
pub fn diff(baseline: &Run, now: &Run) -> Result<Delta, String> {
    if baseline.format != FORMAT {
        return Err(format!(
            "baseline format is `{}`, expected `{FORMAT}` (save one with --regression --json)",
            baseline.format
        ));
    }
    type Key<'a> = (&'a str, CaseKind, &'a str);
    let mut before: HashMap<Key, LineOutcome> = HashMap::new();
    for r in &baseline.rules {
        for c in &r.cases {
            before.insert((r.id.as_str(), c.kind, c.line.as_str()), c.outcome);
        }
    }
    let mut d = Delta::default();
    let ids_now: HashSet<&str> = now.rules.iter().map(|r| r.id.as_str()).collect();
    let ids_before: HashSet<&str> = baseline.rules.iter().map(|r| r.id.as_str()).collect();
    d.rules_removed = baseline
        .rules
        .iter()
        .filter(|r| !ids_now.contains(r.id.as_str()))
        .map(|r| r.id.clone())
        .collect();
    d.rules_added = now
        .rules
        .iter()
        .filter(|r| !ids_before.contains(r.id.as_str()))
        .map(|r| r.id.clone())
        .collect();
    for r in &now.rules {
        if !ids_before.contains(r.id.as_str()) {
            continue;
        }
        for c in &r.cases {
            // Shared-corpus lines are listed only when they fire, so one the
            // baseline does not list for a rule it has did not fire then.
            let was = match before.get(&(r.id.as_str(), c.kind, c.line.as_str())) {
                Some(&w) => w,
                None if matches!(c.kind, CaseKind::Benign | CaseKind::Known) => LineOutcome::NoFire,
                None => continue,
            };
            if was == c.outcome {
                continue;
            }
            let ch = Change {
                rule: r.id.clone(),
                title: r.title.clone(),
                path: r.path.clone(),
                kind: c.kind,
                source: c.source.clone(),
                line: c.line.clone(),
                before: was,
                after: c.outcome,
            };
            match c.kind.expects_fire() {
                Some(true) | None if was == LineOutcome::Fires => d.stopped_firing.push(ch),
                Some(false) if c.outcome == LineOutcome::Fires => d.started_firing.push(ch),
                Some(true) if c.outcome == LineOutcome::Fires => d.fixed.push(ch),
                Some(false) if was == LineOutcome::Fires => d.fixed.push(ch),
                _ => {}
            }
        }
    }
    // A shared-corpus line listed in the baseline (so it fired) and absent
    // now no longer fires.
    let now_index: HashSet<(&str, CaseKind, &str)> = now
        .rules
        .iter()
        .flat_map(|r| {
            r.cases
                .iter()
                .map(move |c| (r.id.as_str(), c.kind, c.line.as_str()))
        })
        .collect();
    for r in &baseline.rules {
        if !ids_now.contains(r.id.as_str()) {
            continue;
        }
        for c in &r.cases {
            if !matches!(c.kind, CaseKind::Benign | CaseKind::Known)
                || c.outcome != LineOutcome::Fires
                || now_index.contains(&(r.id.as_str(), c.kind, c.line.as_str()))
            {
                continue;
            }
            let ch = Change {
                rule: r.id.clone(),
                title: r.title.clone(),
                path: r.path.clone(),
                kind: c.kind,
                source: c.source.clone(),
                line: c.line.clone(),
                before: LineOutcome::Fires,
                after: LineOutcome::NoFire,
            };
            if c.kind == CaseKind::Known {
                d.stopped_firing.push(ch);
            } else {
                d.fixed.push(ch);
            }
        }
    }
    let order = |a: &Change, b: &Change| {
        (a.path.as_str(), a.line.as_str()).cmp(&(b.path.as_str(), b.line.as_str()))
    };
    d.stopped_firing.sort_by(order);
    d.started_firing.sort_by(order);
    d.fixed.sort_by(order);
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = r#"
title: Log Clearing
id: 11111111-1111-1111-1111-111111111111
logsource:
    product: linux
    category: process_creation
detection:
    selection:
        Image|endswith: '/shred'
        CommandLine|contains: '/var/log'
    condition: selection
"#;

    const HOST_ONLY: &str = r#"
title: Parent Is Weird
id: 22222222-2222-2222-2222-222222222222
logsource:
    product: linux
    category: process_creation
detection:
    selection:
        ParentImage|endswith: '/weird'
    condition: selection
"#;

    fn rules(texts: &[(&str, &str)]) -> feasibility::RuleSet {
        let mut set = feasibility::RuleSet::default();
        for (path, t) in texts {
            set.add_text(path, t, "linux");
        }
        set.sort();
        set
    }

    fn case(rule: &str, m: &[&str], n: &[&str]) -> CaseFile {
        CaseFile {
            rule: rule.to_string(),
            platform: None,
            matches: m.iter().map(|s| s.to_string()).collect(),
            nomatch: n.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn run(set: &feasibility::RuleSet, cases: Vec<(String, CaseFile)>, benign: &[&str]) -> Run {
        let extra: Vec<(String, String)> = benign
            .iter()
            .map(|l| ("mine".to_string(), l.to_string()))
            .collect();
        let corp = Corpora {
            benign: extra
                .iter()
                .filter_map(|(s, l)| Line::new(s.clone(), l))
                .collect(),
            known: vec![Line::new("kb-shred", "shred /var/log/syslog").unwrap()],
        };
        run_suite(
            &[(Platform::LinuxAuditd, set.rules.as_slice())],
            cases,
            Vec::new(),
            &[(Platform::LinuxAuditd, corp)],
        )
    }

    #[test]
    fn parses_case_files_and_rejects_unknown_keys() {
        let cf = parse_case_file("rule: abc\nmatch: [\"a\"]\nnomatch: [\"b\"]\n").unwrap();
        assert_eq!(cf.matches, vec!["a"]);
        assert_eq!(cf.nomatch, vec!["b"]);
        assert!(parse_case_file("rule: abc\nfires: [\"a\"]\n").is_err());
        assert!(parse_case_file("rule: ''\n").is_err());
        assert!(parse_case_file("rule: abc\nplatform: solaris\n").is_err());
    }

    #[test]
    fn match_and_nomatch_are_judged() {
        let set = rules(&[("r.yml", RULE)]);
        let id = "11111111-1111-1111-1111-111111111111";
        let r = run(
            &set,
            vec![(
                "c.yml".into(),
                case(
                    id,
                    &["shred -u /var/log/auth.log", "shred notes.txt"],
                    &["shred /var/log/x"],
                ),
            )],
            &[],
        );
        let v: Vec<_> = r.rules[0]
            .cases
            .iter()
            .map(|c| (c.kind, c.verdict))
            .collect();
        assert_eq!(
            v,
            vec![
                (CaseKind::Match, CaseVerdict::Pass),
                (CaseKind::Match, CaseVerdict::Fail),
                (CaseKind::Nomatch, CaseVerdict::Fail),
                (CaseKind::Known, CaseVerdict::Recorded),
            ]
        );
        assert_eq!(r.summary.pass, 1);
        assert_eq!(r.summary.fail, 2);
        assert_eq!(r.failures(), 2);
    }

    #[test]
    fn host_only_rules_are_undecided_not_passed() {
        let set = rules(&[("h.yml", HOST_ONLY)]);
        let id = "22222222-2222-2222-2222-222222222222";
        let r = run(
            &set,
            vec![("c.yml".into(), case(id, &["ls"], &["pwd"]))],
            &["whoami"],
        );
        assert_eq!(r.summary.pass, 0);
        assert_eq!(r.summary.fail, 0);
        assert_eq!(r.summary.undecided, 3);
        assert_eq!(r.summary.untestable_rules, 1);
        assert_eq!(r.failures(), 0);
    }

    #[test]
    fn benign_hits_fail_and_non_firing_corpus_lines_are_counted_not_listed() {
        let set = rules(&[("r.yml", RULE)]);
        let r = run(&set, Vec::new(), &["shred /var/log/old.log", "ls -la"]);
        let rr = &r.rules[0];
        assert_eq!(
            rr.tally,
            Tally {
                pass: 1,
                fail: 1,
                undecided: 0
            }
        );
        // The benign hit and the firing KB command are listed; `ls -la` is not.
        assert_eq!(rr.cases.len(), 2);
        assert!(rr.cases.iter().all(|c| c.outcome == LineOutcome::Fires));
    }

    #[test]
    fn orphan_case_files_are_problems() {
        let set = rules(&[("r.yml", RULE)]);
        let r = run(
            &set,
            vec![("gone.yml".into(), case("no-such-id", &["x"], &[]))],
            &[],
        );
        assert_eq!(r.summary.case_problems, 1);
        assert_eq!(r.case_problems[0].rule.as_deref(), Some("no-such-id"));
        assert_eq!(r.failures(), 1);
    }

    #[test]
    fn baseline_diff_finds_regressions_and_fixes() {
        let id = "11111111-1111-1111-1111-111111111111";
        let cases = || vec![("c.yml".to_string(), case(id, &["shred /var/log/a"], &[]))];
        let before = run(
            &rules(&[("r.yml", RULE)]),
            cases(),
            &["shred /var/log/old.log"],
        );

        // The edited rule no longer matches shred on /var/log, and now fires
        // on a benign line it did not before.
        let edited = RULE.replace("'/var/log'", "'/tmp'");
        let after = run(
            &rules(&[("r.yml", &edited)]),
            cases(),
            &["shred /tmp/scratch"],
        );
        let d = diff(&before, &after).unwrap();
        let stopped: Vec<_> = d.stopped_firing.iter().map(|c| c.kind).collect();
        assert!(stopped.contains(&CaseKind::Match));
        assert!(stopped.contains(&CaseKind::Known));
        assert_eq!(d.started_firing.len(), 1);
        assert_eq!(d.started_firing[0].line, "shred /tmp/scratch");
        // The old benign hit is gone: that is a fix, not a regression.
        assert!(d.fixed.iter().any(|c| c.line == "shred /var/log/old.log"));
        assert_eq!(d.regressions(), 3);

        // The same run against itself changes nothing.
        let same = diff(&after, &after).unwrap();
        assert_eq!(same.regressions(), 0);
        assert!(same.fixed.is_empty());
    }

    #[test]
    fn baseline_of_another_format_is_refused() {
        let b = Run {
            format: "something-else".into(),
            ..Run::default()
        };
        assert!(diff(&b, &Run::default()).is_err());
    }

    #[test]
    fn scaffold_writes_a_parseable_case_that_passes() {
        let (id, text) = scaffold_case(RULE, Platform::LinuxAuditd, None).unwrap();
        assert_eq!(id, "11111111-1111-1111-1111-111111111111");
        let cf = parse_case_file(&text).unwrap();
        assert!(!cf.matches.is_empty());
        let r = run(&rules(&[("r.yml", RULE)]), vec![("c.yml".into(), cf)], &[]);
        assert_eq!(r.summary.fail, 0);
        assert!(r.summary.pass >= 1);
        // A host-only rule yields no confirmed line, so no case file.
        assert!(scaffold_case(HOST_ONLY, Platform::LinuxAuditd, None).is_none());
    }
}
