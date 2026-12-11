//! `--feasibility --diff BASELINE.json`: compare a feasibility run against a
//! report saved earlier with `--feasibility --json`, and say which rules a
//! change took dead or brought back. It answers "did this config edit (or this
//! ruleset update) take anything dark?" — the question a pull request on a
//! sensor config should have to answer.
//!
//! Rules are matched by Sigma `id`, falling back to the file path for a rule
//! with no id or one whose id is shared, so a rule moved between directories
//! keeps its history.

use std::collections::{BTreeMap, BTreeSet};

use opseclint_core::feasibility::{Assessment, LoadedRule, Reason, Summary, Verdict};
use serde::{Deserialize, Serialize};

use crate::theme::{self, Painter};

/// How many rules to list under each heading in the text report.
const LIST: usize = 10;

/// The parts of a saved `--feasibility --json` report a diff needs.
#[derive(Debug, Deserialize)]
pub struct Baseline {
    pub platform: String,
    pub collection: BaselineCollection,
    pub summary: BaselineSummary,
    pub rules: Vec<BaselineRule>,
}

#[derive(Debug, Deserialize)]
pub struct BaselineCollection {
    pub kind: String,
    #[serde(default)]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
pub struct BaselineSummary {
    pub total: usize,
    pub dead: usize,
    pub live: usize,
    pub unknown: usize,
    pub not_analyzed: usize,
}

impl From<Summary> for BaselineSummary {
    fn from(s: Summary) -> Self {
        BaselineSummary {
            total: s.total,
            dead: s.dead,
            live: s.live,
            unknown: s.unknown,
            not_analyzed: s.not_analyzed,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct BaselineRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub path: String,
    pub verdict: String,
}

/// A verdict as written in a report (`dead`, `live`, `unknown`,
/// `not_analyzed`), read back.
fn parse_verdict(s: &str) -> Option<Verdict> {
    match s {
        "dead" => Some(Verdict::Dead),
        "live" => Some(Verdict::Live),
        "unknown" => Some(Verdict::Unknown),
        "not_analyzed" => Some(Verdict::NotAnalyzed),
        _ => None,
    }
}

/// Why a baseline could not be compared with this run.
#[derive(Debug)]
pub enum BaselineError {
    Platform { baseline: String, current: String },
    Sensor { baseline: String, current: String },
    Verdict { rule: String, verdict: String },
}

impl std::fmt::Display for BaselineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BaselineError::Platform { baseline, current } => write!(
                f,
                "the baseline was computed for {baseline}, this run is {current}"
            ),
            BaselineError::Sensor { baseline, current } => write!(
                f,
                "the baseline reads a {baseline} config, this run a {current} config"
            ),
            BaselineError::Verdict { rule, verdict } => {
                write!(f, "rule '{rule}' has an unrecognized verdict '{verdict}'")
            }
        }
    }
}

/// One rule in the diff.
#[derive(Debug, Clone, Serialize)]
pub struct Moved {
    pub id: String,
    pub title: String,
    pub path: String,
    /// The baseline verdict; absent for a rule the baseline did not have.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Verdict>,
    /// This run's verdict; absent for a rule this run does not have.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Verdict>,
    /// This run's reasons, for a rule that is in this run.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<Reason>,
}

/// What changed between a baseline and this run.
#[derive(Debug, Clone, Serialize)]
pub struct FeasibilityDelta {
    pub platform: String,
    pub sensor: String,
    pub baseline_files: Vec<String>,
    pub current_files: Vec<String>,
    pub before: BaselineSummary,
    pub after: BaselineSummary,
    /// In both runs, and dead now but not before. What a config change took
    /// dark.
    pub newly_dead: Vec<Moved>,
    /// In both runs, and dead before but not now.
    pub no_longer_dead: Vec<Moved>,
    /// In both runs, verdict changed, and neither side is dead.
    pub changed: Vec<Moved>,
    /// Only in this run (the ruleset grew).
    pub added: Vec<Moved>,
    /// Only in the baseline (the ruleset shrank).
    pub removed: Vec<Moved>,
}

impl FeasibilityDelta {
    /// Rules that are dead now and were not dead (or not present) before: the
    /// set `--ci` fails on.
    pub fn regressions(&self) -> usize {
        self.newly_dead.len()
            + self
                .added
                .iter()
                .filter(|m| m.after == Some(Verdict::Dead))
                .count()
    }

    pub fn is_empty(&self) -> bool {
        self.newly_dead.is_empty()
            && self.no_longer_dead.is_empty()
            && self.changed.is_empty()
            && self.added.is_empty()
            && self.removed.is_empty()
    }
}

/// The key a rule is matched on: its id when that is present and unique in
/// its report, else its path.
fn keys<'a>(rules: impl Iterator<Item = (&'a str, &'a str)> + Clone) -> Vec<String> {
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for (id, _) in rules.clone() {
        if !id.is_empty() {
            *seen.entry(id).or_default() += 1;
        }
    }
    rules
        .map(|(id, path)| {
            if !id.is_empty() && seen.get(id) == Some(&1) {
                format!("id:{id}")
            } else {
                format!("path:{path}")
            }
        })
        .collect()
}

/// Compare this run against `baseline`.
pub fn compute(
    baseline: &Baseline,
    platform: &str,
    sensor: &str,
    current_files: &[String],
    results: &[(&LoadedRule, Assessment)],
) -> Result<FeasibilityDelta, BaselineError> {
    if baseline.platform != platform {
        return Err(BaselineError::Platform {
            baseline: baseline.platform.clone(),
            current: platform.to_string(),
        });
    }
    if baseline.collection.kind != sensor {
        return Err(BaselineError::Sensor {
            baseline: baseline.collection.kind.clone(),
            current: sensor.to_string(),
        });
    }

    let base_keys = keys(
        baseline
            .rules
            .iter()
            .map(|r| (r.id.as_str(), r.path.as_str())),
    );
    let mut base: BTreeMap<String, (&BaselineRule, Verdict)> = BTreeMap::new();
    for (k, r) in base_keys.into_iter().zip(&baseline.rules) {
        let v = parse_verdict(&r.verdict).ok_or_else(|| BaselineError::Verdict {
            rule: if r.id.is_empty() {
                r.path.clone()
            } else {
                r.id.clone()
            },
            verdict: r.verdict.clone(),
        })?;
        base.insert(k, (r, v));
    }

    let curr_keys = keys(
        results
            .iter()
            .map(|(r, _)| (r.id.as_str(), r.path.as_str())),
    );
    let mut delta = FeasibilityDelta {
        platform: platform.to_string(),
        sensor: sensor.to_string(),
        baseline_files: baseline.collection.files.clone(),
        current_files: current_files.to_vec(),
        before: baseline.summary,
        after: Summary::of(results.iter().map(|(_, a)| a)).into(),
        newly_dead: Vec::new(),
        no_longer_dead: Vec::new(),
        changed: Vec::new(),
        added: Vec::new(),
        removed: Vec::new(),
    };
    let mut matched = BTreeSet::new();
    for (k, (r, a)) in curr_keys.iter().zip(results) {
        let moved = |before: Option<Verdict>| Moved {
            id: r.id.clone(),
            title: r.title.clone(),
            path: r.path.clone(),
            before,
            after: Some(a.verdict),
            reasons: a.reasons.clone(),
        };
        match base.get(k) {
            None => delta.added.push(moved(None)),
            Some((_, before)) => {
                matched.insert(k.clone());
                let before = *before;
                if before == a.verdict {
                    continue;
                }
                if a.verdict == Verdict::Dead {
                    delta.newly_dead.push(moved(Some(before)));
                } else if before == Verdict::Dead {
                    delta.no_longer_dead.push(moved(Some(before)));
                } else {
                    delta.changed.push(moved(Some(before)));
                }
            }
        }
    }
    for (k, (r, v)) in &base {
        if !matched.contains(k) {
            delta.removed.push(Moved {
                id: r.id.clone(),
                title: r.title.clone(),
                path: r.path.clone(),
                before: Some(*v),
                after: None,
                reasons: Vec::new(),
            });
        }
    }
    let by_title = |a: &Moved, b: &Moved| a.title.cmp(&b.title).then(a.path.cmp(&b.path));
    for list in [
        &mut delta.newly_dead,
        &mut delta.no_longer_dead,
        &mut delta.changed,
        &mut delta.added,
        &mut delta.removed,
    ] {
        list.sort_by(by_title);
    }
    Ok(delta)
}

pub fn render_json(delta: &FeasibilityDelta) -> String {
    serde_json::to_string_pretty(delta).expect("feasibility delta serializes")
}

fn label(v: Option<Verdict>) -> &'static str {
    v.map(Verdict::label).unwrap_or("—")
}

fn first_reason(m: &Moved) -> String {
    match m.reasons.first() {
        None => String::new(),
        Some(r) => match &r.cite {
            Some(c) => format!("{} ({c})", r.summary),
            None => r.summary.clone(),
        },
    }
}

fn refs(v: &[Moved]) -> Vec<&Moved> {
    v.iter().collect()
}

fn section(
    out: &mut String,
    p: &Painter,
    col: &str,
    heading: &str,
    blurb: &str,
    rules: &[&Moved],
    with_reason: bool,
) {
    if rules.is_empty() {
        return;
    }
    *out += &format!(
        "\n{} {}\n",
        p.bold(col, &format!("{heading} {}", rules.len())),
        p.paint(theme::COMMENT, &format!("· {blurb}"))
    );
    for m in rules.iter().take(LIST) {
        *out += &format!(
            "  {} {}  {}\n",
            p.paint(theme::FG_DIM, &m.title),
            p.paint(theme::COMMENT, &format!("({})", m.path)),
            p.paint(
                theme::COMMENT,
                &format!("{} → {}", label(m.before), label(m.after))
            ),
        );
        if with_reason {
            let why = first_reason(m);
            if !why.is_empty() {
                *out += &format!("      {}\n", p.paint(theme::FG, &why));
            }
        }
    }
    if rules.len() > LIST {
        *out += &p.paint(
            theme::COMMENT,
            &format!(
                "  … and {} more (--json lists every rule)\n",
                rules.len() - LIST
            ),
        );
    }
}

pub fn render(delta: &FeasibilityDelta, baseline_path: &str, color: bool) -> String {
    let p = Painter::new(color);
    let mut out = String::new();
    out += &format!(
        "{}{}\n{}\n",
        p.bold(theme::BLUE, "opseclint"),
        p.paint(
            theme::COMMENT,
            &format!(" · feasibility diff · {}", delta.platform)
        ),
        p.rule(60)
    );
    out += &p.paint(
        theme::COMMENT,
        &format!(
            "baseline: {baseline_path} ({})\ncurrent:  {}\n\n",
            if delta.baseline_files.is_empty() {
                "config not recorded".to_string()
            } else {
                delta.baseline_files.join(", ")
            },
            delta.current_files.join(", ")
        ),
    );

    let (b, a) = (delta.before, delta.after);
    out += &format!(
        "  {}  {}  {}\n",
        p.paint(theme::RED, &format!("DEAD {} → {}", b.dead, a.dead)),
        p.paint(theme::GREEN, &format!("LIVE {} → {}", b.live, a.live)),
        p.paint(
            theme::YELLOW,
            &format!("UNKNOWN {} → {}", b.unknown, a.unknown)
        ),
    );

    if delta.is_empty() {
        out += "\nNo rule changed verdict.\n";
        return out;
    }

    let regressions = delta.regressions();
    out += &format!(
        "\n{}\n",
        if regressions == 0 {
            p.bold(theme::GREEN, "No rule went dead.")
        } else {
            p.bold(
                theme::RED,
                &format!("{regressions} rule(s) can no longer fire that could before."),
            )
        }
    );

    section(
        &mut out,
        &p,
        theme::RED,
        "NEWLY DEAD",
        "this change took them dark",
        &refs(&delta.newly_dead),
        true,
    );
    section(
        &mut out,
        &p,
        theme::GREEN,
        "NO LONGER DEAD",
        "this change brought them back",
        &refs(&delta.no_longer_dead),
        false,
    );
    section(
        &mut out,
        &p,
        theme::YELLOW,
        "CHANGED",
        "verdict moved, neither side dead",
        &refs(&delta.changed),
        false,
    );
    let added_dead: Vec<&Moved> = delta
        .added
        .iter()
        .filter(|m| m.after == Some(Verdict::Dead))
        .collect();
    section(
        &mut out,
        &p,
        theme::RED,
        "ADDED, DEAD",
        "new to the ruleset, and dead on arrival",
        &added_dead,
        true,
    );
    let added_other = delta.added.len() - added_dead.len();
    if added_other > 0 || !delta.removed.is_empty() {
        out += &p.paint(
            theme::COMMENT,
            &format!(
                "\nRuleset: {} rule(s) added (not dead), {} removed since the baseline.\n",
                added_other,
                delta.removed.len()
            ),
        );
    }
    out += &p.paint(
        theme::COMMENT,
        "\nDEAD is a floor on both sides: a rule leaving DEAD for UNKNOWN may still never fire.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feasibility::{assess, render_json as report_json};
    use opseclint_core::feasibility::{Collection, RuleSet, auditd::AuditConfig, load_rules};

    fn rules(name: &str) -> RuleSet {
        let dir =
            std::env::temp_dir().join(format!("opseclint-fdiff-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.yml"),
            "title: Audio Capture\nid: a\nlogsource:\n  product: linux\n  service: auditd\n\
             detection:\n  sel:\n    type: EXECVE\n    a0: arecord\n  condition: sel\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b.yml"),
            "title: Passwd Read\nid: b\nlogsource:\n  product: linux\n  service: auditd\n\
             detection:\n  sel:\n    type: PATH\n    name: /etc/passwd\n  condition: sel\n",
        )
        .unwrap();
        let set = load_rules(&dir, "linux").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        set
    }

    fn baseline_from(cfg: &AuditConfig, set: &RuleSet) -> Baseline {
        let results = assess(cfg, set);
        serde_json::from_str(&report_json("linux-auditd", cfg, set, &results)).unwrap()
    }

    #[test]
    fn dropping_the_execve_rule_takes_the_execve_rule_dead() {
        let set = rules("drop");
        let before = AuditConfig::parse(
            "audit.rules",
            "-a always,exit -S execve\n-w /etc/passwd -p r\n",
        );
        let after = AuditConfig::parse("audit.rules", "-w /etc/passwd -p r\n");
        let base = baseline_from(&before, &set);
        let results = assess(&after, &set);
        let d = compute(&base, "linux-auditd", "auditd", after.files(), &results).unwrap();
        assert_eq!(d.newly_dead.len(), 1, "{d:?}");
        assert_eq!(d.newly_dead[0].id, "a");
        assert_eq!(d.newly_dead[0].before, Some(Verdict::Live));
        assert!(d.no_longer_dead.is_empty());
        assert_eq!(d.regressions(), 1);
        let text = render(&d, "base.json", false);
        assert!(text.contains("NEWLY DEAD 1"), "{text}");
        assert!(
            text.contains("Audio Capture (a.yml)  LIVE → DEAD"),
            "{text}"
        );
        assert!(
            text.contains("no audit rule produces EXECVE records"),
            "{text}"
        );
        assert!(
            text.contains("1 rule(s) can no longer fire that could before."),
            "{text}"
        );
    }

    #[test]
    fn the_reverse_change_reads_as_no_longer_dead_and_is_not_a_regression() {
        let set = rules("revive");
        let before = AuditConfig::parse("audit.rules", "-w /etc/passwd -p r\n");
        let after = AuditConfig::parse(
            "audit.rules",
            "-a always,exit -S execve\n-w /etc/passwd -p r\n",
        );
        let base = baseline_from(&before, &set);
        let results = assess(&after, &set);
        let d = compute(&base, "linux-auditd", "auditd", after.files(), &results).unwrap();
        assert_eq!(d.no_longer_dead.len(), 1);
        assert_eq!(d.regressions(), 0);
        assert!(render(&d, "b.json", false).contains("No rule went dead."));
    }

    #[test]
    fn an_identical_run_is_empty() {
        let set = rules("same");
        let cfg = AuditConfig::parse("audit.rules", "-a always,exit -S execve\n");
        let base = baseline_from(&cfg, &set);
        let results = assess(&cfg, &set);
        let d = compute(&base, "linux-auditd", "auditd", cfg.files(), &results).unwrap();
        assert!(d.is_empty());
        assert!(render(&d, "b.json", false).contains("No rule changed verdict."));
    }

    #[test]
    fn a_rule_only_in_the_baseline_is_removed_and_a_new_dead_rule_counts() {
        let set = rules("ruleset");
        let cfg = AuditConfig::parse("audit.rules", "-w /etc/passwd -p r\n");
        let mut base = baseline_from(&cfg, &set);
        // Pretend the baseline ruleset had a rule this one lacks, and lacked "a".
        base.rules.retain(|r| r.id != "a");
        base.rules.push(BaselineRule {
            id: "gone".into(),
            title: "Gone".into(),
            path: "gone.yml".into(),
            verdict: "live".into(),
        });
        let results = assess(&cfg, &set);
        let d = compute(&base, "linux-auditd", "auditd", cfg.files(), &results).unwrap();
        assert_eq!(d.removed.len(), 1);
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.added[0].after, Some(Verdict::Dead));
        assert_eq!(d.regressions(), 1);
        assert!(render(&d, "b.json", false).contains("ADDED, DEAD 1"));
    }

    #[test]
    fn a_baseline_for_another_sensor_is_refused() {
        let set = rules("sensor");
        let cfg = AuditConfig::parse("audit.rules", "-a always,exit -S execve\n");
        let mut base = baseline_from(&cfg, &set);
        base.collection.kind = "sysmon".into();
        let results = assess(&cfg, &set);
        let e = compute(&base, "linux-auditd", "auditd", cfg.files(), &results).unwrap_err();
        assert!(e.to_string().contains("sysmon"), "{e}");
    }

    #[test]
    fn rules_sharing_an_id_are_matched_by_path() {
        let k = keys(
            [
                ("x", "one.yml"),
                ("x", "two.yml"),
                ("", "three.yml"),
                ("y", "four.yml"),
            ]
            .into_iter(),
        );
        assert_eq!(
            k,
            ["path:one.yml", "path:two.yml", "path:three.yml", "id:y"]
        );
    }
}
