//! `--feasibility`: which rules in a ruleset can never fire, given what the
//! host collects. The analysis is `opseclint_core::feasibility`; this module
//! renders it.

use std::collections::{BTreeMap, BTreeSet};

use opseclint_core::feasibility::{
    Assessment, LoadedRule, Reason, RuleSet, Summary, Verdict, auditd::AuditConfig,
};
use serde::Serialize;

use crate::theme::{self, Painter};

/// How many rule titles to list under each cause in the text report.
const TITLES_PER_CAUSE: usize = 5;

#[derive(Serialize)]
struct JsonRule<'a> {
    id: &'a str,
    title: &'a str,
    level: &'a str,
    path: &'a str,
    logsource: &'a opseclint_core::feasibility::LogSource,
    verdict: Verdict,
    reasons: &'a [Reason],
}

#[derive(Serialize)]
struct JsonWarning<'a> {
    file: &'a str,
    line: usize,
    message: &'a str,
}

#[derive(Serialize)]
struct JsonReport<'a> {
    platform: &'a str,
    collection: JsonCollection<'a>,
    ruleset: JsonRuleset,
    summary: Summary,
    rules: Vec<JsonRule<'a>>,
}

#[derive(Serialize)]
struct JsonCollection<'a> {
    kind: &'static str,
    files: &'a [String],
    rules: usize,
    warnings: Vec<JsonWarning<'a>>,
    /// Filtered `never` / `exclude` rules: not evaluated, never used.
    unmodeled_filters: Vec<String>,
}

#[derive(Serialize)]
struct JsonRuleset {
    files_scanned: usize,
    unreadable: usize,
    rules: usize,
}

/// Assessments in rule order.
pub fn assess<'r>(cfg: &AuditConfig, set: &'r RuleSet) -> Vec<(&'r LoadedRule, Assessment)> {
    opseclint_core::feasibility::auditd::assess_all(cfg, &set.rules)
}

fn summary(results: &[(&LoadedRule, Assessment)]) -> Summary {
    Summary::of(results.iter().map(|(_, a)| a))
}

/// Count of rules proven dead.
pub fn dead_count(results: &[(&LoadedRule, Assessment)]) -> usize {
    results
        .iter()
        .filter(|(_, a)| a.verdict == Verdict::Dead)
        .count()
}

pub fn render_json(
    platform: &str,
    cfg: &AuditConfig,
    set: &RuleSet,
    results: &[(&LoadedRule, Assessment)],
) -> String {
    let summary = summary(results);
    let report = JsonReport {
        platform,
        collection: JsonCollection {
            kind: "auditd",
            files: &cfg.files,
            rules: cfg.rule_count(),
            warnings: cfg
                .warnings
                .iter()
                .map(|(c, m)| JsonWarning {
                    file: &c.file,
                    line: c.line,
                    message: m,
                })
                .collect(),
            unmodeled_filters: cfg
                .unmodeled_filters()
                .iter()
                .map(|c| c.to_string())
                .collect(),
        },
        ruleset: JsonRuleset {
            files_scanned: set.files_scanned,
            unreadable: set.unreadable,
            rules: set.rules.len(),
        },
        summary,
        rules: results
            .iter()
            .map(|(r, a)| JsonRule {
                id: &r.id,
                title: &r.title,
                level: &r.level,
                path: &r.path,
                logsource: &r.logsource,
                verdict: a.verdict,
                reasons: &a.reasons,
            })
            .collect(),
    };
    serde_json::to_string_pretty(&report).expect("feasibility report serializes")
}

/// One cause: the rules it applies to, and the config lines behind it.
struct Cause<'r> {
    summary: String,
    rules: Vec<&'r LoadedRule>,
    cites: BTreeSet<String>,
}

/// Rules grouped by cause summary, biggest group first. The same summary from
/// different config lines is one cause; its lines are listed with it.
fn by_cause<'r>(results: &[(&'r LoadedRule, Assessment)], verdict: Verdict) -> Vec<Cause<'r>> {
    let mut groups: BTreeMap<String, Cause<'r>> = BTreeMap::new();
    for (r, a) in results.iter().filter(|(_, a)| a.verdict == verdict) {
        let mut seen = BTreeSet::new();
        for reason in &a.reasons {
            let c = groups
                .entry(reason.summary.clone())
                .or_insert_with(|| Cause {
                    summary: reason.summary.clone(),
                    rules: Vec::new(),
                    cites: BTreeSet::new(),
                });
            if let Some(cite) = &reason.cite {
                c.cites.insert(cite.to_string());
            }
            if seen.insert(reason.summary.clone()) {
                c.rules.push(r);
            }
        }
    }
    let mut v: Vec<_> = groups.into_values().collect();
    v.sort_by(|a, b| {
        b.rules
            .len()
            .cmp(&a.rules.len())
            .then(a.summary.cmp(&b.summary))
    });
    v
}

fn cite_note(cites: &BTreeSet<String>) -> String {
    match cites.len() {
        0 => String::new(),
        1 => format!(" ({})", cites.iter().next().unwrap()),
        n => format!(" ({n} config lines, e.g. {})", cites.iter().next().unwrap()),
    }
}

pub fn render(
    platform: &str,
    cfg: &AuditConfig,
    set: &RuleSet,
    results: &[(&LoadedRule, Assessment)],
    color: bool,
) -> String {
    let p = Painter::new(color);
    let mut out = String::new();
    let s = summary(results);
    let not_analyzed = s.not_analyzed;
    let analyzed = s.total - s.not_analyzed;

    out += &format!(
        "{}{}\n{}\n",
        p.bold(theme::BLUE, "opseclint"),
        p.paint(
            theme::COMMENT,
            &format!(" · detection feasibility · {platform}")
        ),
        p.rule(60)
    );
    out += &p.paint(
        theme::COMMENT,
        &format!(
            "collection: {} auditd rule(s) from {} file(s)\nruleset:    {} rule(s) from {} file(s){}\n\n",
            cfg.rule_count(),
            cfg.files.len(),
            set.rules.len(),
            set.files_scanned,
            if set.unreadable > 0 {
                format!(", {} document(s) unreadable", set.unreadable)
            } else {
                String::new()
            }
        ),
    );

    if analyzed == 0 {
        out += "No rules in this ruleset read auditd records, so nothing was checked.\n";
    } else {
        out += &format!(
            "{} {} of {} auditd rule(s) can never fire with this config.\n",
            p.bold(theme::FG, "At least"),
            p.bold(theme::RED, &s.dead.to_string()),
            analyzed
        );
        out += &format!(
            "  {}  {}  {}\n",
            p.paint(theme::RED, &format!("DEAD {}", s.dead)),
            p.paint(theme::GREEN, &format!("LIVE {}", s.live)),
            p.paint(theme::YELLOW, &format!("UNKNOWN {}", s.unknown)),
        );
    }
    if not_analyzed > 0 {
        out += &p.paint(
            theme::COMMENT,
            &format!(
                "  {not_analyzed} other rule(s) were not analyzed: this config does not describe their log source.\n"
            ),
        );
    }

    let sections = [
        (
            Verdict::Dead,
            theme::RED,
            "provably cannot fire — what the config never produces",
        ),
        (
            Verdict::Unknown,
            theme::YELLOW,
            "might fire — only through filtered collection",
        ),
        (Verdict::NotAnalyzed, theme::COMMENT, "not checked"),
    ];
    for (verdict, col, blurb) in sections {
        let groups = by_cause(results, verdict);
        if groups.is_empty() {
            continue;
        }
        out += &format!(
            "\n{} {}\n",
            p.bold(col, verdict.label()),
            p.paint(theme::COMMENT, &format!("· {blurb}"))
        );
        for Cause {
            summary,
            rules,
            cites,
        } in groups
        {
            out += &format!(
                "  {:>4}  {}{}\n",
                p.paint(col, &rules.len().to_string()),
                p.paint(theme::FG, &summary),
                p.paint(theme::COMMENT, &cite_note(&cites))
            );
            if verdict == Verdict::NotAnalyzed {
                continue;
            }
            for r in rules.iter().take(TITLES_PER_CAUSE) {
                out += &format!(
                    "        {} {}\n",
                    p.paint(theme::FG_DIM, &r.title),
                    p.paint(theme::COMMENT, &format!("({})", r.path))
                );
            }
            if rules.len() > TITLES_PER_CAUSE {
                out += &p.paint(
                    theme::COMMENT,
                    &format!(
                        "        … and {} more (--json lists every rule)\n",
                        rules.len() - TITLES_PER_CAUSE
                    ),
                );
            }
        }
    }

    let unmodeled = cfg.unmodeled_filters();
    if !unmodeled.is_empty() {
        out += &p.paint(
            theme::COMMENT,
            &format!(
                "\n{} filtered never/exclude rule(s) were not evaluated against rule content \
                 (they drop a slice of events, e.g. {}); they never change a verdict.\n",
                unmodeled.len(),
                unmodeled[0]
            ),
        );
    }

    if !cfg.warnings.is_empty() {
        out += &format!(
            "\n{} {}\n",
            p.bold(theme::ORANGE, "WARNINGS"),
            p.paint(
                theme::COMMENT,
                "· config lines not understood (never used as evidence a rule is dead)"
            )
        );
        for (c, m) in &cfg.warnings {
            out += &format!("  {}  {}\n", p.paint(theme::COMMENT, &c.to_string()), m);
        }
    }

    out += &p.paint(
        theme::COMMENT,
        "\nDEAD is a floor, not an exact count: anything this analysis cannot prove is UNKNOWN.\n\
         LIVE means the records a rule needs are collected, not that it will fire.\n\
         A rule can be listed under more than one cause.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use opseclint_core::feasibility::load_rules;

    /// `name` keeps each test in its own directory: tests run in parallel, and
    /// a shared one is removed by whichever test finishes first.
    fn fixture_rules(name: &str) -> RuleSet {
        let dir =
            std::env::temp_dir().join(format!("opseclint-feas-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("a.yml"),
            "title: Audio Capture\nid: a\nlogsource:\n  product: linux\n  service: auditd\n\
             detection:\n  sel:\n    type: EXECVE\n    a0: arecord\n  condition: sel\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b.yml"),
            "title: Netcat\nid: b\nlogsource:\n  product: linux\n  category: process_creation\n\
             detection:\n  sel:\n    Image|endswith: /nc\n  condition: sel\n",
        )
        .unwrap();
        let set = load_rules(&dir, "linux").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        set
    }

    #[test]
    fn text_report_leads_with_the_floor_and_groups_by_cause() {
        let set = fixture_rules("text");
        let cfg = AuditConfig::parse("audit.rules", "-D\n-w /etc/passwd -p wa\n");
        let results = assess(&cfg, &set);
        let text = render("linux-auditd", &cfg, &set, &results, false);
        assert!(
            text.contains("At least 1 of 1 auditd rule(s) can never fire"),
            "{text}"
        );
        assert!(
            text.contains("no audit rule produces EXECVE records"),
            "{text}"
        );
        assert!(text.contains("Audio Capture (a.yml)"), "{text}");
        assert!(text.contains("1 other rule(s) were not analyzed"), "{text}");
        assert_eq!(dead_count(&results), 1);
    }

    #[test]
    fn json_report_lists_every_rule_with_its_verdict() {
        let set = fixture_rules("json");
        let cfg = AuditConfig::parse("audit.rules", "-a always,exit -S execve\n");
        let results = assess(&cfg, &set);
        let v: serde_json::Value =
            serde_json::from_str(&render_json("linux-auditd", &cfg, &set, &results)).unwrap();
        assert_eq!(v["summary"]["live"], 1);
        assert_eq!(v["summary"]["not_analyzed"], 1);
        assert_eq!(v["summary"]["total"], 2);
        assert_eq!(v["rules"].as_array().unwrap().len(), 2);
        assert_eq!(v["rules"][0]["verdict"], "live");
        assert_eq!(v["rules"][1]["verdict"], "not_analyzed");
    }
}
