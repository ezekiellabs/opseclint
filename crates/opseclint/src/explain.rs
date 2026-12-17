//! `--explain`: one Sigma rule, explained — the ways it can fire, the known
//! attacker commands it catches, and what it hits in a benign corpus. The
//! analysis is `opseclint_core::explain`; this module renders it.

use opseclint_core::explain::{CorpusRun, Explanation, FieldSource, Search};
use serde::Serialize;

use crate::theme::{self, Painter};

/// How many firing lines to list per corpus before summarizing the rest.
const HITS_SHOWN: usize = 10;

/// Everything `--explain` reports.
pub struct Report {
    /// The rule's structure.
    pub explanation: Explanation,
    /// The knowledge base's representative attack commands, evaluated.
    pub known: CorpusRun,
    /// How many knowledge-base actions there were to evaluate.
    pub known_total: usize,
    /// The built-in benign corpus, evaluated.
    pub benign: CorpusRun,
    /// The caller's `--benign` corpus, evaluated, with its path.
    pub user: Option<(String, CorpusRun)>,
}

impl Report {
    /// Benign lines the rule fires on, across both corpora — what `--ci`
    /// gates on.
    pub fn false_positives(&self) -> usize {
        self.benign.fires.len() + self.user.as_ref().map_or(0, |(_, r)| r.fires.len())
    }
}

#[derive(Serialize)]
struct Json<'a> {
    rule: &'a Explanation,
    known_actions: JsonCorpus<'a>,
    benign: JsonCorpus<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_corpus: Option<JsonCorpus<'a>>,
}

#[derive(Serialize)]
struct JsonCorpus<'a> {
    source: &'a str,
    #[serde(flatten)]
    run: &'a CorpusRun,
}

/// The report as JSON.
pub fn render_json(r: &Report) -> String {
    let j = Json {
        rule: &r.explanation,
        known_actions: JsonCorpus {
            source: "knowledge-base",
            run: &r.known,
        },
        benign: JsonCorpus {
            source: "built-in",
            run: &r.benign,
        },
        user_corpus: r
            .user
            .as_ref()
            .map(|(path, run)| JsonCorpus { source: path, run }),
    };
    serde_json::to_string_pretty(&j).expect("explain report serializes")
}

fn source_tag(p: &Painter, s: FieldSource) -> String {
    let (col, word) = match s {
        FieldSource::CommandLine => (theme::GREEN, "cmdline"),
        FieldSource::Partial => (theme::YELLOW, "partial"),
        FieldSource::Host => (theme::ORANGE, "host"),
    };
    p.paint(col, &format!("[{word}]"))
}

fn render_search(out: &mut String, p: &Painter, s: &Search) {
    if !s.keywords.is_empty() || s.groups.is_empty() {
        let q = if s.keywords_all { "all of" } else { "any of" };
        let words = s
            .keywords
            .iter()
            .map(|k| format!("'{k}'"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "  {}\n      record text contains {q} {words}  {}\n",
            p.bold(theme::CYAN, &s.name),
            source_tag(p, FieldSource::CommandLine)
        ));
        return;
    }
    let alt = if s.groups.len() > 1 {
        p.paint(theme::COMMENT, "  (any one of these)")
    } else {
        String::new()
    };
    out.push_str(&format!("  {}{alt}\n", p.bold(theme::CYAN, &s.name)));
    for (gi, group) in s.groups.iter().enumerate() {
        if gi > 0 {
            out.push_str(&format!("    {}\n", p.paint(theme::COMMENT, "or")));
        }
        for (ci, c) in group.iter().enumerate() {
            let and = if ci > 0 { "and " } else { "" };
            let unsupported = if c.evaluable || c.null {
                String::new()
            } else {
                p.paint(theme::YELLOW, "  (not evaluated by opseclint)")
            };
            out.push_str(&format!(
                "      {}{}  {}{unsupported}\n",
                p.paint(theme::COMMENT, and),
                p.paint(theme::FG, &c.describe()),
                source_tag(p, c.source)
            ));
        }
    }
}

fn render_hits(out: &mut String, p: &Painter, run: &CorpusRun, label_source: bool) {
    for hit in run.fires.iter().take(HITS_SHOWN) {
        let src = if label_source {
            format!("{:<24} ", hit.source)
        } else {
            String::new()
        };
        out.push_str(&format!(
            "  {} {}{}\n",
            p.paint(theme::GREEN, "✓"),
            p.paint(theme::COMMENT, &src),
            p.paint(theme::FG, &hit.line)
        ));
    }
    if run.fires.len() > HITS_SHOWN {
        out.push_str(&format!(
            "  {}\n",
            p.paint(
                theme::COMMENT,
                &format!(
                    "… and {} more (--json lists them all)",
                    run.fires.len() - HITS_SHOWN
                )
            )
        ));
    }
}

fn tally(p: &Painter, run: &CorpusRun) -> String {
    let mut s = format!(
        "{} evaluated · {} fire · {} no-fire · {} undecided",
        run.evaluated,
        run.fires.len(),
        run.no_fire,
        run.indeterminate
    );
    if !run.missing_fields.is_empty() {
        s.push_str(&format!(" (needs {})", run.missing_fields.join(", ")));
    }
    p.paint(theme::COMMENT, &s)
}

fn render_fp(out: &mut String, p: &Painter, heading: &str, run: &CorpusRun) {
    out.push_str(&format!("\n{}\n", p.bold(theme::BLUE, heading)));
    if run.fires.is_empty() {
        out.push_str(&format!(
            "  {} {}\n",
            p.paint(theme::GREEN, "✓"),
            p.paint(theme::FG, "fires on none of it")
        ));
    } else {
        for hit in run.fires.iter().take(HITS_SHOWN) {
            out.push_str(&format!(
                "  {} {}\n",
                p.paint(theme::RED, "!"),
                p.paint(theme::FG, &hit.line)
            ));
        }
        if run.fires.len() > HITS_SHOWN {
            out.push_str(&format!(
                "  {}\n",
                p.paint(
                    theme::COMMENT,
                    &format!(
                        "… and {} more (--json lists them all)",
                        run.fires.len() - HITS_SHOWN
                    )
                )
            ));
        }
    }
    out.push_str(&format!("  {}\n", tally(p, run)));
    if run.indeterminate > 0 {
        out.push_str(&format!(
            "  {}\n",
            p.paint(
                theme::COMMENT,
                "undecided is not spared: those lines could fire once the missing fields are known"
            )
        ));
    }
}

/// The report as text.
pub fn render(r: &Report, color: bool) -> String {
    let p = Painter::new(color);
    let e = &r.explanation;
    let mut out = String::new();

    out.push_str(&format!(
        "{}{}\n",
        p.bold(theme::BLUE, "opseclint"),
        p.paint(
            theme::COMMENT,
            &format!(" · explain · {} ({})", e.title, e.id)
        )
    ));
    out.push_str(&format!("{}\n", p.rule(60)));

    let mut meta: Vec<String> = Vec::new();
    if let Some(l) = &e.level {
        meta.push(format!("level {l}"));
    }
    if let Some(s) = &e.status {
        meta.push(format!("status {s}"));
    }
    let logsource: Vec<&str> = [&e.product, &e.category, &e.service]
        .into_iter()
        .filter_map(|x| x.as_deref())
        .collect();
    if !logsource.is_empty() {
        meta.push(format!("logsource {}", logsource.join(" / ")));
    }
    let platform = match e.platform {
        opseclint_core::Platform::LinuxAuditd => "linux-auditd",
        opseclint_core::Platform::WindowsSysmon => "windows-sysmon",
        opseclint_core::Platform::MacosEs => "macos-es",
    };
    meta.push(format!("evaluated as {platform}"));
    out.push_str(&format!(
        "  {}\n",
        p.paint(theme::FG_DIM, &meta.join(" · "))
    ));
    let techniques: Vec<&str> = e
        .tags
        .iter()
        .filter_map(|t| t.strip_prefix("attack.t"))
        .collect();
    if !techniques.is_empty() {
        let ids: Vec<String> = techniques
            .iter()
            .map(|t| format!("T{}", t.to_ascii_uppercase()))
            .collect();
        out.push_str(&format!(
            "  {}\n",
            p.paint(theme::FG_DIM, &format!("ATT&CK {}", ids.join(", ")))
        ));
    }
    if let Some(d) = &e.description {
        out.push_str(&format!("  {}\n", p.paint(theme::COMMENT, d)));
    }

    out.push_str(&format!(
        "\n{}  {}\n",
        p.bold(theme::BLUE, "CONDITION"),
        p.paint(theme::FG, &e.condition)
    ));
    if e.auditd_records {
        out.push_str(&format!(
            "  {}\n",
            p.paint(
                theme::COMMENT,
                "written against auditd records (EXECVE / SYSCALL / PATH), not a process-creation event"
            )
        ));
    }

    out.push_str(&format!("\n{}\n", p.bold(theme::BLUE, "SEARCHES")));
    for s in &e.searches {
        render_search(&mut out, &p, s);
    }
    out.push_str(&format!(
        "  {}\n",
        p.paint(
            theme::COMMENT,
            "[cmdline] a command line carries it · [partial] the clause asks only about the final path segment a command line carries · [host] needs what only a sensor records"
        )
    ));

    let n = e.shapes.len();
    let ways = if e.shapes_truncated {
        format!("first {n} ways to fire")
    } else if n == 1 {
        "1 way to fire".to_string()
    } else {
        format!("{n} ways to fire")
    };
    out.push_str(&format!(
        "\n{}  {}\n",
        p.bold(theme::BLUE, "TRIGGER SHAPES"),
        p.paint(theme::COMMENT, &ways)
    ));
    if n == 0 {
        out.push_str(&format!(
            "  {}\n",
            p.paint(
                theme::YELLOW,
                "none: the condition can never be satisfied as written"
            )
        ));
    }
    for (i, s) in e.shapes.iter().enumerate() {
        let mut line = if s.requires.is_empty() {
            "(nothing required)".to_string()
        } else {
            s.requires.join(" + ")
        };
        if !s.excludes.is_empty() {
            line.push_str(&format!(", unless {}", s.excludes.join(" or ")));
        }
        out.push_str(&format!(
            "  {} {}\n",
            p.paint(theme::COMMENT, &format!("{:>2}.", i + 1)),
            p.paint(theme::FG, &line)
        ));
        if let Some(ex) = &s.example {
            out.push_str(&format!(
                "      {} {}\n",
                p.paint(theme::COMMENT, "e.g."),
                p.paint(theme::GREEN, ex)
            ));
        }
        if s.decidable_from_command_line {
            out.push_str(&format!(
                "      {}\n",
                p.paint(theme::GREEN, "decidable from a command line")
            ));
        } else {
            let mut why = Vec::new();
            if !s.host_fields.is_empty() {
                why.push(format!(
                    "needs host telemetry: {}",
                    s.host_fields.join(", ")
                ));
            }
            if !s.filter_host_fields.is_empty() {
                why.push(format!(
                    "its filters read host-only {}, so a line their command-line part matches stays undecided",
                    s.filter_host_fields.join(", ")
                ));
            }
            if !s.unevaluable_modifiers.is_empty() {
                why.push(format!(
                    "modifiers opseclint does not evaluate: {}",
                    s.unevaluable_modifiers.join(", ")
                ));
            }
            if why.is_empty() {
                why.push("asserts a field is absent".to_string());
            }
            out.push_str(&format!(
                "      {}\n",
                p.paint(theme::YELLOW, &why.join("; "))
            ));
        }
    }
    if e.shapes_truncated {
        out.push_str(&format!(
            "  {}\n",
            p.paint(
                theme::COMMENT,
                "… more shapes exist; --json lists the same first set"
            )
        ));
    }
    if !e.undefined_searches.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            p.paint(
                theme::RED,
                &format!(
                    "condition names undefined search(es): {} — these never match",
                    e.undefined_searches.join(", ")
                )
            )
        ));
    }

    out.push_str(&format!(
        "\n{}  {}\n",
        p.bold(theme::BLUE, "FIRES ON KNOWN ACTIONS"),
        p.paint(
            theme::COMMENT,
            &format!(
                "{} of {} modeled {platform} actions",
                r.known.fires.len(),
                r.known_total
            )
        )
    ));
    if r.known.fires.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            p.paint(
                theme::COMMENT,
                "none — each action is tried as its minimal representative line, so a miss is weak evidence"
            )
        ));
    } else {
        render_hits(&mut out, &p, &r.known, true);
    }

    render_fp(
        &mut out,
        &p,
        "FALSE-POSITIVE SURFACE · built-in benign corpus",
        &r.benign,
    );
    if let Some((path, run)) = &r.user {
        render_fp(
            &mut out,
            &p,
            &format!("FALSE-POSITIVE SURFACE · {path}"),
            run,
        );
    }
    if !e.falsepositives.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            p.paint(
                theme::FG_DIM,
                &format!("rule author expects: {}", e.falsepositives.join("; "))
            )
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use opseclint_core::{Platform, explain as core, kb};

    const RULE: &str = r#"
title: Shadow Read
id: 00000000-0000-0000-0000-000000000001
level: high
logsource: { product: linux, category: process_creation }
falsepositives: [Backup jobs]
tags: [attack.credential-access, attack.t1003.008]
detection:
  selection: { CommandLine|contains: '/etc/shadow' }
  build: { CommandLine|contains: 'cargo build' }
  filter: { ParentImage|endswith: '/backupd' }
  condition: (selection or build) and not filter
"#;

    fn report(user: Option<&[&str]>) -> Report {
        let ex = core::explain(RULE, Platform::LinuxAuditd).unwrap();
        let kb = kb::load(ex.platform).unwrap();
        let benign = core::run_corpus(
            &ex.rule,
            core::benign_corpus(ex.platform)
                .iter()
                .map(|l| ("benign".to_string(), (*l).to_string())),
            ex.platform,
        );
        let user = user.map(|lines| {
            (
                "mine.txt".to_string(),
                core::run_corpus(
                    &ex.rule,
                    lines
                        .iter()
                        .map(|l| ("mine.txt:1".to_string(), l.to_string())),
                    ex.platform,
                ),
            )
        });
        Report {
            known: core::known_actions(&ex.rule, &kb, ex.platform),
            known_total: kb.entries.len(),
            benign,
            user,
            explanation: ex,
        }
    }

    #[test]
    fn text_report_has_every_section() {
        let r = report(None);
        let text = render(&r, false);
        for heading in [
            "CONDITION",
            "SEARCHES",
            "TRIGGER SHAPES  2 ways to fire",
            "FIRES ON KNOWN ACTIONS",
            "FALSE-POSITIVE SURFACE · built-in benign corpus",
            "rule author expects: Backup jobs",
            "ATT&CK T1003.008",
        ] {
            assert!(text.contains(heading), "missing {heading:?} in:\n{text}");
        }
        assert!(!text.contains('\x1b'), "no color when asked for none");
    }

    #[test]
    fn a_benign_firing_is_a_false_positive_the_ci_gate_counts() {
        // `cargo build --release` is in the built-in corpus; the filter's
        // ParentImage cannot be known, so it is undecided, not a firing.
        let r = report(None);
        assert_eq!(r.false_positives(), 0);
        assert!(r.benign.indeterminate > 0);

        let r = report(Some(&["cat /etc/shadow"]));
        assert_eq!(r.false_positives(), 0, "undecided again: the filter");
        let text = render(&r, false);
        assert!(text.contains("FALSE-POSITIVE SURFACE · mine.txt"));
        assert!(text.contains("undecided is not spared"));
    }

    #[test]
    fn a_rule_without_a_host_filter_fires_on_benign_lines_and_says_so() {
        let ex = core::explain(
            "title: Any Build\nid: x\nlogsource: { product: linux }\ndetection:\n  s: { CommandLine|contains: 'build' }\n  condition: s\n",
            Platform::LinuxAuditd,
        )
        .unwrap();
        let benign = core::run_corpus(
            &ex.rule,
            core::benign_corpus(ex.platform)
                .iter()
                .map(|l| ("benign".to_string(), (*l).to_string())),
            ex.platform,
        );
        let r = Report {
            known: core::CorpusRun::default(),
            known_total: 0,
            benign,
            user: None,
            explanation: ex,
        };
        assert!(
            r.false_positives() >= 2,
            "cargo build, docker build, npm run build"
        );
        assert!(render(&r, false).contains("! cargo build --release"));
    }

    #[test]
    fn json_report_round_trips() {
        let r = report(Some(&["ls"]));
        let v: serde_json::Value = serde_json::from_str(&render_json(&r)).unwrap();
        assert_eq!(v["rule"]["title"], "Shadow Read");
        assert_eq!(v["rule"]["platform"], "linux-auditd");
        assert_eq!(v["rule"]["shapes"].as_array().unwrap().len(), 2);
        assert_eq!(v["benign"]["source"], "built-in");
        assert_eq!(v["user_corpus"]["source"], "mine.txt");
        assert!(v["known_actions"]["evaluated"].as_u64().unwrap() > 0);
    }
}
