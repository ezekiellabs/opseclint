//! `--regression`: run a Sigma ruleset against labeled command lines. The
//! analysis is `opseclint_core::regression`; this module renders it.

use opseclint_core::regression::{CaseKind, Change, Delta, LineOutcome, Run};
use serde::Serialize;

use crate::theme::{self, Painter};

/// How many failing lines to list per rule before summarizing the rest.
const PER_RULE: usize = 8;
/// How many changes to list per section of a baseline comparison.
const PER_SECTION: usize = 50;

fn kind_word(k: CaseKind) -> &'static str {
    match k {
        CaseKind::Match => "match",
        CaseKind::Nomatch => "nomatch",
        CaseKind::Benign => "benign",
        CaseKind::Known => "known",
    }
}

fn outcome_word(o: LineOutcome) -> &'static str {
    match o {
        LineOutcome::Fires => "FIRES",
        LineOutcome::NoFire => "NO-FIRE",
        LineOutcome::Indeterminate => "INDETERMINATE",
    }
}

fn header(out: &mut String, p: &Painter, what: &str) {
    out.push_str(&format!(
        "{}{}\n{}\n",
        p.bold(theme::BLUE, "opseclint"),
        p.paint(theme::COMMENT, &format!(" · {what}")),
        p.rule(60)
    ));
}

fn summary_lines(out: &mut String, p: &Painter, run: &Run) {
    let s = &run.summary;
    out.push_str(&format!(
        " {} rules run, {} with case files\n",
        s.rules, s.rules_with_cases
    ));
    out.push_str(&format!(
        " {}  {}  {}\n",
        p.paint(theme::GREEN, &format!("{} pass", s.pass)),
        p.paint(
            if s.fail > 0 {
                theme::RED
            } else {
                theme::COMMENT
            },
            &format!("{} fail", s.fail)
        ),
        p.paint(theme::YELLOW, &format!("{} undecided", s.undecided)),
    ));
    if s.untestable_rules > 0 {
        out.push_str(&format!(
            " {}\n",
            p.paint(
                theme::YELLOW,
                &format!(
                    "{} rule(s) could not be decided on any line: they key on fields a command line does not carry, so they were not tested",
                    s.untestable_rules
                )
            )
        ));
    }
    if s.case_problems > 0 {
        out.push_str(&format!(
            " {}\n",
            p.paint(
                theme::RED,
                &format!("{} case file(s) could not be used", s.case_problems)
            )
        ));
    }
}

/// The run as a terminal report: a summary, then failures grouped by rule.
pub fn render(run: &Run, color: bool) -> String {
    let p = Painter::new(color);
    let mut out = String::new();
    header(&mut out, &p, "regression");
    summary_lines(&mut out, &p, run);

    for r in run.rules.iter().filter(|r| r.failures().next().is_some()) {
        out.push_str(&format!(
            "\n {} {}\n   {}\n",
            p.paint(theme::RED, "✗"),
            p.bold(theme::FG, &r.title),
            p.paint(theme::COMMENT, &format!("{} · {}", r.path, r.id))
        ));
        let fails: Vec<_> = r.failures().collect();
        for c in fails.iter().take(PER_RULE) {
            let expect = if c.kind == CaseKind::Match {
                "should fire, did not"
            } else {
                "should not fire, did"
            };
            out.push_str(&format!(
                "   {} {}  {}\n     {}\n",
                p.paint(theme::ORANGE, &format!("[{}]", kind_word(c.kind))),
                p.paint(theme::FG, &c.line),
                p.paint(theme::COMMENT, expect),
                p.paint(theme::COMMENT, &c.source),
            ));
        }
        if fails.len() > PER_RULE {
            out.push_str(&format!(
                "   {}\n",
                p.paint(
                    theme::COMMENT,
                    &format!("… {} more", fails.len() - PER_RULE)
                )
            ));
        }
    }

    for cp in &run.case_problems {
        out.push_str(&format!(
            "\n {} {}\n   {}\n",
            p.paint(theme::RED, "✗"),
            p.bold(theme::FG, &cp.file),
            p.paint(
                theme::COMMENT,
                &match &cp.rule {
                    Some(id) => format!("rule {id}: {}", cp.problem),
                    None => cp.problem.clone(),
                }
            )
        ));
    }

    out.push_str(&format!(
        "\n{}\n",
        p.paint(
            theme::COMMENT,
            "Undecided is not a pass: a command line cannot settle a rule keyed on host-only fields. \
             A passing suite proves only the cases written."
        )
    ));
    out
}

/// The run as JSON: the format a later `--baseline` reads.
pub fn render_json(run: &Run) -> String {
    serde_json::to_string_pretty(run).expect("regression report serializes")
}

fn render_changes(out: &mut String, p: &Painter, title: &str, col: &str, changes: &[Change]) {
    if changes.is_empty() {
        return;
    }
    out.push_str(&format!(
        "\n {}\n",
        p.bold(col, &format!("{title} ({})", changes.len()))
    ));
    for c in changes.iter().take(PER_SECTION) {
        out.push_str(&format!(
            "   {} {}\n     {}\n",
            p.paint(theme::ORANGE, &format!("[{}]", kind_word(c.kind))),
            p.paint(theme::FG, &c.line),
            p.paint(
                theme::COMMENT,
                &format!(
                    "{} · {} → {} · {} ({})",
                    c.title,
                    outcome_word(c.before),
                    outcome_word(c.after),
                    c.path,
                    c.source
                )
            ),
        ));
    }
    if changes.len() > PER_SECTION {
        out.push_str(&format!(
            "   {}\n",
            p.paint(
                theme::COMMENT,
                &format!("… {} more", changes.len() - PER_SECTION)
            )
        ));
    }
}

/// A baseline comparison as a terminal report.
pub fn render_delta(run: &Run, d: &Delta, baseline: &str, color: bool) -> String {
    let p = Painter::new(color);
    let mut out = String::new();
    header(&mut out, &p, &format!("regression vs {baseline}"));
    summary_lines(&mut out, &p, run);
    out.push_str(&format!(
        " {} regression(s), {} fixed, {} rule(s) added, {} removed\n",
        d.regressions(),
        d.fixed.len(),
        d.rules_added.len(),
        d.rules_removed.len()
    ));
    render_changes(
        &mut out,
        &p,
        "Stopped firing",
        theme::RED,
        &d.stopped_firing,
    );
    render_changes(
        &mut out,
        &p,
        "Started firing on benign input",
        theme::RED,
        &d.started_firing,
    );
    render_changes(&mut out, &p, "Fixed", theme::GREEN, &d.fixed);
    if !d.rules_removed.is_empty() {
        out.push_str(&format!(
            "\n {}\n",
            p.bold(
                theme::YELLOW,
                &format!("Rules removed ({})", d.rules_removed.len())
            )
        ));
        for id in d.rules_removed.iter().take(PER_SECTION) {
            out.push_str(&format!("   {}\n", p.paint(theme::COMMENT, id)));
        }
    }
    out
}

#[derive(Serialize)]
struct DeltaJson<'a> {
    baseline: &'a str,
    summary: &'a opseclint_core::regression::Summary,
    regressions: usize,
    #[serde(flatten)]
    delta: &'a Delta,
}

/// A baseline comparison as JSON.
pub fn render_delta_json(run: &Run, d: &Delta, baseline: &str) -> String {
    serde_json::to_string_pretty(&DeltaJson {
        baseline,
        summary: &run.summary,
        regressions: d.regressions(),
        delta: d,
    })
    .expect("regression delta serializes")
}
