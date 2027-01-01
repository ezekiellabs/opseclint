//! `--lint`: static analysis of Sigma rules. The analysis is
//! `opseclint_core::lint`; this module renders it.

use opseclint_core::lint::{Check, Run, Severity};

use crate::theme::{self, Painter};

/// How many findings to list per check before summarizing the rest.
const PER_CHECK: usize = 20;

fn color(s: Severity) -> &'static str {
    match s {
        Severity::Error => theme::RED,
        Severity::Warning => theme::YELLOW,
        Severity::Info => theme::CYAN,
    }
}

/// The run as a terminal report: a summary, then findings grouped by check.
pub fn render(run: &Run, on: bool) -> String {
    let p = Painter::new(on);
    let s = &run.summary;
    let mut out = format!(
        "{}{}\n{}\n {} rules linted\n {}  {}  {}\n",
        p.bold(theme::BLUE, "opseclint"),
        p.paint(theme::COMMENT, " · lint"),
        p.rule(60),
        s.rules,
        p.paint(theme::RED, &format!("{} error", s.errors)),
        p.paint(theme::YELLOW, &format!("{} warning", s.warnings)),
        p.paint(theme::CYAN, &format!("{} info", s.info)),
    );
    for check in Check::ALL {
        let found: Vec<_> = run.findings.iter().filter(|f| f.check == check).collect();
        if found.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "\n {}\n",
            p.bold(
                color(check.severity()),
                &format!("{} ({})", check.name(), found.len())
            )
        ));
        for f in found.iter().take(PER_CHECK) {
            out.push_str(&format!(
                "   {}\n     {}\n     {}\n",
                p.paint(theme::FG, &f.title),
                f.message,
                p.paint(theme::COMMENT, &f.path),
            ));
            if let Some(other) = &f.other {
                out.push_str(&format!(
                    "     {}\n",
                    p.paint(theme::COMMENT, &format!("↳ {other}"))
                ));
            }
        }
        if found.len() > PER_CHECK {
            out.push_str(&format!(
                "   {}\n",
                p.paint(
                    theme::COMMENT,
                    &format!("… {} more (--json lists all)", found.len() - PER_CHECK)
                )
            ));
        }
    }

    let mut notes = Vec::new();
    if s.not_analyzed > 0 {
        notes.push(format!(
            "{} rule(s) have logic that could not be analyzed; only their tags and syntax were checked",
            s.not_analyzed
        ));
    }
    if s.fields_unchecked > 0 {
        notes.push(format!(
            "{} rule(s) read a log source with no field list here, so their fields were not checked",
            s.fields_unchecked
        ));
    }
    if s.layered > 0 {
        notes.push(format!(
            "{} rule(s) are covered by a broader rule at a lower level: layering, not reported",
            s.layered
        ));
    }
    if s.exclusion_only > 0 {
        notes.push(format!(
            "{} rule(s) select everything and exclude what is normal: only as good as the exclusions",
            s.exclusion_only
        ));
    }
    if s.unreadable > 0 {
        notes.push(format!(
            "{} document(s) did not parse or held no rule",
            s.unreadable
        ));
    }
    notes.push(
        "No finding is not proof a rule works. `sigma check` covers metadata and style.".into(),
    );
    out.push('\n');
    for n in notes {
        out.push_str(&format!(" {}\n", p.paint(theme::COMMENT, &n)));
    }
    out
}

/// The run as JSON.
pub fn render_json(run: &Run) -> String {
    serde_json::to_string_pretty(run).expect("lint report serializes")
}
