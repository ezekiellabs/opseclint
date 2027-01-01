//! opseclint: A detection-coverage analyzer for Linux/auditd,
//! Windows/Sysmon, and macOS/Endpoint Security.
//!
//! Point it at a command, a script, or a playbook and it statically resolves
//! each action to the ATT&CK technique(s) it implements, the host telemetry it
//! emits, and the detections that would fire. With a detectability score.
//! It answers "what would a defender see?", to help red/purple teams and
//! detection engineers reason about coverage. It does not recommend evasions.

//! The analysis itself lives in `opseclint-core`; this crate is the CLI over
//! it — argument parsing, the rendered report, and the knowledge-base tooling
//! (`--scaffold`, `--verify-detections`, `--coverage-gaps`) that maintains it.

mod coverage;
mod diff;
mod explain;
mod feasibility;
mod feasibility_diff;
mod lint;
mod navigator;
mod regression;
mod report;
mod sarif;
mod scaffold;
mod theme;
mod verify;

use opseclint_core::{analyzer, edr, kb, model, parser, sigma, sigma_eval, telemetry};

use std::io::{IsTerminal, Read, Write};
use std::process::ExitCode;

use clap::Parser;

/// Detection-coverage analyzer: shell actions -> ATT&CK -> telemetry -> detections.
#[derive(Parser, Debug)]
#[command(name = "opseclint", version, about, long_about = None)]
struct Cli {
    /// Path to a script or playbook to analyze. Reads stdin if omitted and
    /// --command is not given.
    path: Option<String>,

    /// Analyze a single command string instead of a file.
    #[arg(short, long)]
    command: Option<String>,

    /// Ingest recorded host telemetry (the events a sensor actually logged) and
    /// map it back to techniques, detectability, and coverage — the complement
    /// to the predictive mode. Currently Windows Sysmon Event ID 1 (Process
    /// Create), as a JSON array of events or JSONL. Honors --json / --sarif /
    /// --navigator / --edr like any other input.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["command", "path", "check_rule", "verify_detections"],
        help_heading = "Ingest"
    )]
    telemetry: Option<String>,

    /// Format of the --telemetry file.
    #[arg(long, value_enum, default_value = "sysmon", help_heading = "Ingest")]
    format: telemetry::Format,

    /// `passwd`-format file mapping numeric uids to names, so ingested telemetry
    /// with a numeric uid (auditd) resolves the `User` field. Without it, a
    /// numeric uid is left unresolved rather than guessed.
    #[arg(long, value_name = "FILE", help_heading = "Ingest")]
    users: Option<String>,

    /// Target platform / telemetry model.
    #[arg(long, value_enum, default_value = "linux-auditd")]
    platform: kb::Platform,

    /// Only report findings at or above this detectability score (0-100).
    #[arg(long, default_value_t = 0, help_heading = "Filtering")]
    min: u8,

    /// Emit machine-readable JSON instead of a terminal report.
    #[arg(long, help_heading = "Output")]
    json: bool,

    /// Emit SARIF 2.1.0 (for GitHub code scanning / SARIF-aware tools).
    #[arg(long, conflicts_with = "json", help_heading = "Output")]
    sarif: bool,

    /// Emit an ATT&CK Navigator layer (JSON) of the techniques surfaced, scored
    /// by detectability. With --feasibility, scores each technique by the share
    /// of its checked rules not proven dead (0 = all dead). Import at
    /// mitre-attack.github.io/attack-navigator.
    #[arg(long, conflicts_with_all = ["json", "sarif", "diff", "coverage_gaps", "check_rule"], help_heading = "Output")]
    navigator: bool,

    /// Force-disable ANSI color (color is auto-disabled when not a TTY).
    #[arg(long, help_heading = "Output")]
    no_color: bool,

    /// CI gate: exit non-zero if any finding's detectability is >= --threshold
    /// (or, with --coverage-gaps, if any gap is found).
    #[arg(long, help_heading = "CI gate")]
    ci: bool,

    /// Detectability threshold used by --ci (0-100).
    #[arg(long, default_value_t = 50, help_heading = "CI gate")]
    threshold: u8,

    /// Map each finding's telemetry to the sensor events major EDRs surface.
    /// Give a vendor (crowdstrike, defender, sentinelone, elastic) or omit the
    /// value for all four.
    #[arg(
        long,
        value_enum,
        value_name = "VENDOR",
        num_args = 0..=1,
        default_missing_value = "all",
        help_heading = "EDR"
    )]
    edr: Option<edr::Vendor>,

    /// Enrich findings with real rules from a SigmaHQ checkout (directory of
    /// Sigma YAML). Matched by ATT&CK technique; platform-relevant rules only.
    #[arg(long, value_name = "DIR", help_heading = "Sigma")]
    sigma: Option<String>,

    /// Disable the on-disk Sigma index cache (always re-parse the ruleset).
    #[arg(long, help_heading = "Sigma")]
    no_sigma_cache: bool,

    /// Record the ruleset revision this run was computed against (typically a
    /// SigmaHQ commit SHA), stamping it into `--verify-detections --json` so a
    /// saved baseline says which ruleset produced it. Deliberately not derived
    /// from the checkout: `--sigma` may point at any directory, and a guessed
    /// provenance committed into a baseline is worse than none at all.
    /// Scoped to --verify-detections, which is the only mode that records it:
    /// anywhere else the flag would parse, be ignored, and leave the caller
    /// believing a provenance had been captured. (That mode already requires
    /// --sigma, so this is the stricter of the two constraints, not a weaker
    /// one.)
    #[arg(
        long,
        value_name = "REF",
        requires = "verify_detections",
        help_heading = "Sigma"
    )]
    sigma_ref: Option<String>,

    /// Evaluate the input against a single Sigma rule's detection logic and
    /// print, per command, whether it FIRES / NO-FIRE / INDETERMINATE.
    #[arg(
        long,
        value_name = "RULE.yml",
        conflicts_with_all = ["json", "sarif", "coverage_gaps"],
        help_heading = "Modes"
    )]
    check_rule: Option<String>,

    /// Explain one Sigma rule: the ways its condition can be satisfied (and
    /// which fields each needs that a command line cannot carry), the
    /// knowledge base's attack commands it fires on, and what it hits in a
    /// built-in benign corpus. The platform comes from the rule's
    /// logsource.product, else --platform. Honors --json; with --ci, fails
    /// when the rule fires on any benign line.
    #[arg(
        long,
        value_name = "RULE.yml",
        conflicts_with_all = [
            "command", "path", "telemetry", "check_rule", "coverage_gaps", "scaffold",
            "verify_detections", "feasibility", "diff", "sarif", "navigator", "sigma",
        ],
        help_heading = "Modes"
    )]
    explain: Option<String>,

    /// With --explain: a file of your own known-benign command lines (one per
    /// line, `#` comments allowed) to measure the rule's false-positive
    /// surface against, alongside the built-in corpus.
    #[arg(long, value_name = "FILE", help_heading = "Modes")]
    benign: Option<String>,

    /// Regression-test the rules in --sigma against labeled command lines:
    /// case files in --cases (YAML: `rule:` a Sigma id, `match:` lines it must
    /// fire on, `nomatch:` lines it must not), the built-in benign corpus plus
    /// --benign, and the knowledge base's attack commands. Each judged line
    /// is PASS, FAIL, or UNDECIDED (the rule keys on a field a command line
    /// cannot carry). Honors --json; with --ci, fails on any FAIL or unusable
    /// case file, or with --baseline, on any regression since that report.
    #[arg(
        long,
        requires = "sigma",
        conflicts_with_all = [
            "command", "path", "telemetry", "check_rule", "coverage_gaps", "scaffold",
            "verify_detections", "feasibility", "diff", "sarif", "navigator", "explain",
        ],
        help_heading = "Modes"
    )]
    regression: bool,

    /// With --regression: a directory of case files (`*.yml`, recursive).
    /// Optional; without it every rule still runs against the benign corpus
    /// and the knowledge base's attack commands.
    #[arg(
        long,
        value_name = "DIR",
        requires = "regression",
        help_heading = "Modes"
    )]
    cases: Option<String>,

    /// With --regression: write a starter case file into --cases for each rule
    /// that has none, from the example lines --explain confirms fire and the
    /// knowledge base's attack commands it catches. Never overwrites a file.
    #[arg(long, requires_all = ["regression", "cases"], conflicts_with = "baseline", help_heading = "Modes")]
    init: bool,

    /// With --regression: compare against a report saved with
    /// --regression --json, listing lines a rule stopped firing on and benign
    /// lines it started firing on. With --ci, fails on any such regression
    /// rather than on every failing case.
    #[arg(
        long,
        value_name = "REPORT.json",
        requires = "regression",
        help_heading = "Modes"
    )]
    baseline: Option<String>,

    /// Lint the Sigma rules at PATH (a file, or a directory, recursive) by what
    /// their logic can match: rules and branches that can never fire, filters
    /// that never exclude anything, near-unconditional matches, rules that
    /// duplicate or are covered by another, plus old syntax, unknown modifiers
    /// and missing or revoked ATT&CK tags. Complements `sigma check`. Honors
    /// --json; with --ci, fails on any finding of severity error.
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with_all = [
            "command", "path", "telemetry", "check_rule", "coverage_gaps", "scaffold",
            "verify_detections", "feasibility", "diff", "sarif", "navigator", "explain",
            "regression", "sigma",
        ],
        help_heading = "Modes"
    )]
    lint: Option<String>,

    /// With --lint: checks to leave out, comma-separated (e.g.
    /// `covered,no-technique`).
    #[arg(
        long,
        value_name = "CHECKS",
        value_delimiter = ',',
        requires = "lint",
        help_heading = "Modes"
    )]
    lint_skip: Vec<String>,

    /// Report coverage gaps: actions whose techniques have rules in --sigma but
    /// where none actually fire. Requires --sigma. Honors --json and --diff.
    #[arg(
        long,
        requires = "sigma",
        conflicts_with = "sarif",
        help_heading = "Modes"
    )]
    coverage_gaps: bool,

    /// Scaffold a starter Sigma rule for each modeled action (multi-doc YAML to
    /// stdout). With --coverage-gaps, scaffolds only the blind-spot actions,
    /// closing the loop from a coverage gap to a rule that would fire on it.
    #[arg(
        long,
        conflicts_with_all = ["json", "sarif", "navigator", "check_rule", "diff"],
        help_heading = "Modes"
    )]
    scaffold: bool,

    /// Verify the knowledge base's own Sigma detection claims against a real
    /// ruleset (--sigma): for each entry claiming a Sigma detection, check that
    /// a genuine rule for its technique(s) actually fires. Audits the KB itself,
    /// so it needs no input. Honors --json (snapshot) and --diff (regression);
    /// with --ci, fails on unverified claims — or, with --diff, on a verdict
    /// that got worse, a newly-added claim the ruleset refutes, or a rise in
    /// the unverified count.
    #[arg(
        long,
        requires = "sigma",
        conflicts_with_all = ["sarif", "coverage_gaps", "check_rule", "navigator", "scaffold"],
        help_heading = "Modes"
    )]
    verify_detections: bool,

    /// Detection feasibility: which rules in --sigma can never fire given what
    /// the host collects (--audit-rules for auditd, --sysmon-config for
    /// Sysmon) or what a SIEM has indexed (--siem-fields). Each rule is DEAD (provably cannot fire), LIVE (the records it
    /// needs are collected unfiltered), UNKNOWN (only filtered collection could
    /// feed it), or NOT-ANALYZED (its log source is not described by the
    /// config). Honors --json; with --ci, fails when any rule is DEAD.
    #[arg(
        long,
        requires = "sigma",
        conflicts_with_all = ["sarif", "coverage_gaps", "check_rule", "scaffold", "verify_detections", "telemetry"],
        help_heading = "Modes"
    )]
    feasibility: bool,

    /// An auditd rules file (`audit.rules`) or a `rules.d` directory, whose
    /// `*.rules` files are read in name order, for --feasibility.
    #[arg(
        long,
        value_name = "PATH",
        requires = "feasibility",
        help_heading = "Modes"
    )]
    audit_rules: Option<String>,

    /// Declare what feeds Linux `process_creation` rules, so --feasibility
    /// assesses them against --audit-rules instead of leaving them not
    /// analyzed. `auditd`: the SIEM maps auditd execve events onto
    /// process_creation (Image from exe, CommandLine from the EXECVE
    /// arguments, CurrentDirectory from CWD).
    #[arg(
        long,
        value_name = "SOURCE",
        value_parser = ["auditd"],
        requires = "audit_rules",
        help_heading = "Modes"
    )]
    process_creation: Option<String>,

    /// A Sysmon configuration XML, for --feasibility against the Windows
    /// rules in --sigma. Implies --platform windows-sysmon.
    #[arg(
        long,
        value_name = "PATH",
        requires = "feasibility",
        conflicts_with = "audit_rules",
        help_heading = "Modes"
    )]
    sysmon_config: Option<String>,

    /// A SIEM's indexed field list, for --feasibility without a sensor
    /// config: an Elasticsearch `_mapping` or `_field_caps` response, a Splunk
    /// `| fieldsummary` export (CSV or JSON), or one field name per line.
    /// Repeat to combine lists. A rule is DEAD when every way it can fire needs
    /// a field that is not in the list. Needs --siem-scope.
    #[arg(
        long,
        value_name = "PATH",
        requires_all = ["feasibility", "siem_scope"],
        conflicts_with_all = ["audit_rules", "sysmon_config"],
        help_heading = "Modes"
    )]
    siem_fields: Vec<String>,

    /// Which rules --siem-fields describes: `PRODUCT[/CATEGORY[/SERVICE]]`,
    /// comma-separated, one product (e.g. `windows/process_creation`). Rules
    /// outside it are NOT-ANALYZED.
    #[arg(
        long,
        value_name = "SCOPE",
        requires = "siem_fields",
        help_heading = "Modes"
    )]
    siem_scope: Option<String>,

    /// Extra Sigma → SIEM field names for --siem-fields, as YAML
    /// (`Image: proc_path` or `Image: [a, b]`), for fields your SIEM renames
    /// beyond the built-in ECS and Splunk CIM names.
    #[arg(
        long,
        value_name = "FILE",
        requires = "siem_fields",
        help_heading = "Modes"
    )]
    siem_field_map: Option<String>,

    /// Compare this run against a previously saved --json report and show the
    /// coverage delta. On its own, diffs findings (added / removed / changed);
    /// with --coverage-gaps, diffs blind spots (closed / opened); with
    /// --feasibility, diffs verdicts against a saved --feasibility --json
    /// report (newly DEAD / no longer DEAD). Honors --json.
    #[arg(
        long,
        value_name = "BASELINE.json",
        conflicts_with_all = ["sarif", "check_rule"],
        help_heading = "Modes"
    )]
    diff: Option<String>,
}

fn read_input(cli: &Cli) -> std::io::Result<String> {
    if let Some(cmd) = &cli.command {
        return Ok(cmd.clone());
    }
    if let Some(path) = &cli.path {
        return std::fs::read_to_string(path);
    }
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

/// Evaluate every command in `input` against a single Sigma rule file.
fn run_check_rule(cli: &Cli, rule_path: &str, input: &str) -> ExitCode {
    let yaml = match std::fs::read_to_string(rule_path) {
        Ok(y) => y,
        Err(e) => {
            eprintln!("opseclint: could not read rule '{rule_path}': {e}");
            return ExitCode::from(2);
        }
    };
    let Some(rule) = sigma_eval::parse_rule(&yaml) else {
        eprintln!("opseclint: could not parse a Sigma detection from '{rule_path}'");
        return ExitCode::from(2);
    };

    let color = !cli.no_color && std::io::stdout().is_terminal();
    let p = theme::Painter::new(color);
    println!(
        "{}{}",
        p.bold(theme::BLUE, "opseclint"),
        p.paint(
            theme::COMMENT,
            &format!(" · rule check · {} ({})", rule.title, rule.id)
        )
    );
    println!("{}", p.rule(60));

    for (idx, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for cmd in parser::parse_line(line) {
            let v = sigma_eval::evaluate(&rule, &cmd, cli.platform);
            let (glyph, col, label) = match v.outcome {
                sigma_eval::Outcome::Fires => ("✓", theme::GREEN, "FIRES        "),
                sigma_eval::Outcome::NoFire => ("·", theme::COMMENT, "NO-FIRE      "),
                sigma_eval::Outcome::Indeterminate => ("?", theme::YELLOW, "INDETERMINATE"),
            };
            println!(
                " {} {}  {}  {}",
                p.paint(col, glyph),
                p.paint(col, label),
                p.paint(theme::COMMENT, &format!("L{}", idx + 1)),
                p.paint(theme::FG, &cmd.program),
            );
            if v.outcome == sigma_eval::Outcome::Indeterminate && !v.missing_fields.is_empty() {
                println!(
                    "        {}",
                    p.paint(
                        theme::COMMENT,
                        &format!("needs {}", v.missing_fields.join(", "))
                    )
                );
            }
        }
    }

    ExitCode::SUCCESS
}

/// `--explain`: describe one Sigma rule and measure what it fires on.
fn run_explain(cli: &Cli, rule_path: &str) -> ExitCode {
    use opseclint_core::explain as core_explain;
    let yaml = match std::fs::read_to_string(rule_path) {
        Ok(y) => y,
        Err(e) => {
            eprintln!("opseclint: could not read rule '{rule_path}': {e}");
            return ExitCode::from(2);
        }
    };
    let ex = match core_explain::explain(&yaml, cli.platform) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("opseclint: could not explain '{rule_path}': {e}");
            return ExitCode::from(2);
        }
    };
    let kb = match kb::load(ex.platform) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("opseclint: failed to load knowledge base: {e}");
            return ExitCode::from(2);
        }
    };
    let user = match &cli.benign {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => {
                let lines = text
                    .lines()
                    .enumerate()
                    .map(|(i, l)| (format!("{path}:{}", i + 1), l.to_string()));
                Some((
                    path.clone(),
                    core_explain::run_corpus(&ex.rule, lines, ex.platform),
                ))
            }
            Err(e) => {
                eprintln!("opseclint: could not read --benign '{path}': {e}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let benign = core_explain::run_corpus(
        &ex.rule,
        core_explain::benign_corpus(ex.platform)
            .iter()
            .map(|l| ("benign".to_string(), (*l).to_string())),
        ex.platform,
    );
    let report = explain::Report {
        known: core_explain::known_actions(&ex.rule, &kb, ex.platform),
        known_total: kb.entries.len(),
        benign,
        user,
        explanation: ex,
    };
    if cli.json {
        println!("{}", explain::render_json(&report));
    } else {
        let color = !cli.no_color && std::io::stdout().is_terminal();
        print!("{}", explain::render(&report, color));
    }
    let fps = report.false_positives();
    if cli.ci && fps > 0 {
        if !cli.json {
            eprintln!("\nopseclint: CI gate failed — the rule fires on {fps} benign line(s)");
        }
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// `--lint`: static analysis of the rules at `path`.
fn run_lint(cli: &Cli, path: &str) -> ExitCode {
    use opseclint_core::lint as core;
    let mut skip = Vec::new();
    for name in &cli.lint_skip {
        match core::Check::parse(name) {
            Some(c) => skip.push(c),
            None => {
                eprintln!(
                    "opseclint: unknown check '{name}' in --lint-skip (one of: {})",
                    core::Check::ALL.map(core::Check::name).join(", ")
                );
                return ExitCode::from(2);
            }
        }
    }
    let rules = match core::Rules::load(std::path::Path::new(path)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("opseclint: could not read rules at '{path}': {e}");
            return ExitCode::from(2);
        }
    };
    if rules.is_empty() {
        eprintln!("opseclint: no Sigma detection rules at '{path}'");
        return ExitCode::from(2);
    }
    let run = core::run(&rules, &skip);
    if cli.json {
        println!("{}", lint::render_json(&run));
    } else {
        let color = !cli.no_color && std::io::stdout().is_terminal();
        print!("{}", lint::render(&run, color));
    }
    let n = run.summary.errors;
    if cli.ci && n > 0 {
        if !cli.json {
            eprintln!("\nopseclint: CI gate failed — {n} lint error(s)");
        }
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// `--regression`: run the ruleset in --sigma against case files and corpora.
fn run_regression(cli: &Cli) -> ExitCode {
    use opseclint_core::regression as reg;
    let dir = std::path::Path::new(cli.sigma.as_deref().expect("clap requires --sigma"));
    let rulesets = match reg::load_rulesets(dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "opseclint: could not read rules under '{}': {e}",
                dir.display()
            );
            return ExitCode::from(2);
        }
    };

    let mut kbs = Vec::new();
    for (platform, _) in &rulesets {
        match kb::load(*platform) {
            Ok(k) => kbs.push((*platform, k)),
            Err(e) => {
                eprintln!("opseclint: failed to load knowledge base: {e}");
                return ExitCode::from(2);
            }
        }
    }
    let kb_for = |p: kb::Platform| kbs.iter().find(|(q, _)| *q == p).map(|(_, k)| k);

    if cli.init {
        return run_regression_init(cli, dir, &rulesets, &kb_for);
    }

    let extra: Vec<(String, String)> = match &cli.benign {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => text
                .lines()
                .enumerate()
                .map(|(i, l)| (format!("{path}:{}", i + 1), l.to_string()))
                .collect(),
            Err(e) => {
                eprintln!("opseclint: could not read --benign '{path}': {e}");
                return ExitCode::from(2);
            }
        },
        None => Vec::new(),
    };
    let (case_files, problems) = match &cli.cases {
        Some(c) => match reg::load_case_files(std::path::Path::new(c)) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("opseclint: could not read --cases '{c}': {e}");
                return ExitCode::from(2);
            }
        },
        None => (Vec::new(), Vec::new()),
    };
    let corpora: Vec<_> = rulesets
        .iter()
        .map(|(p, _)| (*p, reg::Corpora::for_platform(*p, kb_for(*p), &extra)))
        .collect();
    let sets: Vec<_> = rulesets
        .iter()
        .map(|(p, s)| (*p, s.rules.as_slice()))
        .collect();
    let run = reg::run_suite(&sets, case_files, problems, &corpora);
    let color = !cli.no_color && std::io::stdout().is_terminal();

    if let Some(path) = &cli.baseline {
        let baseline: reg::Run = match std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        {
            Ok(b) => b,
            Err(e) => {
                eprintln!(
                    "opseclint: could not read baseline '{path}': {e} \
                     (expected a file saved with --regression --json)"
                );
                return ExitCode::from(2);
            }
        };
        let delta = match reg::diff(&baseline, &run) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("opseclint: cannot compare against '{path}': {e}");
                return ExitCode::from(2);
            }
        };
        if cli.json {
            println!("{}", regression::render_delta_json(&run, &delta, path));
        } else {
            print!("{}", regression::render_delta(&run, &delta, path, color));
        }
        let n = delta.regressions();
        if cli.ci && n > 0 {
            if !cli.json {
                eprintln!("\nopseclint: CI gate failed — {n} regression(s) since the baseline");
            }
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    }

    if cli.json {
        println!("{}", regression::render_json(&run));
    } else {
        print!("{}", regression::render(&run, color));
    }
    let n = run.failures();
    if cli.ci && n > 0 {
        if !cli.json {
            eprintln!("\nopseclint: CI gate failed — {n} failing case(s) or unusable case file(s)");
        }
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// `--regression --init`: write a starter case file for each rule without one.
fn run_regression_init<'a>(
    cli: &Cli,
    dir: &std::path::Path,
    rulesets: &[(kb::Platform, opseclint_core::feasibility::RuleSet)],
    kb_for: &dyn Fn(kb::Platform) -> Option<&'a model::KnowledgeBase>,
) -> ExitCode {
    use opseclint_core::regression as reg;
    let cases = std::path::Path::new(cli.cases.as_deref().expect("clap requires --cases"));
    if let Err(e) = std::fs::create_dir_all(cases) {
        eprintln!("opseclint: could not create '{}': {e}", cases.display());
        return ExitCode::from(2);
    }
    let existing: std::collections::HashSet<String> = match reg::load_case_files(cases) {
        Ok((files, _)) => files.into_iter().map(|(_, cf)| cf.rule).collect(),
        Err(e) => {
            eprintln!(
                "opseclint: could not read --cases '{}': {e}",
                cases.display()
            );
            return ExitCode::from(2);
        }
    };
    let (mut written, mut kept, mut empty) = (0usize, 0usize, 0usize);
    for (platform, set) in rulesets {
        for r in &set.rules {
            if r.rule.is_none() {
                continue;
            }
            if existing.contains(&r.id) {
                kept += 1;
                continue;
            }
            let Ok(yaml) = std::fs::read_to_string(dir.join(&r.path)) else {
                continue;
            };
            let Some((id, text)) = reg::scaffold_case(&yaml, *platform, kb_for(*platform)) else {
                empty += 1;
                continue;
            };
            if id != r.id {
                // A multi-document file: --explain read a different document.
                empty += 1;
                continue;
            }
            let path = cases.join(format!("{id}.yml"));
            if path.exists() {
                kept += 1;
                continue;
            }
            if let Err(e) = std::fs::write(&path, text) {
                eprintln!("opseclint: could not write '{}': {e}", path.display());
                return ExitCode::from(2);
            }
            written += 1;
        }
    }
    eprintln!(
        "opseclint: wrote {written} case file(s) to {}; {kept} rule(s) already had one; \
         {empty} rule(s) yielded no confirmed firing line (host-only fields, or no example could be built)",
        cases.display()
    );
    ExitCode::SUCCESS
}

/// Emit scaffolded Sigma rules (YAML) for `entries` to stdout, with a stderr note.
fn emit_scaffold(entries: &[&model::KbEntry], platform: kb::Platform) {
    if entries.is_empty() {
        eprintln!("opseclint: no actions to scaffold");
        return;
    }
    let docs = scaffold::documents_for(entries, platform, &scaffold::today());
    print!("{}", docs.join("---\n"));
    // Flush stdout before the stderr note so combined streams stay ordered.
    let _ = std::io::stdout().flush();
    // An action modeled on both a command axis and an `event` axis scaffolds a
    // rule per log source, so rules and actions are no longer the same count.
    eprintln!(
        "opseclint: scaffolded {} starter rule(s) for {} action(s)",
        docs.len(),
        entries.len()
    );
}

/// Verify the knowledge base's Sigma detection claims against a real ruleset.
/// Audits the KB itself (no input required); a claimed detection that a genuine
/// rule for the entry's technique(s) does not fire on is surfaced as unverified.
fn run_verify(cli: &Cli) -> ExitCode {
    let kb = match kb::load(cli.platform) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("opseclint: failed to load knowledge base: {e}");
            return ExitCode::from(2);
        }
    };
    let dir = cli.sigma.as_deref().expect("clap requires --sigma");
    let index = match sigma::load_cached(
        std::path::Path::new(dir),
        cli.platform.sigma_product(),
        !cli.no_sigma_cache,
    ) {
        Ok((i, _from_cache)) => i,
        Err(e) => {
            eprintln!("opseclint: could not read sigma dir '{dir}': {e}");
            return ExitCode::from(2);
        }
    };
    let mut current = verify::verify(&kb, &index, cli.platform);
    current.sigma_ref = cli.sigma_ref.clone();
    let color = !cli.no_color && std::io::stdout().is_terminal();

    // --diff: regression gate against a saved snapshot.
    if let Some(baseline_path) = &cli.diff {
        let baseline: verify::VerifyReport = match std::fs::read_to_string(baseline_path)
            .map_err(|e| e.to_string())
            .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "opseclint: could not read baseline '{baseline_path}': {e} \
                     (expected a file saved with --verify-detections --json)"
                );
                return ExitCode::from(2);
            }
        };
        if baseline.platform != current.platform {
            eprintln!(
                "opseclint: baseline platform '{}' does not match --platform '{}' \
                 (pass the matching .ci/verified-<platform>.json)",
                baseline.platform, current.platform
            );
            return ExitCode::from(2);
        }
        // A ruleset mismatch is a note, never a failure. Comparing a pinned
        // baseline against a *different* ruleset is exactly what the scheduled
        // drift check does on purpose, and failing here would replace its
        // findings with a configuration error. What keeps the two in step on
        // the pull-request path is scripts/sync-sigma.sh --check, which makes a
        // mismatched pair impossible to commit in the first place.
        if let (Some(base_ref), Some(curr_ref)) =
            (baseline.sigma_ref.as_deref(), current.sigma_ref.as_deref())
            && base_ref != curr_ref
        {
            eprintln!(
                "opseclint: note — the baseline was computed against ruleset {base_ref}, \
                 this run against {curr_ref}. A regression below may be upstream drift \
                 rather than a knowledge-base change."
            );
        }
        let delta = verify::compute_delta(&baseline, &current);
        if cli.json {
            println!("{}", verify::render_delta_json(&delta));
        } else {
            print!("{}", verify::render_delta(&delta, color));
        }
        if cli.ci && delta.fails_gate() {
            if !cli.json {
                eprintln!("\nopseclint: CI gate failed — {}", delta.gate_reason());
            }
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    }

    if cli.json {
        println!("{}", verify::render_json(&current));
    } else {
        print!("{}", verify::render(&current, color));
    }
    // Without a baseline, --ci fails when any claimed detection is contradicted
    // (a real rule for the technique exists but none fire on the command).
    let unverified = current.count(verify::Status::Unverified);
    if cli.ci && unverified > 0 {
        if !cli.json {
            eprintln!(
                "\nopseclint: CI gate failed — {unverified} claimed detection(s) do not fire"
            );
        }
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// `--feasibility`: assess every rule in --sigma against --audit-rules or
/// --sysmon-config.
fn run_feasibility(cli: &Cli) -> ExitCode {
    use opseclint_core::feasibility::{Collection, auditd::AuditConfig, sysmon::SysmonConfig};
    let siem_platform: String;
    let (cfg, platform, product): (Box<dyn Collection>, &str, &str) = if !cli.siem_fields.is_empty()
    {
        match load_siem_fields(cli) {
            Ok((list, product)) => {
                siem_platform = format!("{product}-siem");
                (Box::new(list), siem_platform.as_str(), product)
            }
            Err(e) => {
                eprintln!("opseclint: {e}");
                return ExitCode::from(2);
            }
        }
    } else if let Some(path) = cli.sysmon_config.as_deref() {
        if cli.platform == kb::Platform::MacosEs {
            eprintln!("opseclint: --sysmon-config reads Windows rules; drop --platform macos-es");
            return ExitCode::from(2);
        }
        match SysmonConfig::load(std::path::Path::new(path)) {
            Ok(c) => (Box::new(c), "windows-sysmon", "windows"),
            Err(e) => {
                eprintln!("opseclint: could not read Sysmon config '{path}': {e}");
                return ExitCode::from(2);
            }
        }
    } else if let Some(path) = cli.audit_rules.as_deref() {
        if cli.platform != kb::Platform::LinuxAuditd {
            eprintln!(
                "opseclint: --audit-rules describes a Linux host; use --platform linux-auditd"
            );
            return ExitCode::from(2);
        }
        match AuditConfig::load(std::path::Path::new(path)) {
            Ok(c) => (
                Box::new(c.with_process_creation(cli.process_creation.is_some())),
                "linux-auditd",
                "linux",
            ),
            Err(e) => {
                eprintln!("opseclint: could not read audit rules '{path}': {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        eprintln!(
            "opseclint: --feasibility needs a sensor config or a field list: --audit-rules PATH, --sysmon-config PATH or --siem-fields PATH --siem-scope SCOPE"
        );
        return ExitCode::from(2);
    };
    let dir = cli.sigma.as_deref().expect("clap requires --sigma");
    let set = match opseclint_core::feasibility::load_rules(std::path::Path::new(dir), product) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("opseclint: could not read sigma dir '{dir}': {e}");
            return ExitCode::from(2);
        }
    };
    let results = feasibility::assess(cfg.as_ref(), &set);
    if let Some(baseline_path) = &cli.diff {
        return run_feasibility_diff(cli, baseline_path, platform, cfg.as_ref(), &results);
    }
    if cli.navigator {
        println!(
            "{}",
            navigator::render_feasibility(platform, cfg.kind(), &results)
        );
        let dead = feasibility::dead_count(&results);
        return if cli.ci && dead > 0 {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        };
    }
    if cli.json {
        println!(
            "{}",
            feasibility::render_json(platform, cfg.as_ref(), &set, &results)
        );
    } else {
        let color = !cli.no_color && std::io::stdout().is_terminal();
        print!(
            "{}",
            feasibility::render(platform, cfg.as_ref(), &set, &results, color)
        );
    }
    let dead = feasibility::dead_count(&results);
    if cli.ci && dead > 0 {
        if !cli.json {
            eprintln!("\nopseclint: CI gate failed — {dead} rule(s) can never fire");
        }
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

/// Read --siem-fields, --siem-scope and --siem-field-map into a field list,
/// with the product the scope names.
fn load_siem_fields(
    cli: &Cli,
) -> Result<(opseclint_core::feasibility::siem::FieldList, &'static str), String> {
    use opseclint_core::feasibility::siem::{FieldList, Scope};
    let scope = cli
        .siem_scope
        .as_deref()
        .expect("clap requires --siem-scope");
    let scopes = Scope::parse_list(scope).map_err(|e| format!("--siem-scope: {e}"))?;
    let product = match scopes[0].product.as_str() {
        "windows" => "windows",
        "linux" => "linux",
        "macos" => "macos",
        other => {
            return Err(format!(
                "--siem-scope: product '{other}' is not windows, linux or macos"
            ));
        }
    };
    let mut list = FieldList::new(scopes);
    for path in &cli.siem_fields {
        list.add_file(std::path::Path::new(path))
            .map_err(|e| format!("could not read field list '{path}': {e}"))?;
    }
    if list.is_empty() {
        return Err(format!(
            "no field names found in {}; expected an Elastic mapping, a Splunk fieldsummary export or one field per line",
            cli.siem_fields.join(", ")
        ));
    }
    if let Some(path) = cli.siem_field_map.as_deref() {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("could not read field map '{path}': {e}"))?;
        list.add_map_text(&text)
            .map_err(|e| format!("--siem-field-map '{path}': {e}"))?;
    }
    Ok((list, product))
}

/// `--feasibility --diff`: compare this run's verdicts against a saved
/// `--feasibility --json` report. With --ci, fails when a rule is dead now that
/// was not dead (or not present) in the baseline.
fn run_feasibility_diff(
    cli: &Cli,
    baseline_path: &str,
    platform: &str,
    cfg: &dyn opseclint_core::feasibility::Collection,
    results: &[(
        &opseclint_core::feasibility::LoadedRule,
        opseclint_core::feasibility::Assessment,
    )],
) -> ExitCode {
    let baseline: feasibility_diff::Baseline = match std::fs::read_to_string(baseline_path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "opseclint: could not read baseline '{baseline_path}': {e} \
                 (expected a file saved with --feasibility --json)"
            );
            return ExitCode::from(2);
        }
    };
    let delta =
        match feasibility_diff::compute(&baseline, platform, cfg.kind(), cfg.files(), results) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("opseclint: cannot diff against '{baseline_path}': {e}");
                return ExitCode::from(2);
            }
        };
    if cli.json {
        println!("{}", feasibility_diff::render_json(&delta));
    } else {
        let color = !cli.no_color && std::io::stdout().is_terminal();
        print!("{}", feasibility_diff::render(&delta, baseline_path, color));
    }
    let regressions = delta.regressions();
    if cli.ci && regressions > 0 {
        if !cli.json {
            eprintln!(
                "\nopseclint: CI gate failed — {regressions} rule(s) went dead since the baseline"
            );
        }
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // --feasibility reads a ruleset and a sensor config; no command input.
    if cli.feasibility {
        return run_feasibility(&cli);
    }

    if cli.benign.is_some() && cli.explain.is_none() && !cli.regression {
        eprintln!("opseclint: --benign needs --explain or --regression");
        return ExitCode::from(2);
    }

    // --regression reads a ruleset and case files; no command input.
    if cli.regression {
        return run_regression(&cli);
    }

    // --lint reads rules only.
    if let Some(path) = &cli.lint {
        return run_lint(&cli, path);
    }

    // --explain reads one rule file; its corpora are built in (or --benign).
    if let Some(rule_path) = &cli.explain {
        return run_explain(&cli, rule_path);
    }

    // --verify-detections audits the knowledge base itself; it needs no input,
    // so handle it before the no-input banner would otherwise short-circuit.
    if cli.verify_detections {
        return run_verify(&cli);
    }

    // With no input on an interactive terminal, greet with the banner instead
    // of blocking on a stdin read that will never arrive. Require both stdin and
    // stdout to be a TTY so a redirected `opseclint > out.txt` doesn't capture it.
    if cli.command.is_none()
        && cli.path.is_none()
        && cli.telemetry.is_none()
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
    {
        print!("{}", theme::banner(!cli.no_color));
        return ExitCode::SUCCESS;
    }

    let kb = match kb::load(cli.platform) {
        Ok(kb) => kb,
        Err(e) => {
            eprintln!("opseclint: failed to load knowledge base: {e}");
            return ExitCode::from(2);
        }
    };

    // Build the report from one of two input directions: ingested real
    // telemetry (--telemetry) or predicted from text (a file / command / stdin).
    let mut report = if let Some(tel_path) = &cli.telemetry {
        let text = match std::fs::read_to_string(tel_path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("opseclint: failed to read telemetry '{tel_path}': {e}");
                return ExitCode::from(2);
            }
        };
        let users = match &cli.users {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(t) => telemetry::parse_passwd(&t),
                Err(e) => {
                    eprintln!("opseclint: failed to read --users '{path}': {e}");
                    return ExitCode::from(2);
                }
            },
            None => Default::default(),
        };
        let ingest = match telemetry::parse_with_users(&text, cli.format, &users) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("opseclint: could not parse telemetry '{tel_path}': {e}");
                return ExitCode::from(2);
            }
        };
        if !cli.json && !cli.sarif && !cli.navigator {
            let skipped = if ingest.skipped > 0 {
                format!(", {} non-execution record(s) skipped", ingest.skipped)
            } else {
                String::new()
            };
            let standalone = if !ingest.event_observations.is_empty() {
                // These are the standalone *candidates* evaluated against the
                // event axis — not a count of findings, some may match nothing.
                format!(
                    " ({} evaluated as standalone event(s))",
                    ingest.event_observations.len()
                )
            } else {
                String::new()
            };
            eprintln!(
                "opseclint: telemetry — {} process-execution event(s) ingested{skipped}{standalone}",
                ingest.observations.len()
            );
        }
        analyzer::analyze_telemetry(&ingest, &kb)
    } else {
        let input = match read_input(&cli) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("opseclint: failed to read input: {e}");
                return ExitCode::from(2);
            }
        };

        // --check-rule is a distinct mode: evaluate detection logic, not coverage.
        if let Some(rule_path) = &cli.check_rule {
            return run_check_rule(&cli, rule_path, &input);
        }

        analyzer::analyze(&input, &kb)
    };
    if cli.min > 0 {
        report.findings.retain(|f| f.noise >= cli.min);
    }

    // --coverage-gaps is its own output mode (evaluate rule logic, not enrich).
    if cli.coverage_gaps {
        let dir = cli.sigma.as_deref().expect("clap requires --sigma");
        let index = match sigma::load_cached(
            std::path::Path::new(dir),
            cli.platform.sigma_product(),
            !cli.no_sigma_cache,
        ) {
            Ok((i, _from_cache)) => i,
            Err(e) => {
                eprintln!("opseclint: could not read sigma dir '{dir}': {e}");
                return ExitCode::from(2);
            }
        };
        let results = coverage::analyze(&report, &index, cli.platform);

        // --coverage-gaps + --scaffold: emit a starter rule for each blind spot.
        if cli.scaffold {
            let gap_ids: Vec<&str> = results
                .iter()
                .filter(|r| r.coverage == coverage::Coverage::Gap)
                .map(|r| r.rule_id.as_str())
                .collect();
            emit_scaffold(&scaffold::entries_by_ids(&kb, &gap_ids), cli.platform);
            return ExitCode::SUCCESS;
        }
        let color = !cli.no_color && std::io::stdout().is_terminal();
        let current = coverage::CoverageReport {
            platform: report.platform.clone(),
            rules_indexed: index.rules_indexed,
            results,
        };

        // --coverage-gaps + --diff: compare blind spots against a saved run.
        if let Some(baseline_path) = &cli.diff {
            let baseline: coverage::CoverageReport = match std::fs::read_to_string(baseline_path)
                .map_err(|e| e.to_string())
                .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!(
                        "opseclint: could not read baseline '{baseline_path}': {e} \
                         (expected a file saved with --coverage-gaps --json)"
                    );
                    return ExitCode::from(2);
                }
            };
            let delta = coverage::compute_delta(&baseline, &current);
            if cli.json {
                println!("{}", coverage::render_delta_json(&delta));
            } else {
                print!("{}", coverage::render_delta(&delta, color));
            }
            if cli.ci && delta.has_regressed() {
                if !cli.json {
                    eprintln!("\nopseclint: CI gate failed — coverage regressed from the baseline");
                }
                return ExitCode::from(1);
            }
            return ExitCode::SUCCESS;
        }

        if cli.json {
            println!("{}", coverage::render_json(&current));
        } else {
            print!(
                "{}",
                coverage::render(
                    &current.results,
                    &current.platform,
                    current.rules_indexed,
                    color
                )
            );
        }
        // In --ci mode, fail the run when blind spots exist.
        if cli.ci && coverage::gap_count(&current.results) > 0 {
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    }

    // --scaffold on its own: a starter rule for every modeled action found.
    if cli.scaffold {
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        emit_scaffold(&scaffold::entries_by_ids(&kb, &ids), cli.platform);
        return ExitCode::SUCCESS;
    }

    if let Some(dir) = &cli.sigma {
        let product = cli.platform.sigma_product();
        match sigma::load_cached(std::path::Path::new(dir), product, !cli.no_sigma_cache) {
            Ok((index, from_cache)) => {
                let enriched = sigma::enrich(&mut report, &index, cli.platform);
                if !cli.json && !cli.sarif && !cli.navigator {
                    eprintln!(
                        "opseclint: sigma — {} rule(s) from {} file(s){}; enriched {} finding(s)",
                        index.rules_indexed,
                        index.files_scanned,
                        if from_cache { " [cached]" } else { "" },
                        enriched
                    );
                }
            }
            Err(e) => {
                eprintln!(
                    "opseclint: could not read sigma dir '{dir}': {e} (using seed references)"
                );
            }
        }
    }

    // EDR telemetry mapping is additive enrichment on the standard report.
    if let Some(vendor) = cli.edr {
        let note = edr::annotate(&mut report, &[vendor]);
        if !cli.json && !cli.sarif && !cli.navigator {
            eprintln!("opseclint: edr — {note}");
        }
    }

    // --diff is its own output mode: compare against a saved report and render
    // the coverage delta instead of the standard report.
    if let Some(baseline_path) = &cli.diff {
        let baseline: model::Report = match std::fs::read_to_string(baseline_path)
            .map_err(|e| e.to_string())
            .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "opseclint: could not read baseline report '{baseline_path}': {e} \
                     (expected a file saved with --json)"
                );
                return ExitCode::from(2);
            }
        };
        let delta = diff::compute(&baseline, &report);
        if cli.json {
            println!("{}", diff::render_json(&delta));
        } else {
            let color = !cli.no_color && std::io::stdout().is_terminal();
            print!("{}", diff::render_human(&delta, color));
        }
        // In --ci mode, fail when the change made the input louder.
        if cli.ci && delta.is_louder() {
            if !cli.json {
                eprintln!("\nopseclint: CI gate failed — coverage is louder than the baseline");
            }
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    }

    if cli.navigator {
        println!("{}", navigator::render(&report));
    } else if cli.sarif {
        let source_uri = cli
            .path
            .clone()
            .or_else(|| cli.telemetry.clone())
            .unwrap_or_else(|| {
                if cli.command.is_some() {
                    "<command>"
                } else {
                    "stdin"
                }
                .to_string()
            });
        println!("{}", sarif::render(&report, &source_uri));
    } else if cli.json {
        println!("{}", report::render_json(&report));
    } else {
        let color = !cli.no_color && std::io::stdout().is_terminal();
        print!("{}", report::render_human(&report, color));
    }

    if cli.ci && report.max_noise >= cli.threshold {
        if !cli.json {
            eprintln!(
                "\nopseclint: CI gate failed — loudest action {} (>= threshold {})",
                report::severity_word(report.max_severity()),
                cli.threshold
            );
        }
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}
