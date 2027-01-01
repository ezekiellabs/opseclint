use super::*;

const TAG: &str = "tags: [attack.t1059]\n";

fn rule(path: &str, level: &str, source: &str, detection: &str) -> (String, String) {
    let body: String = detection
        .trim_matches('\n')
        .lines()
        .map(|l| format!("  {l}\n"))
        .collect();
    (
        path.to_string(),
        format!(
            "title: {path}\nid: {path}\nlevel: {level}\n{TAG}logsource: {source}\ndetection:\n{body}"
        ),
    )
}

const WIN: &str = "{product: windows, category: process_creation}";

fn win(path: &str, detection: &str) -> (String, String) {
    rule(path, "medium", WIN, detection)
}

fn lint(docs: &[(String, String)]) -> Run {
    let mut rules = Rules::default();
    for (path, text) in docs {
        rules.add_text(path, text);
    }
    run(&rules, &[])
}

fn checks(docs: &[(String, String)]) -> Vec<(Check, String)> {
    let found = lint(docs).findings;
    found.into_iter().map(|f| (f.check, f.path)).collect()
}

fn only(detection: &str) -> Vec<Check> {
    let found = checks(&[win("r", detection)]);
    found.into_iter().map(|(c, _)| c).collect()
}

#[test]
fn an_ordinary_rule_is_clean() {
    assert_eq!(
        only(
            r"
selection:
  Image|endswith: '\certutil.exe'
  CommandLine|contains: 'urlcache'
filter:
  ParentImage|endswith: '\msiexec.exe'
condition: selection and not filter"
        ),
        []
    );
}

#[test]
fn a_required_field_the_source_lacks_kills_the_rule() {
    let run = lint(&[win(
        "r",
        "selection:\n  ScriptBlockText|contains: 'iex'\ncondition: selection",
    )]);
    assert_eq!(run.findings[0].check, Check::NeverFires);
    assert!(run.findings[0].message.contains("`ScriptBlockText`"));
}

#[test]
fn event_header_fields_are_on_every_windows_source() {
    let d = "selection:\n  EventID: 13\n  Version: 2\ncondition: selection";
    let source = "{product: windows, category: registry_set}";
    assert_eq!(checks(&[rule("r", "medium", source, d)]), []);
}

#[test]
fn two_event_ids_in_one_record_point_at_correlation() {
    let d = "a:\n  EventID: 4720\nb:\n  EventID: 4726\ncondition: a and b";
    let source = "{product: windows, service: security}";
    let run = lint(&[rule("r", "medium", source, d)]);
    assert_eq!(run.findings[0].check, Check::NeverFires);
    assert!(run.findings[0].message.contains("correlation rule"));
}

#[test]
fn a_missing_field_in_one_branch_leaves_the_rule_alive() {
    let d = "a:\n  ScriptBlockText|contains: 'iex'\nb:\n  CommandLine|contains: 'iex '\ncondition: 1 of them";
    assert_eq!(only(d), [Check::DeadBranch]);
}

#[test]
fn a_field_that_may_be_absent_is_not_required() {
    let d = "a:\n  CommandLine|contains: 'iex '\nb:\n  Nonesuch: null\ncondition: a and b";
    assert_eq!(only(d), []);
}

#[test]
fn field_case_alone_is_not_a_missing_field() {
    assert_eq!(only("a:\n  commandline|contains: 'iex '\ncondition: a"), []);
}

#[test]
fn a_filter_on_a_missing_field_never_excludes() {
    let d = "a:\n  CommandLine|contains: 'iex '\nfilter:\n  TargetFilename|endswith: '.tmp'\ncondition: a and not filter";
    assert_eq!(only(d), [Check::InertFilter]);
    // One working alternative is enough to make it a real filter.
    let d = "a:\n  CommandLine|contains: 'iex '\nfilter:\n  - TargetFilename: 'x'\n  - User: 'y'\ncondition: a and not filter";
    assert_eq!(only(d), []);
}

#[test]
fn a_filter_that_swallows_the_selection() {
    let d = r"
selection:
  Image|endswith: '\certutil.exe'
  CommandLine|contains: 'urlcache'
filter:
  Image|endswith: '.exe'
condition: selection and not filter";
    assert_eq!(only(d), [Check::NeverFires]);
    // A filter asking for more than the selection promises leaves something.
    let d = r"
selection:
  Image|endswith: '\certutil.exe'
filter:
  Image|endswith: '.exe'
  CommandLine|contains: 'urlcache'
condition: selection and not filter";
    assert_eq!(only(d), []);
}

#[test]
fn disjoint_requirements_contradict_only_where_fields_are_single_valued() {
    let d = r"
a:
  Image|endswith: '\cmd.exe'
b:
  Image|endswith: '\powershell.exe'
condition: a and b";
    assert_eq!(only(d), [Check::NeverFires]);
    for source in ["{product: aws}", "{product: linux, service: auditd}"] {
        assert_eq!(checks(&[rule("r", "medium", source, d)]), []);
    }
    // `|all` over two substrings is two requirements one value can meet.
    assert_eq!(
        only("a:\n  CommandLine|contains|all: ['-nop', '-enc']\ncondition: a"),
        []
    );
}

#[test]
fn unknown_sources_are_counted_not_guessed() {
    let d = "a:\n  Whatever: 1\ncondition: a";
    let run = lint(&[rule("r", "medium", "{product: okta}", d)]);
    assert_eq!(run.findings, []);
    assert_eq!(run.summary.fields_unchecked, 1);
}

#[test]
fn a_conditional_exclusion_is_not_a_dead_branch() {
    // `not (a and b)` splits into "not a" and "not b"; the first is
    // impossible here, and the selection still works through the second.
    let d = r"
sel:
  Image|endswith: '\svchost.exe'
a:
  Image|endswith: '\svchost.exe'
b:
  CommandLine: null
condition: sel and not (a and b)";
    assert_eq!(only(d), []);
}

#[test]
fn a_selection_that_contradicts_another_in_one_combination() {
    // SigmaHQ's cmd path-traversal rule: a missing `|contains`.
    let d = "flags:\n  CommandLine|contains: '/c'\npath:\n  - CommandLine: '/../../'\n  - ParentCommandLine|contains: '/../../'\ncondition: flags and path";
    assert_eq!(only(d), [Check::DeadBranch]);
}

#[test]
fn rules_made_only_of_exclusions_are_counted_not_reported() {
    let run = lint(&[win("r", "f:\n  User: 'x'\ncondition: not f")]);
    assert_eq!(run.findings, []);
    assert_eq!(run.summary.exclusion_only, 1);
}

#[test]
fn broad_ways_to_fire() {
    assert_eq!(only("a:\n  CommandLine: '*'\ncondition: a"), [Check::Broad]);
    assert_eq!(
        only("a:\n  CommandLine|contains: ['curl ', '-']\ncondition: a"),
        [Check::Broad]
    );
    // One emoji is a signal.
    assert_eq!(only("a:\n  CommandLine|contains: '😀'\ncondition: a"), []);
    // A regex is never judged, and a short but anchored value is a constraint.
    assert_eq!(only("a:\n  CommandLine|re: '.*'\ncondition: a"), []);
    assert_eq!(only("a:\n  CommandLine|endswith: '$'\ncondition: a"), []);
}

#[test]
fn duplicates_are_found_however_they_are_written() {
    let a = win(
        "a",
        r"
selection:
  Image|endswith: ['\curl.exe', '\wget.exe']
  CommandLine|contains: 'http'
condition: selection",
    );
    let b = win(
        "b",
        r"
img:
  Image: ['*\WGET.exe', '*\curl.exe']
cli:
  CommandLine: '*http*'
condition: all of them",
    );
    assert_eq!(checks(&[a.clone(), b]), [(Check::Duplicate, "b".into())]);
    // Another log source is another question.
    let other = (
        "c".to_string(),
        a.1.replace("process_creation", "image_load"),
    );
    assert_eq!(checks(&[a, other]), []);
}

#[test]
fn a_covered_rule_is_reported_unless_it_raises_the_level() {
    let broad = |level| {
        rule(
            "broad",
            level,
            WIN,
            "a:\n  CommandLine|contains: 'urlcache'\ncondition: a",
        )
    };
    let narrow = win(
        "narrow",
        r"
a:
  Image|endswith: '\certutil.exe'
  CommandLine|contains: '-urlcache '
condition: a",
    );
    assert_eq!(
        checks(&[broad("high"), narrow.clone()]),
        [(Check::Covered, "narrow".into())]
    );
    let run = lint(&[broad("low"), narrow]);
    assert_eq!(run.findings, []);
    assert_eq!(run.summary.layered, 1);
}

#[test]
fn a_filter_keeps_the_broad_rule_from_covering() {
    let sel = "a:\n  CommandLine|contains: 'urlcache'\n";
    let filtered = win(
        "filtered",
        &format!("{sel}f:\n  User: 'svc'\ncondition: a and not f"),
    );
    let plain = win("plain", &format!("{sel}condition: a"));
    // Everything the filtered rule matches the plain one does, not the reverse.
    assert_eq!(
        checks(&[filtered, plain]),
        [(Check::Covered, "filtered".into())]
    );
}

#[test]
fn opaque_modifiers_equal_only_themselves() {
    let re = |p: &str, v: &str| win(p, &format!("a:\n  CommandLine|re: '{v}'\ncondition: a"));
    assert_eq!(checks(&[re("a", "x+"), re("b", "xx*")]), []);
    assert_eq!(
        checks(&[re("a", "x+"), re("b", "x+")]),
        [(Check::Duplicate, "b".into())]
    );
    // A list holding null also matches records without the field.
    let with_null = win("n", "a:\n  User: ['x', null]\ncondition: a");
    let without = win("o", "a:\n  User: 'x'\ncondition: a");
    assert_eq!(checks(&[with_null, without]), []);
}

#[test]
fn document_checks() {
    let d = "a:\n  CommandLine|contians: 'iex '\ncondition: a";
    assert_eq!(only(d), [Check::UnknownModifier]);

    let run = lint(&[win(
        "r",
        "a:\n  CommandLine|contains: 'iex '\ntimeframe: 5m\ncondition: a | count() > 5",
    )]);
    let found: Vec<Check> = run.findings.iter().map(|f| f.check).collect();
    assert_eq!(found, [Check::OldSyntax, Check::OldSyntax]);
    assert_eq!(run.not_analyzed, ["r"]);

    let (p, text) = win("r", "a:\n  CommandLine|contains: 'iex '\ncondition: a");
    let untagged = text.replace("attack.t1059", "attack.execution");
    assert_eq!(
        checks(&[(p.clone(), untagged)]),
        [(Check::NoTechnique, "r".into())]
    );
    let revoked = text.replace("t1059", "t1070.002");
    let run = lint(&[(p, revoked)]);
    assert_eq!(run.findings[0].check, Check::RevokedTechnique);
    assert!(run.findings[0].message.contains("T1685.006"));
}

#[test]
fn skipped_checks_leave_the_counts_too() {
    let mut rules = Rules::default();
    let (p, text) = win("r", "a:\n  CommandLine: '*'\ncondition: a");
    rules.add_text(&p, &text);
    let run = run(&rules, &[Check::Broad]);
    assert_eq!(run.findings, []);
    assert_eq!(run.summary.warnings, 0);
}

#[test]
fn check_names_round_trip() {
    for c in Check::ALL {
        assert_eq!(Check::parse(c.name()), Some(c));
    }
}
