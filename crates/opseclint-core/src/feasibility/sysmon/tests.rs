use super::*;
use crate::feasibility::{RuleSet, Verdict, ingest};

fn rule(category: &str, detection: &str) -> LoadedRule {
    let mut set = RuleSet::default();
    ingest(
        &format!(
            "title: t\nid: 00000000-0000-0000-0000-000000000000\n\
             logsource:\n    product: windows\n    {category}\n\
             detection:\n{detection}"
        ),
        "test.yml",
        "windows",
        &mut set,
    );
    assert_eq!(set.rules.len(), 1, "fixture should hold one windows rule");
    set.rules.remove(0)
}

fn cfg(filtering: &str) -> SysmonConfig {
    SysmonConfig::parse(
        "sysmon.xml",
        &format!("<Sysmon schemaversion=\"4.90\">\n<EventFiltering>\n{filtering}\n</EventFiltering>\n</Sysmon>\n"),
    )
    .unwrap()
}

fn check(filtering: &str, r: &LoadedRule) -> Assessment {
    let c = cfg(filtering);
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    c.assess(r)
}

fn summaries(a: &Assessment) -> Vec<String> {
    a.reasons.iter().map(|r| r.summary.clone()).collect()
}

fn ps1_in_temp() -> LoadedRule {
    rule(
        "category: file_event",
        "    selection:\n        TargetFilename|contains: '\\Temp\\'\n        TargetFilename|endswith: '.ps1'\n    condition: selection\n",
    )
}

fn rundll() -> LoadedRule {
    rule(
        "category: process_creation",
        "    selection:\n        Image|endswith: '\\rundll32.exe'\n        CommandLine|contains: 'javascript:'\n    condition: selection\n",
    )
}

#[test]
fn an_unmentioned_event_type_is_unknown_not_dead() {
    let a = check("", &ps1_in_temp());
    assert_eq!(a.verdict, Verdict::Unknown);
    assert!(summaries(&a)[0].contains("no FileCreate filter"), "{a:?}");
}

#[test]
fn an_empty_include_filter_logs_nothing() {
    let a = check("<FileCreate onmatch=\"include\"/>", &ps1_in_temp());
    assert_eq!(a.verdict, Verdict::Dead);
    assert_eq!(
        summaries(&a),
        vec!["FileCreate is not logged (empty include filter)"]
    );
    assert_eq!(a.reasons[0].cite.as_ref().unwrap().line, 3);
}

#[test]
fn an_empty_exclude_filter_logs_everything() {
    let a = check("<FileCreate onmatch=\"exclude\"/>", &ps1_in_temp());
    assert_eq!(a.verdict, Verdict::Live);
}

#[test]
fn an_exclude_rule_covering_the_search_kills_it_with_the_line() {
    let f = "<RuleGroup groupRelation=\"or\">\n<ProcessCreate onmatch=\"exclude\">\n\
             <Image condition=\"image\">notepad.exe</Image>\n\
             <Image condition=\"end with\">rundll32.exe</Image>\n\
             </ProcessCreate>\n</RuleGroup>";
    let a = check(f, &rundll());
    assert_eq!(a.verdict, Verdict::Dead);
    assert_eq!(
        summaries(&a),
        vec!["ProcessCreate events it needs are excluded"]
    );
    assert_eq!(a.reasons[0].cite.as_ref().unwrap().line, 6);
}

#[test]
fn an_exclude_rule_that_only_overlaps_does_not_kill() {
    // Excludes one rundll32 path; the rule matches rundll32 anywhere.
    let f = "<ProcessCreate onmatch=\"exclude\">\n\
             <Image condition=\"is\">C:\\Windows\\System32\\rundll32.exe</Image>\n\
             </ProcessCreate>";
    assert_eq!(check(f, &rundll()).verdict, Verdict::Live);
}

#[test]
fn an_and_exclude_rule_needs_every_condition_covered() {
    let f = "<ProcessCreate onmatch=\"exclude\">\n<Rule groupRelation=\"and\">\n\
             <Image condition=\"end with\">rundll32.exe</Image>\n\
             <ParentImage condition=\"image\">explorer.exe</ParentImage>\n\
             </Rule>\n</ProcessCreate>";
    assert_eq!(check(f, &rundll()).verdict, Verdict::Live);
}

#[test]
fn unstated_exclude_relation_is_read_as_and() {
    // Without a groupRelation, two exclude conditions are kept together, so
    // the Image one alone does not prove the event is dropped.
    let f = "<ProcessCreate onmatch=\"exclude\">\n\
             <Image condition=\"end with\">rundll32.exe</Image>\n\
             <User condition=\"is\">NT AUTHORITY\\SYSTEM</User>\n\
             </ProcessCreate>";
    assert_eq!(check(f, &rundll()).verdict, Verdict::Live);
}

#[test]
fn negated_conditions_never_prove_anything() {
    let f = "<RuleGroup groupRelation=\"or\">\n<ProcessCreate onmatch=\"exclude\">\n\
             <Image condition=\"not end with\">cmd.exe</Image>\n\
             </ProcessCreate>\n</RuleGroup>";
    let c = cfg(f);
    assert_eq!(c.assess(&rundll()).verdict, Verdict::Live);
    assert_eq!(c.unmodeled_filters().len(), 1);
}

#[test]
fn include_rules_that_cannot_match_kill_the_search() {
    let f = "<RuleGroup groupRelation=\"or\">\n<FileCreate onmatch=\"include\">\n\
             <TargetFilename condition=\"end with\">.exe</TargetFilename>\n\
             <TargetFilename condition=\"begin with\">C:\\Users\\Public\\</TargetFilename>\n\
             </FileCreate>\n</RuleGroup>";
    let r = rule(
        "category: file_event",
        "    selection:\n        TargetFilename|endswith: '.ps1'\n        Image|endswith: '\\powershell.exe'\n    condition: selection\n",
    );
    // `.ps1` never ends in `.exe`, but might be under C:\Users\Public.
    assert_eq!(check(f, &r).verdict, Verdict::Unknown);
    let r = rule(
        "category: file_event",
        "    selection:\n        TargetFilename|startswith: 'C:\\Windows\\'\n        TargetFilename|endswith: '.ps1'\n    condition: selection\n",
    );
    let a = check(f, &r);
    assert_eq!(a.verdict, Verdict::Dead);
    assert_eq!(summaries(&a), vec!["no FileCreate include rule can match"]);
}

#[test]
fn an_include_rule_covering_the_search_makes_it_live() {
    let f = "<RuleGroup groupRelation=\"or\">\n<ProcessAccess onmatch=\"include\">\n\
             <TargetImage condition=\"image\">lsass.exe</TargetImage>\n\
             </ProcessAccess>\n</RuleGroup>";
    let r = rule(
        "category: process_access",
        "    selection:\n        TargetImage|endswith: '\\lsass.exe'\n        GrantedAccess: '0x1010'\n    condition: selection\n",
    );
    assert_eq!(check(f, &r).verdict, Verdict::Live);
    // Split out of an unstated group, the same include is only a maybe.
    let f = "<ProcessAccess onmatch=\"include\">\n\
             <TargetImage condition=\"image\">lsass.exe</TargetImage>\n\
             <GrantedAccess condition=\"is\">0x1410</GrantedAccess>\n\
             </ProcessAccess>";
    assert_eq!(check(f, &r).verdict, Verdict::Unknown);
}

#[test]
fn exclude_wins_over_include() {
    let f = "<RuleGroup groupRelation=\"or\">\n<ProcessAccess onmatch=\"include\">\n\
             <TargetImage condition=\"image\">lsass.exe</TargetImage>\n\
             </ProcessAccess>\n</RuleGroup>\n\
             <RuleGroup groupRelation=\"or\">\n<ProcessAccess onmatch=\"exclude\">\n\
             <TargetImage condition=\"end with\">\\lsass.exe</TargetImage>\n\
             </ProcessAccess>\n</RuleGroup>";
    let r = rule(
        "category: process_access",
        "    selection:\n        TargetImage|endswith: '\\lsass.exe'\n    condition: selection\n",
    );
    assert_eq!(check(f, &r).verdict, Verdict::Dead);
}

#[test]
fn a_not_filter_over_an_excluded_slice_keeps_the_rule_alive() {
    let f = "<RuleGroup groupRelation=\"or\">\n<ProcessCreate onmatch=\"exclude\">\n\
             <Image condition=\"image\">C:\\Windows\\System32\\rundll32.exe</Image>\n\
             </ProcessCreate>\n</RuleGroup>";
    let r = rule(
        "category: process_creation",
        "    selection:\n        Image|endswith: '\\rundll32.exe'\n\
         \x20   filter:\n        Image: 'C:\\Windows\\System32\\rundll32.exe'\n\
         \x20   condition: selection and not filter\n",
    );
    assert_eq!(check(f, &r).verdict, Verdict::Live);
}

#[test]
fn one_live_branch_keeps_a_rule_alive() {
    let f = "<FileCreate onmatch=\"include\"/>\n<ProcessCreate onmatch=\"exclude\"/>";
    let r = rule(
        "category: file_event",
        "    selection_a:\n        TargetFilename|endswith: '.ps1'\n\
         \x20   selection_b:\n        TargetFilename|endswith: '.vbs'\n\
         \x20   condition: 1 of selection_*\n",
    );
    assert_eq!(check(f, &r).verdict, Verdict::Dead);
    let f = "<RuleGroup groupRelation=\"or\">\n<FileCreate onmatch=\"include\">\n\
             <TargetFilename condition=\"end with\">.vbs</TargetFilename>\n\
             </FileCreate>\n</RuleGroup>";
    assert_eq!(check(f, &r).verdict, Verdict::Live);
}

#[test]
fn registry_categories_imply_their_event_type() {
    let f = "<RuleGroup groupRelation=\"or\">\n<RegistryEvent onmatch=\"include\">\n\
             <EventType condition=\"is\">CreateKey</EventType>\n\
             </RegistryEvent>\n</RuleGroup>";
    let set = rule(
        "category: registry_set",
        "    selection:\n        TargetObject|contains: '\\Run\\'\n    condition: selection\n",
    );
    assert_eq!(check(f, &set).verdict, Verdict::Dead);
    let add = rule(
        "category: registry_add",
        "    selection:\n        TargetObject|contains: '\\Run\\'\n    condition: selection\n",
    );
    assert_eq!(check(f, &add).verdict, Verdict::Live);
}

#[test]
fn file_delete_is_fed_by_either_delete_event() {
    let r = rule(
        "category: file_delete",
        "    selection:\n        TargetFilename|endswith: '.evtx'\n    condition: selection\n",
    );
    let f = "<FileDelete onmatch=\"include\"/>\n<FileDeleteDetected onmatch=\"exclude\"/>";
    assert_eq!(check(f, &r).verdict, Verdict::Live);
    let f = "<FileDelete onmatch=\"include\"/>\n<FileDeleteDetected onmatch=\"include\"/>";
    assert_eq!(check(f, &r).verdict, Verdict::Dead);
}

#[test]
fn unfilterable_sysmon_events_are_always_live() {
    let r = rule(
        "service: sysmon",
        "    selection:\n        EventID: 16\n    condition: selection\n",
    );
    assert_eq!(check("", &r).verdict, Verdict::Live);
    let r = rule(
        "service: sysmon",
        "    selection:\n        EventID: 27\n    condition: selection\n",
    );
    assert_eq!(
        check("<FileBlockExecutable onmatch=\"include\"/>", &r).verdict,
        Verdict::Dead
    );
    let r = rule(
        "category: sysmon_status",
        "    selection:\n        State: Stopped\n    condition: selection\n",
    );
    assert_eq!(check("", &r).verdict, Verdict::Live);
}

#[test]
fn other_log_sources_are_not_analyzed() {
    let r = rule(
        "category: ps_script",
        "    selection:\n        ScriptBlockText|contains: 'IEX'\n    condition: selection\n",
    );
    let a = check("", &r);
    assert_eq!(a.verdict, Verdict::NotAnalyzed);
    assert_eq!(
        summaries(&a),
        vec!["log source not described by a Sysmon config: windows/ps_script"]
    );
}

#[test]
fn unreadable_elements_are_reported_not_used() {
    let c = cfg(
        "<Bogus onmatch=\"include\"/>\n<FileCreate onmatch=\"include\">\n\
                 <TargetFilename condition=\"sounds like\">x</TargetFilename>\n</FileCreate>",
    );
    assert_eq!(c.warnings.len(), 2, "{:?}", c.warnings);
    assert_eq!(c.warnings[0].0.line, 3);
    // The unreadable condition is dropped, which leaves an empty include: the
    // model reads it as written, and the warning says why.
    assert_eq!(c.assess(&ps1_in_temp()).verdict, Verdict::Dead);
    assert!(SysmonConfig::parse("x.xml", "<NotSysmon/>").is_err());
    assert!(SysmonConfig::parse("x.xml", "not xml").is_err());
}

#[test]
fn glob_relations_are_conservative() {
    assert!(disjoint("*.ps1", "*.exe"));
    assert!(disjoint("c:\\windows\\*", "c:\\users\\*"));
    assert!(!disjoint("*\\temp\\*", "*.exe"));
    assert!(!disjoint("c:\\*", "*.exe"));
    assert!(disjoint("a.exe", "*.ps1"));
    assert!(!disjoint("a?.exe", "*.exe"));
    assert!(subset("*\\rundll32.exe", "*rundll32.exe"));
    assert!(subset("c:\\x\\*", "c:\\*"));
    assert!(subset("*\\temp\\*.ps1", "*\\temp\\*"));
    assert!(!subset("*rundll32.exe", "*\\rundll32.exe"));
    assert!(!subset("*", "*.exe"));
    assert!(!subset("a*b*c", "a*x*c"));
    assert!(subset("abc", "a*c"));
}

/// Adding an include rule never turns a non-dead rule dead, and removing an
/// exclude rule never does either.
#[test]
fn more_collection_never_creates_a_dead_verdict() {
    let rules = [ps1_in_temp(), rundll()];
    let base = "<RuleGroup groupRelation=\"or\">\n<FileCreate onmatch=\"include\">\n\
                <TargetFilename condition=\"contains\">\\Temp\\</TargetFilename>\n\
                </FileCreate>\n</RuleGroup>";
    let more = "<RuleGroup groupRelation=\"or\">\n<FileCreate onmatch=\"include\">\n\
                <TargetFilename condition=\"contains\">\\Temp\\</TargetFilename>\n\
                <TargetFilename condition=\"end with\">.exe</TargetFilename>\n\
                </FileCreate>\n</RuleGroup>";
    for r in &rules {
        if check(base, r).verdict != Verdict::Dead {
            assert_ne!(check(more, r).verdict, Verdict::Dead);
        }
    }
}
