use super::*;
use crate::feasibility::{RuleSet, Verdict, ingest};

fn rule(yaml: &str) -> LoadedRule {
    let mut set = RuleSet::default();
    ingest(yaml, "test.yml", "linux", &mut set);
    assert_eq!(set.rules.len(), 1, "fixture should hold one linux rule");
    set.rules.remove(0)
}

fn auditd_rule(detection: &str) -> LoadedRule {
    rule(&format!(
        "title: t\nid: 00000000-0000-0000-0000-000000000000\n\
         logsource:\n    product: linux\n    service: auditd\n\
         detection:\n{detection}"
    ))
}

fn check(config: &str, r: &LoadedRule) -> Assessment {
    AuditConfig::parse("audit.rules", config).assess(r)
}

fn summaries(a: &Assessment) -> Vec<String> {
    a.reasons.iter().map(|r| r.summary.clone()).collect()
}

const EXECVE_RULE: &str =
    "    selection:\n        type: EXECVE\n        a0: arecord\n    condition: selection\n";

#[test]
fn execve_rule_is_dead_without_an_execve_rule() {
    let a = check("-D\n-b 8192\n", &auditd_rule(EXECVE_RULE));
    assert_eq!(a.verdict, Verdict::Dead);
    assert!(summaries(&a)[0].starts_with("no audit rule produces EXECVE records"));
}

#[test]
fn execve_rule_is_live_with_an_unfiltered_execve_rule() {
    let cfg = "-a always,exit -F arch=b64 -S execve -k exec\n";
    assert_eq!(check(cfg, &auditd_rule(EXECVE_RULE)).verdict, Verdict::Live);
}

#[test]
fn a_filter_on_the_only_producing_rule_makes_it_unknown() {
    let cfg = "-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295\n";
    let a = check(cfg, &auditd_rule(EXECVE_RULE));
    assert_eq!(a.verdict, Verdict::Unknown);
    assert_eq!(summaries(&a), vec!["audit rule filters on auid"]);
    assert_eq!(a.reasons[0].cite.as_ref().unwrap().line, 1);
}

#[test]
fn an_exec_watch_produces_execve_records_but_only_for_its_path() {
    let a = check(
        "-w /usr/bin/arecord -p x -k audio\n",
        &auditd_rule(EXECVE_RULE),
    );
    assert_eq!(a.verdict, Verdict::Unknown);
    // A write-only watch does not report executions at all.
    let a = check("-w /etc/passwd -p wa\n", &auditd_rule(EXECVE_RULE));
    assert_eq!(a.verdict, Verdict::Dead);
}

#[test]
fn one_live_branch_keeps_a_rule_alive() {
    let r = auditd_rule(
        "    selection_execve:\n        type: EXECVE\n        a0: arecord\n\
         \x20   selection_syscall:\n        type: SYSCALL\n        SYSCALL: memfd_create\n\
         \x20   condition: 1 of selection_*\n",
    );
    assert_eq!(
        check("-a always,exit -S execve\n", &r).verdict,
        Verdict::Live
    );
    let a = check("-a always,exit -S open\n", &r);
    assert_eq!(a.verdict, Verdict::Dead);
    let s = summaries(&a);
    assert!(s.iter().any(|x| x.contains("EXECVE")), "{s:?}");
    assert!(
        s.contains(&"no audit rule covers syscall memfd_create".to_string()),
        "{s:?}"
    );
}

#[test]
fn a_filter_that_can_never_match_does_not_kill_the_rule() {
    // `not filter` with a dead filter is always true.
    let r = auditd_rule(
        "    selection:\n        type: SYSCALL\n        SYSCALL: mknod\n\
         \x20   filter:\n        type: EXECVE\n        a0: mknod\n\
         \x20   condition: selection and not filter\n",
    );
    assert_eq!(
        check("-a always,exit -S mknod\n", &r).verdict,
        Verdict::Live
    );
}

#[test]
fn keys_must_be_set_by_some_rule() {
    let r = auditd_rule("    selection:\n        key: 'susp_activity'\n    condition: selection\n");
    let a = check("-a always,exit -S execve -k exec\n", &r);
    assert_eq!(a.verdict, Verdict::Dead);
    assert_eq!(
        summaries(&a),
        vec!["no audit rule sets key 'susp_activity'"]
    );
    let a = check("-w /usr/bin/wget -p x -k susp_activity\n", &r);
    assert_eq!(a.verdict, Verdict::Unknown);
    let a = check("-a always,exit -S connect -F key=susp_activity\n", &r);
    assert_eq!(a.verdict, Verdict::Live);
}

#[test]
fn an_earlier_unfiltered_never_rule_removes_its_syscalls() {
    let r = auditd_rule(
        "    selection:\n        type: SYSCALL\n        SYSCALL: mknod\n    condition: selection\n",
    );
    let a = check("-a never,exit -S mknod\n-a always,exit -S all\n", &r);
    assert_eq!(a.verdict, Verdict::Dead);
    assert_eq!(
        summaries(&a),
        vec!["syscall mknod is suppressed by a never rule"]
    );
    assert_eq!(a.reasons[0].cite.as_ref().unwrap().line, 1);
    // Order matters: first match wins, so a never rule *after* does nothing.
    let a = check("-a always,exit -S all\n-a never,exit -S mknod\n", &r);
    assert_eq!(a.verdict, Verdict::Live);
    // -A prepends, so it wins even when written last.
    let a = check("-a always,exit -S all\n-A never,exit -S mknod\n", &r);
    assert_eq!(a.verdict, Verdict::Dead);
    // A never rule for one ABI leaves the other ABI's events alone, and a
    // filtered never rule only drops a slice: neither proves anything, and
    // both are reported as unmodeled instead.
    for never in [
        "-a never,exit -F arch=b64 -S mknod",
        "-a never,exit -S mknod -F auid=0",
    ] {
        let cfg = AuditConfig::parse("audit.rules", &format!("{never}\n-a always,exit -S all\n"));
        assert_ne!(cfg.assess(&r).verdict, Verdict::Dead);
        assert_eq!(cfg.unmodeled_filters().len(), 1);
    }
}

#[test]
fn never_task_switches_off_syscall_auditing() {
    let a = check(
        "-a task,never\n-a always,exit -S execve\n",
        &auditd_rule(EXECVE_RULE),
    );
    assert_eq!(a.verdict, Verdict::Dead);
    assert_eq!(
        summaries(&a),
        vec!["syscall auditing is switched off by a never,task rule"]
    );
}

#[test]
fn disabled_auditing_kills_everything_and_reenabling_restores_it() {
    let r = auditd_rule(EXECVE_RULE);
    assert_eq!(
        check("-a always,exit -S execve\n-e 0\n", &r).verdict,
        Verdict::Dead
    );
    assert_eq!(
        check("-e 0\n-a always,exit -S execve\n-e 2\n", &r).verdict,
        Verdict::Live
    );
}

#[test]
fn excluded_record_types_are_dead_with_the_line() {
    let a = check(
        "-a always,exit -S execve\n-a always,exclude -F msgtype=EXECVE\n",
        &auditd_rule(EXECVE_RULE),
    );
    assert_eq!(a.verdict, Verdict::Dead);
    assert_eq!(summaries(&a), vec!["EXECVE records are excluded"]);
    assert_eq!(a.reasons[0].cite.as_ref().unwrap().line, 2);
}

#[test]
fn user_space_record_types_are_never_proven_dead() {
    let r = auditd_rule("    selection:\n        type: ADD_USER\n    condition: selection\n");
    assert_eq!(check("-D\n", &r).verdict, Verdict::Unknown);
    let r = auditd_rule(
        "    selection:\n        type:\n            - TTY\n            - USER_TTY\n    condition: selection\n",
    );
    assert_eq!(check("-D\n", &r).verdict, Verdict::Unknown);
    assert_eq!(check("-a never,user\n", &r).verdict, Verdict::Dead);
}

#[test]
fn keyword_rules_need_only_some_record() {
    let r = auditd_rule("    keywords:\n        - 'passwd'\n    condition: keywords\n");
    assert_eq!(
        check("-a always,exit -S execve\n", &r).verdict,
        Verdict::Live
    );
    assert_eq!(check("-D\n", &r).verdict, Verdict::Unknown);
}

#[test]
fn delete_all_resets_earlier_rules() {
    let r = auditd_rule(EXECVE_RULE);
    assert_eq!(
        check("-a always,exit -S execve\n-D\n", &r).verdict,
        Verdict::Dead
    );
}

fn proc_rule(detection: &str) -> LoadedRule {
    rule(&format!(
        "title: t\nid: 00000000-0000-0000-0000-000000000001\n\
         logsource:\n    product: linux\n    category: process_creation\n\
         detection:\n{detection}"
    ))
}

fn check_pc(config: &str, r: &LoadedRule) -> Assessment {
    AuditConfig::parse("audit.rules", config)
        .with_process_creation(true)
        .assess(r)
}

const NC_RULE: &str = "    sel:\n        Image|endswith: /nc\n        CommandLine|contains: ' -e '\n    condition: sel\n";

#[test]
fn other_log_sources_are_not_analyzed() {
    let r = rule(
        "title: t\nid: x\nlogsource:\n    product: linux\n    category: file_event\n\
         detection:\n    sel:\n        TargetFilename|endswith: /x\n    condition: sel\n",
    );
    let a = check_pc("-a always,exit -S execve\n", &r);
    assert_eq!(a.verdict, Verdict::NotAnalyzed);
    assert_eq!(
        summaries(&a),
        vec!["log source not described by an auditd config: linux/file_event"]
    );
}

#[test]
fn process_creation_is_not_analyzed_unless_declared() {
    let a = check("-a always,exit -S execve\n", &proc_rule(NC_RULE));
    assert_eq!(a.verdict, Verdict::NotAnalyzed);
    assert!(
        summaries(&a)[0].contains("--process-creation auditd"),
        "{a:?}"
    );
}

#[test]
fn process_creation_is_dead_without_exec_auditing() {
    let a = check_pc("-D\n-w /etc/passwd -p wa\n", &proc_rule(NC_RULE));
    assert_eq!(a.verdict, Verdict::Dead);
    assert!(summaries(&a)[0].starts_with("no audit rule records process execution"));
}

#[test]
fn process_creation_is_live_with_an_unfiltered_execve_rule() {
    let cfg = "-a always,exit -F arch=b64 -S execve -S execveat -k process_creation\n";
    assert_eq!(check_pc(cfg, &proc_rule(NC_RULE)).verdict, Verdict::Live);
    // Keyword searches need only that some exec is recorded.
    let kw = proc_rule("    keywords:\n        - 'nc -e'\n    condition: keywords\n");
    assert_eq!(check_pc(cfg, &kw).verdict, Verdict::Live);
}

#[test]
fn exec_watches_and_filters_make_process_creation_unknown() {
    // A -p x watch records only its own path, and a symlink can make that
    // path any name, so it never proves an Image unreachable.
    let a = check_pc("-w /usr/bin/wget -p x -k susp\n", &proc_rule(NC_RULE));
    assert_eq!(a.verdict, Verdict::Unknown);
    assert_eq!(
        summaries(&a),
        vec!["only path watches (-w) produce these records"]
    );
    let a = check_pc(
        "-a always,exit -F arch=b64 -S execve -F euid=0 -k rootcmd\n",
        &proc_rule(NC_RULE),
    );
    assert_eq!(a.verdict, Verdict::Unknown);
    assert_eq!(summaries(&a), vec!["audit rule filters on euid"]);
}

#[test]
fn a_never_rule_on_execve_kills_process_creation_with_its_line() {
    let cfg = "-a never,exit -S execve\n-a always,exit -S execve -k exec\n";
    let a = check_pc(cfg, &proc_rule(NC_RULE));
    assert_eq!(a.verdict, Verdict::Dead);
    assert_eq!(summaries(&a), vec!["execve is suppressed by a never rule"]);
    assert_eq!(a.reasons[0].cite.as_ref().unwrap().line, 1);
    // never,task switches off syscall auditing altogether.
    let a = check_pc(
        "-a never,task\n-a always,exit -S execve\n",
        &proc_rule(NC_RULE),
    );
    assert_eq!(a.verdict, Verdict::Dead);
}

#[test]
fn parent_fields_are_unknown_not_dead() {
    let r = proc_rule(
        "    sel:\n        ParentImage|endswith: /java\n        Image|endswith: /sh\n    condition: sel\n",
    );
    let a = check_pc("-a always,exit -S execve\n", &r);
    assert_eq!(a.verdict, Verdict::Unknown);
    assert!(summaries(&a)[0].starts_with("needs ParentImage"), "{a:?}");
    // Without exec auditing it is still dead: the event itself is missing.
    assert_eq!(check_pc("-b 8192\n", &r).verdict, Verdict::Dead);
}

#[test]
fn a_parent_field_in_a_filter_does_not_hold_the_rule_back() {
    // `selection and not filter`: a filter that may never match leaves the
    // selection as a live path.
    let r = proc_rule(
        "    sel:\n        Image|endswith: /sh\n    filter:\n        ParentImage: /usr/bin/make\n\
         \x20   condition: sel and not filter\n",
    );
    assert_eq!(
        check_pc("-a always,exit -S execve\n", &r).verdict,
        Verdict::Live
    );
}

#[test]
fn process_creation_note_names_the_mapping() {
    let cfg = AuditConfig::parse("a.rules", "").with_process_creation(true);
    let notes = cfg.notes();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("Image <- SYSCALL exe"), "{notes:?}");
    assert!(AuditConfig::parse("a.rules", "").notes().is_empty());
}

#[test]
fn unreadable_lines_are_reported_not_used() {
    let cfg = AuditConfig::parse("a.rules", "-a always,exit -S execve\n--frobnicate\n");
    assert_eq!(cfg.warnings.len(), 1);
    assert_eq!(cfg.warnings[0].0.line, 2);
    assert_eq!(cfg.assess(&auditd_rule(EXECVE_RULE)).verdict, Verdict::Live);
}

/// Adding collection never makes a rule dead that was not dead before.
#[test]
fn adding_an_always_rule_never_creates_a_dead_verdict() {
    let rules = [
        auditd_rule(EXECVE_RULE),
        auditd_rule(
            "    selection:\n        type: SYSCALL\n        SYSCALL: mknod\n    condition: selection\n",
        ),
        auditd_rule("    selection:\n        key: k1\n    condition: selection\n"),
        auditd_rule(
            "    a:\n        type: PATH\n        name: /etc/shadow\n    b:\n        type: SOCKADDR\n    condition: a or not b\n",
        ),
        proc_rule(NC_RULE),
        proc_rule("    sel:\n        ParentImage|endswith: /java\n    condition: sel\n"),
    ];
    let base = [
        "",
        "-a never,exit -S mknod\n",
        "-a always,exit -S open -F auid>=1000\n",
        "-w /etc -p wa -k k1\n",
        "-a never,exit -S execve\n",
    ];
    let additions = [
        "-a always,exit -S execve\n",
        "-a always,exit -S all -F success=1\n",
        "-a always,exit -S connect -k k1\n",
        "-w /bin/x -p x\n",
    ];
    for r in &rules {
        for b in base {
            let before = check_pc(b, r).verdict;
            for add in additions {
                let after = check_pc(&format!("{b}{add}"), r).verdict;
                assert!(
                    before == Verdict::Dead || after != Verdict::Dead,
                    "adding {add:?} to {b:?} made {:?} dead",
                    r.rule.as_ref().map(|d| d.title.clone())
                );
            }
        }
    }
}
