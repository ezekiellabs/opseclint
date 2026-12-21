use super::*;
use crate::feasibility::{RuleSet, Verdict, ingest};

fn rule(product: &str, category: &str, detection: &str) -> LoadedRule {
    let mut set = RuleSet::default();
    ingest(
        &format!(
            "title: t\nid: 00000000-0000-0000-0000-000000000000\n\
             logsource:\n    product: {product}\n    category: {category}\n\
             detection:\n{detection}"
        ),
        "test.yml",
        product,
        &mut set,
    );
    assert_eq!(set.rules.len(), 1, "fixture should hold one rule");
    set.rules.remove(0)
}

fn list(scope: &str, text: &str) -> FieldList {
    let mut l = FieldList::new(Scope::parse_list(scope).unwrap());
    l.add_text("fields.txt", text);
    l
}

fn rundll() -> LoadedRule {
    rule(
        "windows",
        "process_creation",
        "    selection:\n        Image|endswith: '\\rundll32.exe'\n        CommandLine|contains: 'javascript:'\n    condition: selection\n",
    )
}

fn summaries(a: &Assessment) -> Vec<String> {
    a.reasons.iter().map(|r| r.summary.clone()).collect()
}

#[test]
fn every_field_present_is_live() {
    let l = list("windows/process_creation", "Image\nCommandLine\n");
    assert_eq!(l.assess(&rundll()).verdict, Verdict::Live);
}

#[test]
fn a_needed_field_missing_is_dead_and_named() {
    let l = list("windows/process_creation", "Image\nUser\n");
    let a = l.assess(&rundll());
    assert_eq!(a.verdict, Verdict::Dead);
    let s = summaries(&a);
    assert_eq!(s.len(), 1, "{s:?}");
    assert!(s[0].contains("`CommandLine`"), "{s:?}");
    assert!(s[0].contains("process.command_line"), "{s:?}");
}

#[test]
fn ecs_names_and_dotted_leaves_count() {
    let ecs = list(
        "windows/process_creation",
        "process.executable\nprocess.command_line\n",
    );
    assert_eq!(ecs.assess(&rundll()).verdict, Verdict::Live);
    let beats = list(
        "windows/process_creation",
        "winlog.event_data.Image\nwinlog.event_data.CommandLine\n",
    );
    assert_eq!(beats.assess(&rundll()).verdict, Verdict::Live);
}

#[test]
fn field_names_compare_case_insensitively() {
    let l = list("windows/process_creation", "image\ncommandline\n");
    assert_eq!(l.assess(&rundll()).verdict, Verdict::Live);
}

#[test]
fn a_user_map_rescues_a_renamed_field() {
    let mut l = list("windows/process_creation", "proc_path\ncmd\n");
    assert_eq!(l.assess(&rundll()).verdict, Verdict::Dead);
    l.add_map_text("Image: proc_path\nCommandLine: [cmd]\n")
        .unwrap();
    assert_eq!(l.assess(&rundll()).verdict, Verdict::Live);
}

#[test]
fn one_live_alternative_keeps_a_rule_live() {
    let r = rule(
        "windows",
        "process_creation",
        "    a:\n        Image|endswith: '\\x.exe'\n    b:\n        OriginalFileName: 'x.exe'\n    condition: a or b\n",
    );
    let l = list("windows/process_creation", "Image\n");
    assert_eq!(l.assess(&r).verdict, Verdict::Live);
}

#[test]
fn a_missing_field_under_not_does_not_kill() {
    let r = rule(
        "windows",
        "process_creation",
        "    selection:\n        Image|endswith: '\\x.exe'\n    filter:\n        ParentImage|endswith: '\\y.exe'\n    condition: selection and not filter\n",
    );
    let l = list("windows/process_creation", "Image\n");
    assert_eq!(l.assess(&r).verdict, Verdict::Live);
}

#[test]
fn null_and_exists_false_need_no_field() {
    for clause in [
        "ParentImage: null",
        "ParentImage: [null, 'x']",
        "ParentImage: ''",
        "ParentImage|exists: false",
    ] {
        let r = rule(
            "windows",
            "process_creation",
            &format!(
                "    selection:\n        Image|endswith: '\\x.exe'\n        {clause}\n    condition: selection\n"
            ),
        );
        let l = list("windows/process_creation", "Image\n");
        assert_eq!(l.assess(&r).verdict, Verdict::Live, "{clause}");
    }
    let r = rule(
        "windows",
        "process_creation",
        "    selection:\n        Image|endswith: '\\x.exe'\n        ParentImage|exists: true\n    condition: selection\n",
    );
    let l = list("windows/process_creation", "Image\n");
    assert_eq!(l.assess(&r).verdict, Verdict::Dead);
}

#[test]
fn keyword_searches_need_no_field() {
    let r = rule(
        "linux",
        "process_creation",
        "    keywords:\n        - 'evil'\n    condition: keywords\n",
    );
    let l = list("linux", "host.name\n");
    assert_eq!(l.assess(&r).verdict, Verdict::Live);
}

#[test]
fn rules_outside_the_scope_are_not_analyzed() {
    let r = rule(
        "windows",
        "registry_set",
        "    selection:\n        TargetObject|contains: 'Run'\n    condition: selection\n",
    );
    let l = list("windows/process_creation", "Image\n");
    let a = l.assess(&r);
    assert_eq!(a.verdict, Verdict::NotAnalyzed);
    assert!(summaries(&a)[0].contains("--siem-scope"));
    let any = list("windows", "Image\n");
    assert_eq!(any.assess(&r).verdict, Verdict::Dead);
}

#[test]
fn scopes_parse_and_must_share_a_product() {
    let s = Scope::parse_list("windows/process_creation, windows/*/security").unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(s[1].category, "");
    assert_eq!(s[1].service, "security");
    assert!(Scope::parse_list("windows,linux").is_err());
    assert!(Scope::parse("a/b/c/d").is_err());
    assert!(Scope::parse("/process_creation").is_err());
}

#[test]
fn reads_an_elastic_mapping_with_multi_and_runtime_fields() {
    let json = r#"{"logs-x":{"mappings":{
        "runtime":{"rt_field":{"type":"keyword"}},
        "properties":{
          "process":{"properties":{
            "executable":{"type":"keyword"},
            "command_line":{"type":"wildcard","fields":{"text":{"type":"match_only_text"}}}}},
          "message":{"type":"text","fields":{"keyword":{"type":"keyword"}}}}}}}"#;
    let mut l = FieldList::new(Scope::parse_list("windows").unwrap());
    l.add_text("m.json", json);
    assert_eq!(l.formats, vec!["elastic mapping"]);
    for f in [
        "process.executable",
        "process.command_line",
        "process.command_line.text",
        "message",
        "rt_field",
    ] {
        assert!(l.carries(f), "{f}");
    }
    assert_eq!(l.assess(&rundll()).verdict, Verdict::Live);
}

#[test]
fn reads_field_caps() {
    let json = r#"{"indices":["a"],"fields":{"process.executable":{"keyword":{}},"user.name":{"keyword":{}}}}"#;
    let mut l = FieldList::new(Scope::parse_list("windows").unwrap());
    l.add_text("caps.json", json);
    assert_eq!(l.formats, vec!["elastic field_caps"]);
    assert!(l.carries("Image"));
    assert!(l.carries("User"));
    assert!(!l.carries("CommandLine"));
}

#[test]
fn reads_splunk_fieldsummary_exports() {
    let csv = "field,count,distinct_count\n\"Image\",120,4\nCommandLine,120,90\n";
    let mut l = FieldList::new(Scope::parse_list("windows").unwrap());
    l.add_text("fs.csv", csv);
    assert_eq!(l.formats, vec!["splunk csv"]);
    assert_eq!(l.len(), 2);

    let ndjson = "{\"preview\":false,\"result\":{\"field\":\"Image\",\"count\":\"3\"}}\n\
                  {\"preview\":false,\"result\":{\"field\":\"User\",\"count\":\"3\"}}\n";
    let mut l = FieldList::new(Scope::parse_list("windows").unwrap());
    l.add_text("fs.json", ndjson);
    assert_eq!(l.formats, vec!["splunk json"]);
    assert!(l.carries("User"));

    let rest = r#"{"results":[{"field":"Image"},{"field":"ParentImage"}]}"#;
    let mut l = FieldList::new(Scope::parse_list("windows").unwrap());
    l.add_text("fs.json", rest);
    assert!(l.carries("ParentImage"));
}

#[test]
fn a_plain_list_skips_comments_and_flags_junk() {
    let mut l = FieldList::new(Scope::parse_list("windows").unwrap());
    l.add_text("f.txt", "# from index=sysmon\nImage\n\nnot a field\n");
    assert_eq!(l.len(), 1);
    assert_eq!(l.warnings.len(), 1);
    assert_eq!(l.warnings[0].0.line, 4);
}
