//! Feasibility against a SIEM's field list: which rules can never fire on the
//! data already indexed, because a field every path through them needs is not
//! there.
//!
//! The input is a list of field names taken from the SIEM itself, not a sensor
//! config: an Elasticsearch `_mapping` or `_field_caps` response, a Splunk
//! `| fieldsummary` export (CSV or JSON), or a plain list, one per line. That
//! makes it sensor-agnostic: whatever pipeline fills the index, the list says
//! what reached it.
//!
//! What a missing field proves, and what it does not:
//!
//! - An Elastic mapping only gains a field once a document carrying it is
//!   indexed (or a template declares it), and runtime fields are listed too. A
//!   Splunk `fieldsummary` runs a search, so search-time extractions are in it,
//!   over the window searched. A field absent from either was never seen in
//!   that data, so a rule that needs it cannot have matched there: that is the
//!   claim [`super::Verdict::Dead`] makes here, and the report says so. It is
//!   a claim about the indexed data, not about the sensor.
//! - A field *present* says nothing about its values: `Live` here is "every
//!   field one path needs is indexed", the weakest live there is.
//! - The one way this analysis can call a working rule dead is a SIEM that
//!   renames a field with no alias known here. Names are compared
//!   case-insensitively, whole or by final dotted segment
//!   (`winlog.event_data.Image` carries `Image`), and through a built-in table
//!   of Elastic Common Schema and Splunk CIM names; `--siem-field-map` adds
//!   more. Every alias can only add a match, never remove one, and each `Dead`
//!   names the field it looked for and every name it tried.
//!
//! Which rules a list describes is the caller's to say ([`Scope`]): a field
//! list from a Sysmon index says nothing about PowerShell rules, and putting
//! those to it would call them dead for the wrong reason.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use serde_json::Value as Json;

use super::{Assessment, Citation, Feasible, LoadedRule, Reason, RuleKind, decide};
use crate::sigma_eval::ClauseView;

/// One `product[/category[/service]]` the field list describes. An empty
/// part matches anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// `logsource.product`, lowercase.
    pub product: String,
    /// `logsource.category`, lowercase; empty = any.
    pub category: String,
    /// `logsource.service`, lowercase; empty = any.
    pub service: String,
}

impl Scope {
    /// Parse `windows/process_creation`, `linux//auditd`, `windows`. `*` is the
    /// same as leaving a part empty.
    pub fn parse(s: &str) -> Result<Scope, String> {
        let parts: Vec<String> = s
            .trim()
            .split('/')
            .map(|p| {
                let p = p.trim().to_lowercase();
                if p == "*" { String::new() } else { p }
            })
            .collect();
        if parts.len() > 3 || parts[0].is_empty() {
            return Err(format!(
                "scope '{s}' is not PRODUCT[/CATEGORY[/SERVICE]] (e.g. windows/process_creation)"
            ));
        }
        Ok(Scope {
            product: parts[0].clone(),
            category: parts.get(1).cloned().unwrap_or_default(),
            service: parts.get(2).cloned().unwrap_or_default(),
        })
    }

    /// Parse a comma-separated list of scopes, all for one product.
    pub fn parse_list(s: &str) -> Result<Vec<Scope>, String> {
        let scopes = s
            .split(',')
            .filter(|p| !p.trim().is_empty())
            .map(Scope::parse)
            .collect::<Result<Vec<_>, _>>()?;
        let Some(first) = scopes.first() else {
            return Err("empty scope".into());
        };
        if scopes.iter().any(|x| x.product != first.product) {
            return Err(
                "every scope must name the same product (one field list, one product per run)"
                    .into(),
            );
        }
        Ok(scopes)
    }

    fn label(&self) -> String {
        let mut parts = vec![self.product.as_str()];
        if !self.category.is_empty() || !self.service.is_empty() {
            parts.push(if self.category.is_empty() {
                "*"
            } else {
                &self.category
            });
        }
        if !self.service.is_empty() {
            parts.push(&self.service);
        }
        parts.join("/")
    }

    fn covers(&self, rule: &LoadedRule) -> bool {
        let ls = &rule.logsource;
        ls.product == self.product
            && (self.category.is_empty() || ls.category == self.category)
            && (self.service.is_empty() || ls.service == self.service)
    }
}

/// Built-in alternative names for Sigma fields: Elastic Common Schema, then
/// Splunk CIM. Keys are lowercase Sigma field names. Only ever widens a match.
const ALIASES: &[(&str, &[&str])] = &[
    (
        "image",
        &["process.executable", "process_path", "process_exec"],
    ),
    (
        "commandline",
        &["process.command_line", "process.args", "process"],
    ),
    (
        "parentimage",
        &[
            "process.parent.executable",
            "parent_process_path",
            "parent_process_exec",
        ],
    ),
    (
        "parentcommandline",
        &[
            "process.parent.command_line",
            "process.parent.args",
            "parent_process",
        ],
    ),
    (
        "originalfilename",
        &["process.pe.original_file_name", "original_file_name"],
    ),
    ("user", &["user.name", "user"]),
    (
        "currentdirectory",
        &["process.working_directory", "process_current_directory"],
    ),
    ("processid", &["process.pid", "process_id"]),
    (
        "parentprocessid",
        &["process.parent.pid", "parent_process_id"],
    ),
    ("integritylevel", &["process_integrity_level"]),
    (
        "hashes",
        &[
            "process.hash.sha256",
            "process.hash.sha1",
            "process.hash.md5",
            "file.hash.sha256",
            "process_hash",
        ],
    ),
    ("company", &["process.pe.company"]),
    ("description", &["process.pe.description"]),
    ("product", &["process.pe.product"]),
    ("fileversion", &["process.pe.file_version"]),
    ("targetfilename", &["file.path", "file_path"]),
    ("imageloaded", &["dll.path", "file.path", "file_path"]),
    ("sourceimage", &["process.executable", "process_path"]),
    ("destinationip", &["destination.ip", "dest_ip"]),
    ("destinationport", &["destination.port", "dest_port"]),
    ("destinationhostname", &["destination.domain", "dest_host"]),
    ("sourceip", &["source.ip", "src_ip"]),
    ("sourceport", &["source.port", "src_port"]),
    ("sourcehostname", &["source.domain", "src_host"]),
    ("queryname", &["dns.question.name", "query"]),
    ("queryresults", &["dns.answers.data", "answer"]),
    ("targetobject", &["registry.path", "registry_path"]),
    ("details", &["registry.data.strings", "registry_value_data"]),
    ("eventid", &["event.code", "eventcode", "signature_id"]),
    ("eventtype", &["event.action"]),
    ("computername", &["host.name", "host", "dest"]),
    ("scriptblocktext", &["powershell.file.script_block_text"]),
    ("servicename", &["service.name", "service_name"]),
    ("pipename", &["file.name", "file.path"]),
    ("exe", &["process.executable", "process_path"]),
    ("comm", &["process.name", "process_name"]),
    ("type", &["auditd.message_type", "event.action"]),
];

/// A SIEM field list, scoped to the rules it describes.
#[derive(Debug, Clone)]
pub struct FieldList {
    /// The files read, in order.
    pub files: Vec<String>,
    /// Lines that could not be read as a field name. Never evidence.
    pub warnings: Vec<(Citation, String)>,
    /// What each file was read as (`elastic mapping`, `splunk csv`, …).
    pub formats: Vec<&'static str>,
    scopes: Vec<Scope>,
    /// Every field name, lowercase.
    names: BTreeSet<String>,
    /// The final dotted segment of every field name, lowercase.
    leaves: HashSet<String>,
    /// From `--siem-field-map`: lowercase Sigma field -> SIEM names.
    extra: BTreeMap<String, Vec<String>>,
}

impl FieldList {
    /// An empty list for `scopes`; add fields with [`FieldList::add_text`].
    pub fn new(scopes: Vec<Scope>) -> FieldList {
        FieldList {
            files: Vec::new(),
            warnings: Vec::new(),
            formats: Vec::new(),
            scopes,
            names: BTreeSet::new(),
            leaves: HashSet::new(),
            extra: BTreeMap::new(),
        }
    }

    /// Read one field-list file (see the module docs for the formats).
    pub fn add_file(&mut self, path: &Path) -> std::io::Result<usize> {
        let text = std::fs::read_to_string(path)?;
        Ok(self.add_text(&path.to_string_lossy(), &text))
    }

    /// Add the fields in `text`, as though read from `name`. Returns how many
    /// field names it held (before de-duplication).
    pub fn add_text(&mut self, name: &str, text: &str) -> usize {
        self.files.push(name.to_string());
        let (format, fields) = parse_fields(name, text, &mut self.warnings);
        self.formats.push(format);
        let n = fields.len();
        for f in fields {
            self.insert(&f);
        }
        n
    }

    fn insert(&mut self, field: &str) {
        let f = field.trim().to_lowercase();
        if f.is_empty() {
            return;
        }
        // Elastic multi-fields (`message.keyword`) carry their parent.
        if let Some(parent) = f.strip_suffix(".keyword") {
            self.insert(parent);
        }
        if let Some(leaf) = f.rsplit('.').next() {
            self.leaves.insert(leaf.to_string());
        }
        self.names.insert(f);
    }

    /// Add Sigma → SIEM field names from a YAML map: `Image: process.exe` or
    /// `Image: [a, b]`. Returns how many Sigma fields it named.
    pub fn add_map_text(&mut self, text: &str) -> Result<usize, String> {
        let v: serde_norway::Value =
            serde_norway::from_str(text).map_err(|e| format!("not a YAML map: {e}"))?;
        let Some(m) = v.as_mapping() else {
            return Err("expected a YAML map of Sigma field: SIEM field(s)".into());
        };
        let mut n = 0;
        for (k, val) in m {
            let Some(k) = k.as_str() else { continue };
            let names: Vec<String> = match val {
                serde_norway::Value::String(s) => vec![s.clone()],
                serde_norway::Value::Sequence(seq) => seq
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect(),
                _ => return Err(format!("'{k}': expected a field name or a list of them")),
            };
            self.extra
                .entry(k.to_lowercase())
                .or_default()
                .extend(names.into_iter().map(|s| s.to_lowercase()));
            n += 1;
        }
        Ok(n)
    }

    /// Distinct field names held.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether the list holds no fields.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The product every scope names.
    pub fn product(&self) -> &str {
        self.scopes
            .first()
            .map(|s| s.product.as_str())
            .unwrap_or("")
    }

    /// The names tried for a Sigma field, beyond the field itself.
    fn aliases(&self, field: &str) -> Vec<String> {
        let key = field.to_lowercase();
        let mut out: Vec<String> = ALIASES
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.iter().map(|s| s.to_string()).collect())
            .unwrap_or_default();
        if let Some(extra) = self.extra.get(&key) {
            for e in extra {
                if !out.contains(e) {
                    out.push(e.clone());
                }
            }
        }
        out
    }

    /// Whether the indexed data carries `field` under any name tried.
    pub fn carries(&self, field: &str) -> bool {
        let f = field.to_lowercase();
        if self.names.contains(&f) || (!f.contains('.') && self.leaves.contains(&f)) {
            return true;
        }
        self.aliases(field).iter().any(|a| self.names.contains(a))
    }

    /// Assumptions a report should print next to the counts.
    pub fn notes(&self) -> Vec<String> {
        let mut notes = vec![
            "DEAD means: every way the rule can fire needs a field that never appears in \
             the field list given. That is a claim about the data the list was taken from \
             (an index mapping, a fieldsummary window), not about the sensor."
                .to_string(),
            format!(
                "Fields are matched case-insensitively, by full name, by final dotted segment, \
                 and through {} built-in ECS / Splunk CIM aliases{}. A field the SIEM renames \
                 with no known alias reads as missing: check a DEAD rule's reason before acting \
                 on it, and add the name with --siem-field-map.",
                ALIASES.len(),
                if self.extra.is_empty() {
                    String::new()
                } else {
                    format!(" plus {} from --siem-field-map", self.extra.len())
                }
            ),
            "A field present says nothing about its values: LIVE means every field one path \
             through the rule needs is indexed."
                .to_string(),
        ];
        notes.push(format!(
            "Rules checked: those whose log source is {}.",
            self.scopes
                .iter()
                .map(Scope::label)
                .collect::<Vec<_>>()
                .join(", ")
        ));
        notes
    }

    /// Assess one rule.
    pub fn assess(&self, rule: &LoadedRule) -> Assessment {
        match rule.kind {
            RuleKind::Correlation => {
                return Assessment::not_analyzed("correlation rule (no detection of its own)");
            }
            RuleKind::Filter => {
                return Assessment::not_analyzed("filter rule (modifies other rules)");
            }
            RuleKind::Detection => {}
        }
        if !self.scopes.iter().any(|s| s.covers(rule)) {
            return Assessment::not_analyzed(format!(
                "log source outside --siem-scope: {}",
                rule.logsource.label()
            ));
        }
        let Some(det) = &rule.rule else {
            return Assessment::not_analyzed("detection could not be parsed");
        };
        decide(det, &|clauses| match clauses {
            // A keyword search needs only that some record exists.
            None => Feasible::Yes,
            Some(c) => self.group(c),
        })
    }

    fn group(&self, clauses: &[ClauseView]) -> Feasible {
        let mut missing = Vec::new();
        for c in clauses {
            if c.absent_ok || self.carries(c.field) {
                continue;
            }
            let tried = self.aliases(c.field);
            let summary = if tried.is_empty() {
                format!("field `{}` is not in the field list", c.field)
            } else {
                format!(
                    "field `{}` is not in the field list (also tried: {})",
                    c.field,
                    tried.join(", ")
                )
            };
            missing.push(Reason {
                summary,
                cite: None,
            });
        }
        if missing.is_empty() {
            Feasible::Yes
        } else {
            Feasible::Never(missing)
        }
    }
}

/// Every rule, assessed.
pub fn assess_all<'r>(
    list: &FieldList,
    rules: &'r [LoadedRule],
) -> Vec<(&'r LoadedRule, Assessment)> {
    rules.iter().map(|r| (r, list.assess(r))).collect()
}

/// Read field names out of `text`, whatever shape it is in.
fn parse_fields(
    name: &str,
    text: &str,
    warnings: &mut Vec<(Citation, String)>,
) -> (&'static str, Vec<String>) {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<Json>(trimmed) {
            return json_fields(&v);
        }
        // Splunk's `output_mode=json` export: one object per line.
        let mut out = Vec::new();
        let mut any = false;
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Json>(line) {
                Ok(v) => {
                    let row = v.get("result").unwrap_or(&v);
                    if let Some(f) = row.get("field").and_then(Json::as_str) {
                        out.push(f.to_string());
                        any = true;
                    }
                }
                Err(_) => warnings.push((
                    Citation {
                        file: name.to_string(),
                        line: i + 1,
                    },
                    "not JSON; line ignored".into(),
                )),
            }
        }
        if any {
            return ("splunk json", out);
        }
        return ("json (no fields found)", out);
    }
    let mut lines = text.lines();
    if let Some(header) = lines.next() {
        let cells = csv_cells(header);
        if let Some(col) = cells.iter().position(|c| c.eq_ignore_ascii_case("field")) {
            let mut out = Vec::new();
            for line in lines {
                if let Some(f) = csv_cells(line).get(col)
                    && !f.is_empty()
                {
                    out.push(f.clone());
                }
            }
            return ("splunk csv", out);
        }
    }
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l.contains(char::is_whitespace) || l.contains(',') {
            warnings.push((
                Citation {
                    file: name.to_string(),
                    line: i + 1,
                },
                "not a single field name; line ignored".into(),
            ));
            continue;
        }
        out.push(l.to_string());
    }
    ("field list", out)
}

/// Fields out of a JSON document: an Elastic `_field_caps` response, anything
/// holding Elastic `properties` / `runtime` mappings (a `_mapping` response, an
/// index template), a Splunk results document, or a bare array of names.
fn json_fields(v: &Json) -> (&'static str, Vec<String>) {
    let mut out = Vec::new();
    if let Some(caps) = v.get("fields").and_then(Json::as_object)
        && (v.get("indices").is_some() || caps.values().all(Json::is_object))
    {
        out.extend(caps.keys().cloned());
        return ("elastic field_caps", out);
    }
    if let Some(arr) = v
        .as_array()
        .or_else(|| v.get("results").and_then(Json::as_array))
    {
        for item in arr {
            match item {
                Json::String(s) => out.push(s.clone()),
                other => {
                    let row = other.get("result").unwrap_or(other);
                    if let Some(f) = row.get("field").and_then(Json::as_str) {
                        out.push(f.to_string());
                    }
                }
            }
        }
        return ("splunk json", out);
    }
    walk_mappings(v, &mut out);
    ("elastic mapping", out)
}

/// Find every `properties` and `runtime` object under `v` and flatten it.
fn walk_mappings(v: &Json, out: &mut Vec<String>) {
    let Some(obj) = v.as_object() else { return };
    for (k, child) in obj {
        match k.as_str() {
            "properties" => flatten_properties(child, "", out),
            "runtime" => {
                if let Some(r) = child.as_object() {
                    out.extend(r.keys().cloned());
                }
            }
            _ => walk_mappings(child, out),
        }
    }
}

fn flatten_properties(props: &Json, prefix: &str, out: &mut Vec<String>) {
    let Some(obj) = props.as_object() else { return };
    for (name, def) in obj {
        let full = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}.{name}")
        };
        out.push(full.clone());
        if let Some(sub) = def.get("properties") {
            flatten_properties(sub, &full, out);
        }
        if let Some(multi) = def.get("fields").and_then(Json::as_object) {
            out.extend(multi.keys().map(|m| format!("{full}.{m}")));
        }
    }
}

/// Split one CSV line, honoring double quotes.
fn csv_cells(line: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.trim_end_matches('\r').chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => cells.push(std::mem::take(&mut cur).trim().to_string()),
            (c, _) => cur.push(c),
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

#[cfg(test)]
mod tests;
