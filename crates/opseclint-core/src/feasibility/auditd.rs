//! auditd: read an `audit.rules` configuration and decide which
//! `service: auditd` Sigma rules it can ever feed.
//!
//! The model is deliberately coarse, and every simplification errs toward
//! *not* calling a rule dead:
//!
//! - A Sigma auditd rule is judged on three things the configuration actually
//!   controls: the record `type`, the syscall (`SYSCALL` / `syscall`), and the
//!   audit `key`. Content fields (`a0`, `exe`, `name`, …) are what a record
//!   *says*, not whether it exists, so they never make a rule dead.
//! - Record fields are treated as belonging to the whole event, the way SIEMs
//!   merge an event's `SYSCALL` / `EXECVE` / `PATH` records. That only widens
//!   what counts as feasible.
//! - Rule order matters the way the kernel applies it: the first matching rule
//!   in the exit list wins, so an unfiltered `-a never,exit` *before* an
//!   `always` rule removes its syscalls from it. A `never` rule with filters
//!   makes the later rule *filtered*, not dead.
//! - Record types the kernel only emits alongside syscall events (`SYSCALL`,
//!   `EXECVE`, `PATH`, `SOCKADDR`, …) need an audit rule. Every other type
//!   (`USER_LOGIN`, `TTY`, `SERVICE_STOP`, `AVC`, …) comes from user space or
//!   another kernel subsystem, so the rules file cannot show it is absent —
//!   unless an `exclude` rule drops it.
//! - Any `-F` filter other than `key` (and `arch`, on an `always` rule) (`auid`, `exe`, `path`,
//!   `success`, …) makes the rule filtered. Whether a filtered rule's records
//!   satisfy a detection is a question this pass does not try to answer.
//! - A `never` or `exclude` rule *with* filters is a noise filter over a slice
//!   of events. It never makes a rule dead or unknown; it is listed by
//!   [`AuditConfig::unmodeled_filters`] so a report can say so.
//!
//! Linux `process_creation` rules are put to the configuration only when the
//! caller declares that auditd execve events feed that category
//! ([`AuditConfig::with_process_creation`]); the rules file alone cannot say
//! whether a SIEM maps them, or whether another sensor does. Under that
//! declaration a rule needs an audited `execve` / `execveat`, and its fields
//! are read through [`PROCESS_CREATION_FIELDS`]. A field auditd does not
//! record (`ParentImage`, `ParentCommandLine`, …) makes a search filtered,
//! never dead, because a pipeline can enrich it (Laurel, for one, does).

use std::collections::BTreeSet;
use std::path::Path;

use super::{Assessment, Citation, Feasible, LoadedRule, Reason, decide};
use crate::sigma_eval::{ClauseView, glob};

/// Syscalls an exec-permission watch (`-p x`) can report.
const EXEC_SYSCALLS: &[&str] = &["execve", "execveat"];

/// Syscalls a path watch can report. Generous on purpose: a watch is only
/// ever used to show a syscall *is* reachable, so listing too many is the safe
/// direction.
const WATCH_SYSCALLS: &[&str] = &[
    "open",
    "openat",
    "openat2",
    "creat",
    "read",
    "write",
    "truncate",
    "ftruncate",
    "rename",
    "renameat",
    "renameat2",
    "unlink",
    "unlinkat",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "mkdir",
    "mkdirat",
    "rmdir",
    "mknod",
    "mknodat",
    "chmod",
    "fchmod",
    "fchmodat",
    "fchmodat2",
    "chown",
    "fchown",
    "fchownat",
    "lchown",
    "setxattr",
    "lsetxattr",
    "fsetxattr",
    "removexattr",
    "lremovexattr",
    "fremovexattr",
    "utime",
    "utimes",
    "utimensat",
    "futimesat",
    "access",
    "faccessat",
    "faccessat2",
    "readlink",
    "readlinkat",
    "uselib",
    "mount",
    "umount2",
    "chdir",
    "fchdir",
    "chroot",
    "name_to_handle_at",
    "open_by_handle_at",
    "sendfile",
    "splice",
    "copy_file_range",
];

/// Record types the kernel emits only for an audited syscall event, each with
/// the syscalls that produce it (`None` = any audited syscall).
const KERNEL_TYPES: &[(&str, Option<&[&str]>)] = &[
    ("syscall", None),
    ("path", None),
    ("cwd", None),
    ("proctitle", None),
    ("obj_pid", None),
    ("ipc", None),
    ("capset", None),
    ("mq_open", None),
    ("mq_sendrecv", None),
    ("mq_notify", None),
    ("mq_getsetattr", None),
    ("execve", Some(EXEC_SYSCALLS)),
    ("bprm_fcaps", Some(EXEC_SYSCALLS)),
    (
        "sockaddr",
        Some(&[
            "connect",
            "bind",
            "accept",
            "accept4",
            "sendto",
            "sendmsg",
            "sendmmsg",
            "recvfrom",
            "recvmsg",
            "recvmmsg",
            "socketcall",
        ]),
    ),
    (
        "kern_module",
        Some(&["init_module", "finit_module", "delete_module"]),
    ),
    ("mmap", Some(&["mmap", "mmap2"])),
    ("fd_pair", Some(&["pipe", "pipe2", "socketpair"])),
];

/// Sigma `process_creation` fields an auditd execve event carries, and where
/// each comes from.
pub const PROCESS_CREATION_FIELDS: &[(&str, &str)] = &[
    ("Image", "SYSCALL exe"),
    ("CommandLine", "EXECVE a0..aN"),
    ("CurrentDirectory", "CWD cwd"),
    ("User", "SYSCALL uid / auid"),
    ("ProcessId", "SYSCALL pid"),
    ("ParentProcessId", "SYSCALL ppid"),
];

/// Fields an execve event does not carry, but that a pipeline commonly adds
/// by joining the parent's own exec event.
const PARENT_FIELDS: &[&str] = &["ParentImage", "ParentCommandLine", "ParentUser"];

fn kernel_type(t: &str) -> Option<Option<&'static [&'static str]>> {
    KERNEL_TYPES.iter().find(|(n, _)| *n == t).map(|(_, s)| *s)
}

fn hint(t: &str) -> &'static str {
    match t {
        "execve" | "bprm_fcaps" => " (needs an execve/execveat syscall rule or a -p x watch)",
        "sockaddr" => " (needs a rule on connect, bind, accept or another socket syscall)",
        "kern_module" => " (needs a rule on init_module, finit_module or delete_module)",
        "mmap" => " (needs a rule on mmap)",
        "fd_pair" => " (needs a rule on pipe, pipe2 or socketpair)",
        _ => "",
    }
}

/// A set of syscalls: either a finite list, or "all of them except".
#[derive(Debug, Clone, PartialEq, Eq)]
enum Syscalls {
    All { except: BTreeSet<String> },
    Set(BTreeSet<String>),
}

impl Syscalls {
    fn all() -> Self {
        Syscalls::All {
            except: BTreeSet::new(),
        }
    }

    fn of(names: &[&str]) -> Self {
        Syscalls::Set(names.iter().map(|s| s.to_string()).collect())
    }

    fn contains(&self, s: &str) -> bool {
        match self {
            Syscalls::All { except } => !except.contains(s),
            Syscalls::Set(set) => set.contains(s),
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Syscalls::Set(s) if s.is_empty())
    }

    fn intersects(&self, other: &Syscalls) -> bool {
        match (self, other) {
            (Syscalls::All { .. }, Syscalls::All { .. }) => true,
            (Syscalls::All { except }, Syscalls::Set(s))
            | (Syscalls::Set(s), Syscalls::All { except }) => s.iter().any(|x| !except.contains(x)),
            (Syscalls::Set(a), Syscalls::Set(b)) => a.iter().any(|x| b.contains(x)),
        }
    }

    fn minus(&self, other: &Syscalls) -> Syscalls {
        match (self, other) {
            (Syscalls::All { except: a }, Syscalls::All { except: b }) => {
                Syscalls::Set(b.difference(a).cloned().collect())
            }
            (Syscalls::All { except }, Syscalls::Set(s)) => Syscalls::All {
                except: except.union(s).cloned().collect(),
            },
            (Syscalls::Set(s), Syscalls::All { except }) => {
                Syscalls::Set(s.intersection(except).cloned().collect())
            }
            (Syscalls::Set(a), Syscalls::Set(b)) => {
                Syscalls::Set(a.difference(b).cloned().collect())
            }
        }
    }

    /// Some syscall in the set matches every pattern list.
    fn matches(&self, lists: &[Vec<String>]) -> bool {
        match self {
            Syscalls::Set(set) => set.iter().any(|s| all_lists(s, lists)),
            Syscalls::All { except } => match lists.first() {
                None => true,
                Some(first) if first.iter().any(|p| has_wildcard(p)) => true,
                Some(first) => first
                    .iter()
                    .any(|s| !except.contains(s) && all_lists(s, lists)),
            },
        }
    }
}

fn has_wildcard(p: &str) -> bool {
    p.contains(['*', '?'])
}

fn all_lists(value: &str, lists: &[Vec<String>]) -> bool {
    lists.iter().all(|l| l.iter().any(|p| glob(value, p)))
}

/// Candidate literals from a pattern-list conjunction, for naming what is
/// missing. Wildcard patterns are shown as written.
fn named(lists: &[Vec<String>]) -> Vec<String> {
    lists.first().cloned().unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum List {
    Exit,
    Task,
    User,
    Exclude,
    Other,
}

#[derive(Debug, Clone)]
struct AuditRule {
    action: Action,
    list: List,
    syscalls: Syscalls,
    /// `Some(path)` for a `-w` watch.
    watch: Option<String>,
    keys: Vec<String>,
    /// `-F` fields other than `arch`, `key` and `msgtype`, plus `-C`.
    filters: Vec<String>,
    /// `-F msgtype=` values, lowercase (exclude / user lists).
    msgtypes: Vec<String>,
    cite: Citation,
}

/// One way the configuration can put a kernel record in the log.
#[derive(Debug, Clone)]
struct Source {
    syscalls: Syscalls,
    /// Syscalls a `never` rule took away, and where.
    suppressed: Vec<(Syscalls, Citation)>,
    keys: Vec<String>,
    filtered: Vec<Reason>,
}

/// A parsed auditd configuration: the rules in the order the kernel applies
/// them, plus anything that could not be read.
#[derive(Debug, Clone, Default)]
pub struct AuditConfig {
    rules: Vec<AuditRule>,
    disabled: Option<Citation>,
    /// The files read, in order.
    pub files: Vec<String>,
    /// Lines that could not be understood, with where. They are reported, and
    /// none of them is ever used as evidence that a rule is dead.
    pub warnings: Vec<(Citation, String)>,
    /// Whether auditd execve events are declared to feed Linux
    /// `process_creation` rules. Off by default: those rules are then
    /// [`Verdict::NotAnalyzed`](super::Verdict::NotAnalyzed).
    pub process_creation: bool,
}

impl AuditConfig {
    /// Read `path`: a single rules file, or a `rules.d`-style directory whose
    /// `*.rules` files are read in name order (as `augenrules` concatenates
    /// them).
    pub fn load(path: &Path) -> std::io::Result<AuditConfig> {
        let mut files: Vec<std::path::PathBuf> = if path.is_dir() {
            std::fs::read_dir(path)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("rules"))
                .collect()
        } else {
            vec![path.to_path_buf()]
        };
        files.sort();
        let mut cfg = AuditConfig::default();
        for f in files {
            let text = std::fs::read_to_string(&f)?;
            cfg.add(&f.to_string_lossy(), &text);
        }
        Ok(cfg)
    }

    /// Parse rules text, as if appended to what is already loaded. `file` is
    /// the name citations use.
    pub fn parse(file: &str, text: &str) -> AuditConfig {
        let mut cfg = AuditConfig::default();
        cfg.add(file, text);
        cfg
    }

    fn add(&mut self, file: &str, text: &str) {
        self.files.push(file.to_string());
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let cite = Citation {
                file: file.to_string(),
                line: i + 1,
            };
            if let Err(e) = self.line(line, cite.clone()) {
                self.warnings.push((cite, e));
            }
        }
    }

    /// Declare that auditd execve events feed Linux `process_creation` rules,
    /// so they are assessed instead of left not analyzed.
    pub fn with_process_creation(mut self, on: bool) -> Self {
        self.process_creation = on;
        self
    }

    /// Assumptions a report should state next to the counts.
    pub fn notes(&self) -> Vec<String> {
        if !self.process_creation {
            return Vec::new();
        }
        let map = PROCESS_CREATION_FIELDS
            .iter()
            .map(|(f, from)| format!("{f} <- {from}"))
            .collect::<Vec<_>>()
            .join(", ");
        vec![format!(
            "process_creation is read as auditd execve events ({map}). \
             {} are not in an auditd record; rules that need them read UNKNOWN \
             unless another path is live, since a pipeline can add them.",
            PARENT_FIELDS.join(", ")
        )]
    }

    /// How many audit rules (including watches) are in effect.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    fn line(&mut self, line: &str, cite: Citation) -> Result<(), String> {
        let toks: Vec<String> = line
            .split_whitespace()
            .map(|t| t.trim_matches(|c| c == '"' || c == '\'').to_string())
            .collect();
        let first = toks.first().map(String::as_str).unwrap_or("");
        match first {
            "-D" => {
                self.rules.clear();
                Ok(())
            }
            "-e" => {
                match toks.get(1).map(String::as_str) {
                    Some("0") => self.disabled = Some(cite),
                    Some("1") | Some("2") => self.disabled = None,
                    _ => return Err(format!("unrecognized -e value: {line}")),
                }
                Ok(())
            }
            "-w" => self.watch(&toks, cite),
            "-W" => {
                let path = toks.get(1).ok_or("-W without a path")?;
                self.rules
                    .retain(|r| r.watch.as_deref() != Some(path.as_str()));
                Ok(())
            }
            "-a" | "-A" => self.syscall_rule(&toks, first == "-A", cite),
            // Buffer, failure-mode, rate, and similar settings: no effect on
            // which records exist.
            "-b"
            | "-f"
            | "-r"
            | "-i"
            | "-c"
            | "-s"
            | "-l"
            | "--backlog_wait_time"
            | "--loginuid-immutable"
            | "--reset-lost"
            | "--reset_backlog_wait_time_actual" => Ok(()),
            "-d" => Err("rule deletion (-d) is not modeled".into()),
            _ => Err(format!("unrecognized line: {line}")),
        }
    }

    fn watch(&mut self, toks: &[String], cite: Citation) -> Result<(), String> {
        let path = toks.get(1).ok_or("-w without a path")?.clone();
        let mut perms = "rwxa".to_string();
        let mut keys = Vec::new();
        let mut i = 2;
        while i < toks.len() {
            match toks[i].as_str() {
                "-p" => perms = toks.get(i + 1).ok_or("-p without a value")?.clone(),
                "-k" => keys.push(toks.get(i + 1).ok_or("-k without a value")?.to_lowercase()),
                "-F" => {
                    let f = toks.get(i + 1).ok_or("-F without a value")?;
                    if let Some(k) = f.strip_prefix("key=") {
                        keys.push(k.to_lowercase());
                    }
                }
                other => return Err(format!("unrecognized watch option {other}")),
            }
            i += 2;
        }
        let mut names: Vec<&str> = WATCH_SYSCALLS.to_vec();
        if perms.contains('x') {
            names.extend(EXEC_SYSCALLS);
        }
        self.rules.push(AuditRule {
            action: Action::Always,
            list: List::Exit,
            syscalls: Syscalls::of(&names),
            watch: Some(path),
            keys,
            filters: Vec::new(),
            msgtypes: Vec::new(),
            cite,
        });
        Ok(())
    }

    fn syscall_rule(
        &mut self,
        toks: &[String],
        prepend: bool,
        cite: Citation,
    ) -> Result<(), String> {
        let spec = toks.get(1).ok_or("-a without list,action")?.to_lowercase();
        let (mut action, mut list) = (None, None);
        for part in spec.split(',') {
            match part {
                "always" => action = Some(Action::Always),
                "never" => action = Some(Action::Never),
                "exit" => list = Some(List::Exit),
                "task" => list = Some(List::Task),
                "user" => list = Some(List::User),
                "exclude" => list = Some(List::Exclude),
                "filesystem" | "io_uring" => list = Some(List::Other),
                _ => return Err(format!("unrecognized list/action '{part}'")),
            }
        }
        let (Some(action), Some(list)) = (action, list) else {
            return Err(format!("incomplete list/action '{spec}'"));
        };
        let mut names: BTreeSet<String> = BTreeSet::new();
        let mut all = false;
        let mut keys = Vec::new();
        let mut filters = Vec::new();
        let mut msgtypes = Vec::new();
        let mut i = 2;
        while i < toks.len() {
            let val = toks
                .get(i + 1)
                .ok_or_else(|| format!("{} without a value", toks[i]))?;
            match toks[i].as_str() {
                "-S" => {
                    for s in val.split(',') {
                        if s == "all" {
                            all = true;
                        } else {
                            names.insert(s.to_lowercase());
                        }
                    }
                }
                "-k" => keys.push(val.to_lowercase()),
                "-F" => {
                    let op_at = val
                        .find(['=', '!', '<', '>', '&'])
                        .ok_or_else(|| format!("unrecognized field {val}"))?;
                    let field = val[..op_at].to_lowercase();
                    let rest = val[op_at..].trim_start_matches(['=', '!', '<', '>', '&']);
                    match field.as_str() {
                        // An architecture filter narrows a `never` rule to
                        // one ABI, so the other ABI's events still get through:
                        // treat it as a filter there. On an `always` rule it
                        // only narrows what we would call live, so ignore it.
                        "arch" if action == Action::Always => {}
                        "key" => keys.push(rest.to_lowercase()),
                        "msgtype" if val[op_at..].starts_with('=') => {
                            msgtypes.push(rest.to_lowercase())
                        }
                        _ => filters.push(field),
                    }
                }
                "-C" => filters.push(format!("{val} (field comparison)")),
                other => return Err(format!("unrecognized rule option {other}")),
            }
            i += 2;
        }
        let syscalls = if all || names.is_empty() {
            Syscalls::all()
        } else {
            Syscalls::Set(names)
        };
        filters.sort();
        filters.dedup();
        let rule = AuditRule {
            action,
            list,
            syscalls,
            watch: None,
            keys,
            filters,
            msgtypes,
            cite,
        };
        if prepend {
            self.rules.insert(0, rule);
        } else {
            self.rules.push(rule);
        }
        Ok(())
    }

    /// Kernel record sources after `never` rules and `-a never,task` are
    /// applied, and the task-level kill switch if one is set.
    ///
    /// A `never` rule *with* filters (`-F exe=/usr/bin/vmtoolsd`, `-F
    /// dir=/dev/shm/`) is a noise filter: it drops a slice of events, and
    /// whether a detection's events fall in that slice depends on content this
    /// pass does not compare. It neither kills nor downgrades a source; it is
    /// listed by [`AuditConfig::unmodeled_filters`] instead, so the report can
    /// say it was not evaluated.
    fn sources(&self) -> (Vec<Source>, Option<Citation>) {
        let task_off = self
            .rules
            .iter()
            .find(|r| r.list == List::Task && r.action == Action::Never && r.filters.is_empty())
            .map(|r| r.cite.clone());
        if task_off.is_some() {
            return (Vec::new(), task_off);
        }
        let mut out = Vec::new();
        for (i, r) in self.rules.iter().enumerate() {
            if r.list != List::Exit || r.action != Action::Always {
                continue;
            }
            let mut src = Source {
                syscalls: r.syscalls.clone(),
                suppressed: Vec::new(),
                keys: r.keys.clone(),
                filtered: Vec::new(),
            };
            if r.watch.is_some() {
                src.filtered.push(Reason {
                    summary: "only path watches (-w) produce these records".into(),
                    cite: Some(r.cite.clone()),
                });
            }
            if !r.filters.is_empty() {
                src.filtered.push(Reason {
                    summary: format!("audit rule filters on {}", r.filters.join(", ")),
                    cite: Some(r.cite.clone()),
                });
            }
            for n in self.rules[..i].iter().filter(|n| {
                n.list == List::Exit && n.action == Action::Never && n.filters.is_empty()
            }) {
                if n.syscalls.intersects(&src.syscalls) {
                    src.syscalls = src.syscalls.minus(&n.syscalls);
                    src.suppressed.push((n.syscalls.clone(), n.cite.clone()));
                }
            }
            if !src.syscalls.is_empty() {
                out.push(src);
            }
        }
        (out, None)
    }

    /// `never` / `exclude` rules that carry filters. They drop a slice of
    /// events that this analysis does not compare against rule content, so
    /// they are reported as unmodeled rather than used for any verdict.
    pub fn unmodeled_filters(&self) -> Vec<&Citation> {
        self.rules
            .iter()
            .filter(|r| {
                !r.filters.is_empty()
                    && matches!(
                        (r.list, r.action),
                        (List::Exit | List::Task | List::User, Action::Never)
                            | (List::Exclude, Action::Always)
                    )
            })
            .map(|r| &r.cite)
            .collect()
    }

    /// Record types an unfiltered `exclude` rule drops outright.
    fn excludes(&self) -> Vec<(String, Citation)> {
        self.rules
            .iter()
            .filter(|r| {
                r.list == List::Exclude && r.action == Action::Always && r.filters.is_empty()
            })
            .flat_map(|r| r.msgtypes.iter().map(|t| (t.clone(), r.cite.clone())))
            .collect()
    }

    /// Where user-space records are switched off outright (`-a never,user`
    /// with no filter), if they are.
    fn user_off(&self) -> Option<Citation> {
        self.rules
            .iter()
            .find(|r| {
                r.list == List::User
                    && r.action == Action::Never
                    && r.filters.is_empty()
                    && r.msgtypes.is_empty()
            })
            .map(|r| r.cite.clone())
    }

    /// Assess one rule. Only `service: auditd` rules are put to an auditd
    /// configuration; anything else is [`Verdict::NotAnalyzed`](super::Verdict::NotAnalyzed).
    pub fn assess(&self, rule: &LoadedRule) -> Assessment {
        match rule.kind {
            super::RuleKind::Correlation => {
                return Assessment::not_analyzed("correlation rule (no detection of its own)");
            }
            super::RuleKind::Filter => {
                return Assessment::not_analyzed("filter rule (modifies other rules)");
            }
            super::RuleKind::Detection => {}
        }
        let process_creation =
            rule.logsource.service.is_empty() && rule.logsource.category == "process_creation";
        if process_creation && self.process_creation {
            let Some(det) = &rule.rule else {
                return Assessment::not_analyzed("detection could not be parsed");
            };
            let model = Model::new(self);
            return decide(det, &|group| model.exec_group(group));
        }
        if process_creation {
            return Assessment::not_analyzed(
                "log source not described by an auditd config: linux/process_creation \
                 (--process-creation auditd assesses it)",
            );
        }
        if rule.logsource.service != "auditd" {
            let what = if rule.logsource.category.is_empty() && rule.logsource.service.is_empty() {
                "no category or service".to_string()
            } else {
                rule.logsource.label()
            };
            return Assessment::not_analyzed(format!(
                "log source not described by an auditd config: {what}"
            ));
        }
        let Some(det) = &rule.rule else {
            return Assessment::not_analyzed("detection could not be parsed");
        };
        let model = Model::new(self);
        decide(det, &|group| model.group(group))
    }
}

/// The configuration, resolved once per assessment into what can produce a
/// record.
struct Model<'a> {
    cfg: &'a AuditConfig,
    sources: Vec<Source>,
    task_off: Option<Citation>,
    excluded: Vec<(String, Citation)>,
    user_off: Option<Citation>,
}

impl<'a> Model<'a> {
    fn new(cfg: &'a AuditConfig) -> Self {
        let (sources, task_off) = cfg.sources();
        Model {
            cfg,
            sources,
            task_off,
            excluded: cfg.excludes(),
            user_off: cfg.user_off(),
        }
    }

    fn is_excluded(&self, t: &str) -> Option<&Citation> {
        self.excluded.iter().find(|(x, _)| x == t).map(|(_, c)| c)
    }

    fn source_types_ok(&self, s: &Source, lists: &[Vec<String>]) -> bool {
        if lists.is_empty() {
            return true;
        }
        KERNEL_TYPES.iter().any(|(t, need)| {
            all_lists(t, lists)
                && self.is_excluded(t).is_none()
                && match need {
                    None => true,
                    Some(names) => names.iter().any(|n| s.syscalls.contains(n)),
                }
        })
    }

    /// User space (and kernel subsystems outside the syscall rules) can
    /// produce some record type the lists accept.
    fn user_types_ok(&self, lists: &[Vec<String>]) -> bool {
        match lists.first() {
            None => true,
            Some(first) => first.iter().any(|p| {
                has_wildcard(p)
                    || (kernel_type(p).is_none()
                        && self.is_excluded(p).is_none()
                        && all_lists(p, lists))
            }),
        }
    }

    fn group(&self, clauses: Option<&[ClauseView]>) -> Feasible {
        if let Some(c) = &self.cfg.disabled {
            return Feasible::Never(vec![Reason {
                summary: "auditing is disabled (-e 0)".into(),
                cite: Some(c.clone()),
            }]);
        }
        let mut types: Vec<Vec<String>> = Vec::new();
        let mut sys: Vec<Vec<String>> = Vec::new();
        let mut keys: Vec<Vec<String>> = Vec::new();
        for c in clauses.unwrap_or(&[]) {
            let Some(p) = &c.patterns else { continue };
            if c.field.eq_ignore_ascii_case("type") {
                types.push(p.clone());
            } else if c.field.eq_ignore_ascii_case("syscall") {
                // A numeric syscall is architecture-specific; it constrains
                // nothing we can check.
                if !p.iter().any(|v| v.chars().all(|ch| ch.is_ascii_digit())) {
                    sys.push(p.clone());
                }
            } else if c.field.eq_ignore_ascii_case("key") {
                keys.push(p.clone());
            }
        }

        let user_possible = self.user_off.is_none()
            && sys.is_empty()
            && keys.is_empty()
            && self.user_types_ok(&types);

        let by_type: Vec<&Source> = self
            .sources
            .iter()
            .filter(|s| self.source_types_ok(s, &types))
            .collect();
        let by_sys: Vec<&Source> = by_type
            .iter()
            .copied()
            .filter(|s| sys.is_empty() || s.syscalls.matches(&sys))
            .collect();
        let by_key: Vec<&Source> = by_sys
            .iter()
            .copied()
            .filter(|s| {
                keys.is_empty()
                    || s.keys
                        .iter()
                        .any(|k| keys.iter().all(|l| l.iter().any(|p| glob(k, p))))
            })
            .collect();

        if by_key.iter().any(|s| s.filtered.is_empty()) {
            return Feasible::Yes;
        }
        if !by_key.is_empty() || user_possible {
            let mut reasons: Vec<Reason> = by_key.iter().flat_map(|s| s.filtered.clone()).collect();
            if user_possible {
                reasons.push(Reason {
                    summary: "record type comes from user space or a kernel subsystem the rules \
                              file does not control"
                        .into(),
                    cite: None,
                });
            }
            return Feasible::Filtered(reasons);
        }

        // Nothing can produce it: say which constraint ran out.
        let mut reasons = Vec::new();
        if by_type.is_empty() {
            if let Some(c) = &self.task_off {
                reasons.push(Reason {
                    summary: "syscall auditing is switched off by a never,task rule".into(),
                    cite: Some(c.clone()),
                });
            }
            for t in named(&types) {
                if let Some(c) = self.is_excluded(&t) {
                    reasons.push(Reason {
                        summary: format!("{} records are excluded", t.to_uppercase()),
                        cite: Some(c.clone()),
                    });
                } else if kernel_type(&t).is_some() || has_wildcard(&t) {
                    if self.task_off.is_none() {
                        reasons.push(Reason {
                            summary: format!(
                                "no audit rule produces {} records{}",
                                t.to_uppercase(),
                                hint(&t)
                            ),
                            cite: None,
                        });
                    }
                } else if let Some(c) = &self.user_off {
                    reasons.push(Reason {
                        summary: "user-space records are switched off by a never,user rule".into(),
                        cite: Some(c.clone()),
                    });
                }
            }
            if types.is_empty() && self.task_off.is_none() {
                reasons.push(Reason {
                    summary: "no audit rules produce syscall records".into(),
                    cite: None,
                });
            }
        } else if by_sys.is_empty() {
            for s in named(&sys) {
                let suppressed = by_type
                    .iter()
                    .flat_map(|src| src.suppressed.iter())
                    .find(|(set, _)| set.contains(&s));
                match suppressed {
                    Some((_, c)) => reasons.push(Reason {
                        summary: format!("syscall {s} is suppressed by a never rule"),
                        cite: Some(c.clone()),
                    }),
                    None => reasons.push(Reason {
                        summary: format!("no audit rule covers syscall {s}"),
                        cite: None,
                    }),
                }
            }
        } else {
            for k in named(&keys) {
                reasons.push(Reason {
                    summary: format!("no audit rule sets key '{k}'"),
                    cite: None,
                });
            }
        }
        if reasons.is_empty() {
            reasons.push(Reason {
                summary: "no audit rule produces a matching record".into(),
                cite: None,
            });
        }
        Feasible::Never(reasons)
    }
}

impl Model<'_> {
    /// One AND-group of a `process_creation` search, read as an execve event.
    fn exec_group(&self, clauses: Option<&[ClauseView]>) -> Feasible {
        if let Some(c) = &self.cfg.disabled {
            return Feasible::Never(vec![Reason {
                summary: "auditing is disabled (-e 0)".into(),
                cite: Some(c.clone()),
            }]);
        }
        let execs: Vec<&Source> = self
            .sources
            .iter()
            .filter(|s| EXEC_SYSCALLS.iter().any(|n| s.syscalls.contains(n)))
            .collect();
        if execs.is_empty() {
            let reason = if let Some(c) = &self.task_off {
                Reason {
                    summary: "syscall auditing is switched off by a never,task rule".into(),
                    cite: Some(c.clone()),
                }
            } else if let Some(c) = self.exec_suppressed() {
                Reason {
                    summary: "execve is suppressed by a never rule".into(),
                    cite: Some(c),
                }
            } else {
                Reason {
                    summary: "no audit rule records process execution (needs an execve/execveat \
                              syscall rule or a -p x watch)"
                        .into(),
                    cite: None,
                }
            };
            return Feasible::Never(vec![reason]);
        }
        // Fields the mapping does not cover. A clause with no usable pattern
        // (a regex, a `null` match) could be satisfied by anything, including
        // an absent field, so it is not held against the search.
        let mut missing: Vec<Reason> = Vec::new();
        for c in clauses.unwrap_or(&[]) {
            if c.patterns.is_none() {
                continue;
            }
            let known = PROCESS_CREATION_FIELDS
                .iter()
                .any(|(f, _)| f.eq_ignore_ascii_case(c.field));
            if known {
                continue;
            }
            let summary = if PARENT_FIELDS
                .iter()
                .any(|f| f.eq_ignore_ascii_case(c.field))
            {
                format!(
                    "needs {}, which auditd does not record (live only if the pipeline adds it)",
                    c.field
                )
            } else {
                format!(
                    "needs {}, which is not in the auditd process_creation mapping",
                    c.field
                )
            };
            missing.push(Reason {
                summary,
                cite: None,
            });
        }
        if missing.is_empty() && execs.iter().any(|s| s.filtered.is_empty()) {
            return Feasible::Yes;
        }
        let mut reasons = missing;
        if !execs.iter().any(|s| s.filtered.is_empty()) {
            reasons.extend(execs.iter().flat_map(|s| s.filtered.clone()));
        }
        Feasible::Filtered(reasons)
    }

    /// The first unfiltered `never` rule that took execve away from an
    /// `always` rule, if one did.
    fn exec_suppressed(&self) -> Option<Citation> {
        let all = &self.cfg.rules;
        all.iter()
            .find(|r| {
                r.list == List::Exit
                    && r.action == Action::Never
                    && r.filters.is_empty()
                    && EXEC_SYSCALLS.iter().any(|n| r.syscalls.contains(n))
            })
            .filter(|_| {
                all.iter().any(|r| {
                    r.list == List::Exit
                        && r.action == Action::Always
                        && EXEC_SYSCALLS.iter().any(|n| r.syscalls.contains(n))
                })
            })
            .map(|r| r.cite.clone())
    }
}

/// Convenience: assess every rule in `rules` against `cfg`.
pub fn assess_all<'r>(
    cfg: &AuditConfig,
    rules: &'r [LoadedRule],
) -> Vec<(&'r LoadedRule, Assessment)> {
    rules.iter().map(|r| (r, cfg.assess(r))).collect()
}

#[cfg(test)]
mod tests;
