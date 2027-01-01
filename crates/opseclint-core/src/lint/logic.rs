//! A rule's logic as alternatives: each [`Term`] is one way the rule can fire,
//! an AND of [`Lit`]s. Built so two rules, or a selection and a filter, can be
//! compared by what they match rather than by how they are written.
//!
//! Every comparison here is a proof or nothing. Modifiers the comparison does
//! not model (`re`, `cidr`, `base64offset`, `exists`, …) become opaque
//! literals that equal only themselves, and a rule too large to expand is not
//! compared at all.

use super::pattern::{Anchor, Pattern};
use crate::sigma_eval::{ClauseDesc, DetectionRule, SearchDesc, windash_variants};

/// Conjunctions read from a condition, and terms a rule may expand to, before
/// it is left uncompared.
const MAX_TERMS: usize = 256;

/// One requirement on the record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Lit {
    /// The field matches one of these patterns.
    Field { field: String, any: Vec<Pattern> },
    /// The record's text contains one of these.
    Text { any: Vec<Pattern> },
    /// A clause compared only by identity: field, modifiers, values.
    Opaque {
        field: String,
        modifiers: Vec<String>,
        values: Vec<String>,
        /// `null` among the values, which an empty string is not.
        null: bool,
        absent_ok: bool,
    },
    /// None of a search's alternatives match (`not filter`). Carries the
    /// search's name for reporting; the name takes no part in comparisons.
    Not { name: String, search: Vec<Term> },
}

/// One way to match: every literal holds.
pub(super) type Term = Vec<Lit>;

fn clause_lits(c: &ClauseDesc) -> Vec<Lit> {
    let opaque = || {
        let mut values = c.values.clone();
        values.sort();
        vec![Lit::Opaque {
            field: c.field.clone(),
            // In the order written: transforms do not commute.
            modifiers: c.modifiers.clone(),
            values,
            null: c.has_null,
            absent_ok: c.absent_ok,
        }]
    };
    if !c.evaluable || c.absent_ok || c.values.is_empty() {
        return opaque();
    }
    let (mut anchor, mut windash) = (Anchor::Whole, false);
    for m in &c.modifiers {
        match m.as_str() {
            "contains" => anchor = Anchor::Contains,
            "startswith" => anchor = Anchor::Starts,
            "endswith" => anchor = Anchor::Ends,
            "windash" => windash = true,
            "all" => {}
            _ => return opaque(),
        }
    }
    let expand = |v: &String| -> Vec<Pattern> {
        let spelled = if windash {
            windash_variants(v)
        } else {
            vec![v.clone()]
        };
        spelled.iter().map(|s| Pattern::new(s, anchor)).collect()
    };
    let lit = |mut any: Vec<Pattern>| {
        any.sort();
        any.dedup();
        Lit::Field {
            field: c.field.clone(),
            any,
        }
    };
    if c.all {
        c.values.iter().map(|v| lit(expand(v))).collect()
    } else {
        vec![lit(c.values.iter().flat_map(expand).collect())]
    }
}

fn search_terms(s: &SearchDesc) -> Vec<Term> {
    match s {
        SearchDesc::Groups(groups) => groups
            .iter()
            .map(|g| g.iter().flat_map(clause_lits).collect())
            .collect(),
        SearchDesc::Keywords { values, all } => {
            let pat = |v: &String| Pattern::new(v, Anchor::Contains);
            vec![if *all {
                values
                    .iter()
                    .map(|v| Lit::Text { any: vec![pat(v)] })
                    .collect()
            } else {
                vec![Lit::Text {
                    any: values.iter().map(pat).collect(),
                }]
            }]
        }
    }
}

/// Every way `rule` can fire. `None` when it cannot be expanded faithfully:
/// too many ways, or a condition naming a search the rule does not define.
pub(super) fn terms(rule: &DetectionRule) -> Option<Vec<Term>> {
    let (conjunctions, truncated) = rule.condition_dnf(MAX_TERMS);
    if truncated {
        return None;
    }
    let searches: Vec<(String, Vec<Term>)> = rule
        .search_descs()
        .iter()
        .map(|(n, d)| (n.clone(), search_terms(d)))
        .collect();
    let mut out: Vec<Term> = Vec::new();
    for conj in conjunctions {
        let mut acc: Vec<Term> = vec![Vec::new()];
        for (name, positive) in conj {
            let (_, search) = searches.iter().find(|(n, _)| *n == name)?;
            if positive {
                // Before building the product, not after: it can be huge.
                if acc.len().saturating_mul(search.len()) + out.len() > MAX_TERMS {
                    return None;
                }
                acc = acc
                    .iter()
                    .flat_map(|t| {
                        search
                            .iter()
                            .map(move |s| t.iter().chain(s).cloned().collect::<Term>())
                    })
                    .collect();
            } else {
                for t in &mut acc {
                    t.push(Lit::Not {
                        name: name.clone(),
                        search: search.clone(),
                    });
                }
            }
            if acc.len() + out.len() > MAX_TERMS {
                return None;
            }
        }
        out.extend(acc);
    }
    Some(out)
}

fn all_within(a: &[Pattern], b: &[Pattern]) -> bool {
    a.iter().all(|x| b.iter().any(|y| x.within(y)))
}

/// Whether a record satisfying `a` must satisfy `b`.
fn lit_implies(a: &Lit, b: &Lit) -> bool {
    match (a, b) {
        (Lit::Field { field: f, any: x }, Lit::Field { field: g, any: y }) => {
            f == g && all_within(x, y)
        }
        (Lit::Text { any: x }, Lit::Text { any: y }) => all_within(x, y),
        // `not A` implies `not B` when everything B matches, A matches.
        (Lit::Not { search: x, .. }, Lit::Not { search: y, .. }) => covers(x, y),
        (Lit::Opaque { .. }, Lit::Opaque { .. }) => a == b,
        _ => false,
    }
}

/// Whether a record satisfying all of `a` must satisfy all of `b`.
pub(super) fn implies(a: &Term, b: &Term) -> bool {
    b.iter().all(|y| a.iter().any(|x| lit_implies(x, y)))
}

/// Whether every record matching `narrow` also matches `broad`.
pub(super) fn covers(broad: &[Term], narrow: &[Term]) -> bool {
    narrow.iter().all(|n| broad.iter().any(|b| implies(n, b)))
}

/// Two literals of `t` that no single value of their field can satisfy.
/// Only meaningful where a field holds one value per record.
pub(super) fn contradiction(t: &Term) -> Option<&str> {
    t.iter().enumerate().find_map(|(i, a)| {
        let Lit::Field { field, any: x } = a else {
            return None;
        };
        t[i + 1..]
            .iter()
            .any(|b| {
                matches!(b, Lit::Field { field: g, any: y }
                    if g == field && !x.iter().any(|p| y.iter().any(|q| p.overlaps(q))))
            })
            .then_some(field.as_str())
    })
}

/// The name of an excluded search that matches everything `t` matches, so
/// that `t` can never fire.
pub(super) fn swallowed_by(t: &Term) -> Option<&str> {
    t.iter().find_map(|l| match l {
        Lit::Not { name, search } if search.iter().any(|g| implies(t, g)) => Some(name.as_str()),
        _ => None,
    })
}

/// Fields `t` cannot do without: its positive requirements, less those a
/// record lacking the field would satisfy.
pub(super) fn required_fields(t: &Term) -> impl Iterator<Item = &str> {
    t.iter().filter_map(|l| match l {
        Lit::Field { field, .. }
        | Lit::Opaque {
            field,
            absent_ok: false,
            ..
        } => Some(field.as_str()),
        _ => None,
    })
}

/// The part of `t` that selects, without its exclusions. Several terms can
/// share one: `not (a and b)` splits a selection into "not a" and "not b".
pub(super) fn selection(t: &Term) -> Vec<&Lit> {
    t.iter().filter(|l| !matches!(l, Lit::Not { .. })).collect()
}
