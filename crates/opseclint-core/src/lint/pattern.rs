//! Sigma string patterns, compared as sets of strings.
//!
//! Two questions, both answered on the pattern alone: does everything `a`
//! matches also match `b` ([`Pattern::within`]), and can any string match both
//! ([`Pattern::overlaps`])? Matching is case-insensitive, Sigma's default.

/// One position of a pattern.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Tok {
    Lit(char),
    /// `?`: exactly one character.
    One,
    /// `*`: any run of characters, including none.
    Many,
}

/// How a value is anchored in the field: Sigma's string modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Anchor {
    Whole,
    Contains,
    Starts,
    Ends,
}

/// A parsed pattern.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Pattern {
    toks: Vec<Tok>,
    /// The pattern as text, each wildcard a NUL: what another pattern's
    /// `longest` is looked up in.
    text: String,
    /// The longest run of literals.
    longest: String,
}

impl Pattern {
    /// Read a Sigma value. A backslash escapes a following `*`, `?` or `\`
    /// and is itself anywhere else, as the specification has it.
    pub(super) fn new(value: &str, anchor: Anchor) -> Pattern {
        let mut toks = Vec::new();
        if matches!(anchor, Anchor::Contains | Anchor::Ends) {
            toks.push(Tok::Many);
        }
        let mut chars = value.chars().flat_map(char::to_lowercase).peekable();
        while let Some(c) = chars.next() {
            toks.push(match c {
                '\\' => match chars.peek() {
                    Some(&n @ ('*' | '?' | '\\')) => {
                        chars.next();
                        Tok::Lit(n)
                    }
                    _ => Tok::Lit('\\'),
                },
                '*' => Tok::Many,
                '?' => Tok::One,
                c => Tok::Lit(c),
            });
        }
        if matches!(anchor, Anchor::Contains | Anchor::Starts) {
            toks.push(Tok::Many);
        }
        toks.dedup_by(|a, b| *a == Tok::Many && *b == Tok::Many);
        let text: String = toks
            .iter()
            .map(|t| if let Tok::Lit(c) = t { *c } else { '\0' })
            .collect();
        let longest = text
            .split('\0')
            .max_by_key(|run| run.len())
            .unwrap_or_default()
            .to_string();
        Pattern {
            toks,
            text,
            longest,
        }
    }

    /// Whether every string this matches, `other` matches too.
    ///
    /// Runs `other` as a glob over this pattern's own symbols: its `*` may
    /// swallow any of them, its `?` any single character, a literal only
    /// itself. A match holds whatever this pattern's wildcards stand for, so
    /// `true` is a proof. `false` may be a containment it cannot see.
    pub(super) fn within(&self, other: &Pattern) -> bool {
        // Literals in a row in `other` can only be met by the same literals in
        // a row here, which rules out nearly every pair without the table.
        if !self.text.contains(&other.longest) {
            return false;
        }
        let (a, b) = (&self.toks, &other.toks);
        // row[j]: the first i symbols of `a` are covered by the first j of `b`.
        let mut row = vec![false; b.len() + 1];
        row[0] = true;
        for j in 0..b.len() {
            row[j + 1] = row[j] && b[j] == Tok::Many;
        }
        for x in a {
            let mut next = vec![false; b.len() + 1];
            for (j, y) in b.iter().enumerate() {
                next[j + 1] = match y {
                    Tok::Many => next[j] || row[j + 1],
                    Tok::One => row[j] && *x != Tok::Many,
                    Tok::Lit(_) => row[j] && x == y,
                };
            }
            row = next;
        }
        row[b.len()]
    }

    /// Whether some string matches both. Exact.
    pub(super) fn overlaps(&self, other: &Pattern) -> bool {
        let (a, b) = (&self.toks, &other.toks);
        let mut ok = vec![vec![false; b.len() + 1]; a.len() + 1];
        ok[0][0] = true;
        for i in 0..=a.len() {
            for j in 0..=b.len() {
                if !ok[i][j] {
                    continue;
                }
                let (x, y) = (a.get(i), b.get(j));
                // A `*` can end here, or take whatever the other side has next.
                if x == Some(&Tok::Many) {
                    ok[i + 1][j] = true;
                    if y.is_some() {
                        ok[i][j + 1] = true;
                    }
                }
                if y == Some(&Tok::Many) {
                    ok[i][j + 1] = true;
                    if x.is_some() {
                        ok[i + 1][j] = true;
                    }
                }
                if let (Some(x), Some(y)) = (x, y)
                    && *x != Tok::Many
                    && *y != Tok::Many
                    && (x == y || *x == Tok::One || *y == Tok::One)
                {
                    ok[i + 1][j + 1] = true;
                }
            }
        }
        ok[a.len()][b.len()]
    }

    /// Whether this matches any value at all: nothing but `*`.
    pub(super) fn matches_anything(&self) -> bool {
        self.toks == [Tok::Many]
    }

    /// Whether this is an open-ended match on a single ordinary character
    /// (`*-*`), which most long values contain. A non-ASCII character, an emoji
    /// or a look-alike letter, is rare enough to be a signal on its own.
    pub(super) fn is_one_common_char(&self) -> bool {
        matches!(&self.toks[..], [Tok::Many, Tok::Lit(c), Tok::Many] if c.is_ascii())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Pattern {
        Pattern::new(s, Anchor::Whole)
    }

    #[test]
    fn within_is_a_proof() {
        for (a, b, want) in [
            (r"*\certutil.exe", r"*util.exe", true),
            (r"*util.exe", r"*\certutil.exe", false),
            ("abc", "a?c", true),
            ("a*c", "a?c", false),
            ("a?c", "a*c", true),
            ("*", "*", true),
            ("*", "?*", false),
            ("", "*", true),
            ("ABC", "abc", true),
            ("* -enc *", "*-e*", true),
            ("*a*b*", "*b*", true),
            ("*b*", "*a*b*", false),
        ] {
            assert_eq!(p(a).within(&p(b)), want, "{a} within {b}");
        }
    }

    #[test]
    fn overlap_is_exact() {
        for (a, b, want) in [
            (r"*\cmd.exe", r"*\powershell.exe", false),
            (r"*\cmd.exe", r"*.exe", true),
            (r"C:\Windows\\*", r"*\cmd.exe", true),
            ("a*", "b*", false),
            ("*a", "*b", false),
            ("*a*", "*b*", true),
            ("a?", "ab", true),
            ("a?", "a", false),
            ("", "*", true),
            ("", "?", false),
        ] {
            assert_eq!(p(a).overlaps(&p(b)), want, "{a} overlaps {b}");
            assert_eq!(p(b).overlaps(&p(a)), want, "{b} overlaps {a}");
        }
    }

    #[test]
    fn escapes_follow_the_specification() {
        // `\*` is a literal asterisk, not a wildcard...
        assert!(!p("abc").within(&p(r"a\*")));
        assert!(!p("abc").overlaps(&p(r"a\*")));
        // ...`\\` is one backslash, and a lone one is itself.
        assert_eq!(p(r"\\cmd.exe"), p(r"\cmd.exe"));
        assert!(p(r"c:\x\y").within(&p(r"c:\x\\*")));
    }
}
