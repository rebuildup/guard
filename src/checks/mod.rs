//! Built-in structural checkers and the check dispatcher.
//!
//! Each checker implements one `CheckerId` from the rule contract. Checkers see
//! only the index snapshot (paths, modes, blob ids) — never working-tree
//! content — and never reimplement language analysis.

mod child_count;
mod evidence;
mod hierarchy;
mod pattern;
mod placement;
mod sibling;
mod token;

use crate::index::IndexSnapshot;
use crate::rule::loader::{BuiltinParams, LoadedRule, ScopeMatcher};
use globset::GlobSet;
use std::collections::BTreeMap;

/// A single rule violation ready for reporting.
#[derive(Debug, Clone)]
pub struct Violation {
    pub rule_id: String,
    pub rule_title: String,
    /// Checker or adapter id that produced the violation.
    pub check: String,
    /// Violating path, or a pseudo-path (directory) for tree checks.
    pub path: String,
    /// What was violated, in reader-facing terms.
    pub condition: String,
    /// Rendered violation message.
    pub message: String,
    /// Optional concrete fix suggestion.
    pub suggestion: Option<String>,
}

/// Diagnostics that are not violations but still fail the run when required.
#[derive(Debug, Clone)]
pub struct CheckDiagnostic {
    pub rule_id: String,
    pub message: String,
}

pub struct RuleContext<'a> {
    pub rule: &'a LoadedRule,
    pub scope: ScopeMatcher,
    /// Compiled exception globs; a violating path matching any of them is suppressed.
    pub exceptions: Vec<GlobSet>,
}

impl<'a> RuleContext<'a> {
    pub fn new(rule: &'a LoadedRule) -> Result<Self, String> {
        let scope = ScopeMatcher::compile(&rule.file.scope)?;
        let mut exceptions = Vec::with_capacity(rule.file.exceptions.len());
        for ex in &rule.file.exceptions {
            let mut b = globset::GlobSetBuilder::new();
            let g = globset::GlobBuilder::new(&ex.path)
                .literal_separator(true)
                .build()
                .map_err(|e| format!("invalid exception glob `{}`: {e}", ex.path))?;
            b.add(g);
            exceptions.push(
                b.build()
                    .map_err(|e| format!("invalid exception glob set: {e}"))?,
            );
        }
        Ok(Self {
            rule,
            scope,
            exceptions,
        })
    }

    pub fn is_excepted(&self, path: &str) -> bool {
        self.exceptions.iter().any(|g| g.is_match(path))
    }
}

/// Run every builtin check of every rule in the catalog against the snapshot.
///
/// External checks are reported as diagnostics because their adapters are not
/// implemented yet; a required rule with an unexecuted check never passes.
pub fn run_catalog(
    catalog: &[LoadedRule],
    snapshot: &IndexSnapshot,
) -> (Vec<Violation>, Vec<CheckDiagnostic>) {
    let mut violations = Vec::new();
    let mut diagnostics = Vec::new();

    for rule in catalog {
        let ctx = match RuleContext::new(rule) {
            Ok(c) => c,
            Err(e) => {
                diagnostics.push(CheckDiagnostic {
                    rule_id: rule.id.clone(),
                    message: format!("rule setup failed: {e}"),
                });
                continue;
            }
        };
        for check in &rule.checks {
            match check {
                crate::rule::loader::ResolvedCheck::Builtin {
                    checker, params, ..
                } => {
                    let mut found = run_builtin(*checker, params, &ctx, snapshot);
                    found.retain(|v| !ctx.is_excepted(&v.path));
                    violations.extend(found);
                }
                crate::rule::loader::ResolvedCheck::External {
                    adapter,
                    adapter_version,
                    ..
                } => {
                    let version = adapter_version
                        .as_deref()
                        .map(|v| format!(" {v}"))
                        .unwrap_or_default();
                    diagnostics.push(CheckDiagnostic {
                        rule_id: rule.id.clone(),
                        message: format!(
                            "external check `{}`{} is not executed: adapter is not implemented",
                            adapter.as_str(),
                            version
                        ),
                    });
                }
            }
        }
    }
    (violations, diagnostics)
}

fn run_builtin(
    checker: crate::rule::model::CheckerId,
    params: &BuiltinParams,
    ctx: &RuleContext,
    snapshot: &IndexSnapshot,
) -> Vec<Violation> {
    match (checker, params) {
        (crate::rule::model::CheckerId::PathToken, BuiltinParams::Token(c)) => {
            token::run(c, ctx, snapshot)
        }
        (crate::rule::model::CheckerId::PathPattern, BuiltinParams::Pattern(c)) => {
            pattern::run(c, ctx, snapshot)
        }
        (crate::rule::model::CheckerId::PathHierarchy, BuiltinParams::Hierarchy(c)) => {
            hierarchy::run(c, ctx, snapshot)
        }
        (crate::rule::model::CheckerId::PathSibling, BuiltinParams::Sibling(c)) => {
            sibling::run(c, ctx, snapshot)
        }
        (crate::rule::model::CheckerId::PathPlacement, BuiltinParams::Placement(c)) => {
            placement::run(c, ctx, snapshot)
        }
        (crate::rule::model::CheckerId::TreeChildCount, BuiltinParams::ChildCount(c)) => {
            child_count::run(c, ctx, snapshot)
        }
        (crate::rule::model::CheckerId::TreeEvidence, BuiltinParams::Evidence(c)) => {
            evidence::run(c, ctx, snapshot)
        }
        _ => Vec::new(),
    }
}

/// Shared helpers for path-name analysis.
pub(crate) mod names {
    /// Split a name into lowercase word tokens: separators and camelCase
    /// boundaries divide tokens; everything else stays together.
    pub fn tokenize(name: &str) -> Vec<String> {
        let mut out = Vec::new();
        for piece in name.split(|c: char| !c.is_alphanumeric()) {
            if piece.is_empty() {
                continue;
            }
            let mut cur = String::new();
            let mut prev_lower_or_digit = false;
            for ch in piece.chars() {
                if ch.is_uppercase() && prev_lower_or_digit && !cur.is_empty() {
                    out.push(std::mem::take(&mut cur).to_lowercase());
                }
                prev_lower_or_digit = ch.is_lowercase() || ch.is_ascii_digit();
                cur.push(ch);
            }
            if !cur.is_empty() {
                out.push(cur.to_lowercase());
            }
        }
        out
    }

    /// File basename without its final extension. Dotfiles keep their name.
    pub fn stem(name: &str) -> &str {
        if let Some((head, _ext)) = name.rsplit_once('.')
            && !head.is_empty()
            && !name.starts_with('.')
        {
            return head;
        }
        name
    }

    pub fn basename(path: &str) -> &str {
        path.rsplit('/').next().unwrap_or(path)
    }

    /// Parent directory of a repo-relative path, or "" for root files.
    pub fn parent(path: &str) -> &str {
        match path.rfind('/') {
            Some(i) => &path[..i],
            None => "",
        }
    }

    /// All path segments.
    pub fn segments(path: &str) -> Vec<&str> {
        path.split('/').collect()
    }
}

/// Group index paths by parent directory once per check.
pub(crate) fn group_by_parent<'a>(
    paths: impl Iterator<Item = &'a str>,
) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in paths {
        map.entry(names::parent(p).to_string())
            .or_default()
            .push(p.to_string());
    }
    map
}
