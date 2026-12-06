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
use crate::rule::model::Granularity;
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
    /// `false` for advisory (`required: false`) rules: reported as warnings.
    pub required: bool,
}

/// Diagnostics that are not violations but still fail the run when required.
#[derive(Debug, Clone)]
pub struct CheckDiagnostic {
    pub rule_id: String,
    pub message: String,
    /// Advisory-rule diagnostics render as warnings and do not fail the run.
    pub required: bool,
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

/// Run every check of every rule in the catalog against the snapshot.
///
/// Builtin checks run in-process; external checks are batched by
/// `(adapter, config, version)` and executed by `runner` on a materialized
/// index. A required check that cannot execute produces a diagnostic, never a
/// silent pass.
///
/// When `cache` is provided, rules whose observable inputs are unchanged
/// since their last clean verification are skipped entirely; only rules that
/// ran clean this run (or were reused) keep a conforming cache entry.
pub fn run_catalog(
    catalog: &[LoadedRule],
    snapshot: &IndexSnapshot,
    runner: &mut crate::adapters::ExternalRunner,
    cache: Option<&mut crate::cache::ConformanceCache>,
) -> (Vec<Violation>, Vec<CheckDiagnostic>) {
    let mut violations = Vec::new();
    let mut diagnostics = Vec::new();
    let mut contexts: Vec<RuleContext> = Vec::new();

    for rule in catalog {
        match RuleContext::new(rule) {
            Ok(ctx) => contexts.push(ctx),
            Err(e) => diagnostics.push(CheckDiagnostic {
                rule_id: rule.id.clone(),
                message: format!("rule setup failed: {e}"),
                required: rule.file.required,
            }),
        }
    }

    // Conformance cache: fingerprint the index, probe engine versions once,
    // and decide per rule whether anything it can observe has changed.
    let signature = cache
        .as_ref()
        .map(|_| crate::cache::ConformanceCache::index_signature(snapshot));
    let (current_hash, current_map) = signature.unwrap_or_default();
    let mut probed_versions = std::collections::BTreeMap::new();
    if cache.is_some() {
        // Probe only adapters used by rules whose scope matches at least one
        // index path — the same predicate that gates batch execution. A rule
        // with no targets cannot run, and when its scope later matches the
        // version-map mismatch forces re-evaluation.
        let adapters: std::collections::BTreeSet<crate::rule::model::AdapterId> = contexts
            .iter()
            .filter(|ctx| snapshot.entries.iter().any(|e| ctx.scope.matches(&e.path)))
            .flat_map(|ctx| ctx.rule.checks.iter())
            .filter_map(|c| match c {
                crate::rule::loader::ResolvedCheck::External { adapter, .. } => Some(*adapter),
                _ => None,
            })
            .collect();
        probed_versions = runner.engine_identities(&adapters);
    }
    let rule_versions = |rule: &LoadedRule| -> std::collections::BTreeMap<String, String> {
        rule.checks
            .iter()
            .filter_map(|c| match c {
                crate::rule::loader::ResolvedCheck::External { adapter, .. } => probed_versions
                    .get(adapter.as_str())
                    .map(|v| (adapter.as_str().to_string(), v.clone())),
                _ => None,
            })
            .collect()
    };
    let needed: std::collections::BTreeSet<&str> = match cache.as_deref() {
        Some(c) => contexts
            .iter()
            .filter(|ctx| {
                c.needs_check(
                    ctx.rule,
                    &ctx.scope,
                    &current_hash,
                    &current_map,
                    &rule_versions(ctx.rule),
                )
            })
            .map(|ctx| ctx.rule.id.as_str())
            .collect(),
        None => contexts.iter().map(|ctx| ctx.rule.id.as_str()).collect(),
    };

    // Builtin checks run per rule, skipping rules the cache proved clean.
    for ctx in &contexts {
        if !needed.contains(ctx.rule.id.as_str()) {
            continue;
        }
        for check in &ctx.rule.checks {
            if let crate::rule::loader::ResolvedCheck::Builtin {
                checker, params, ..
            } = check
            {
                let mut found = run_builtin(*checker, params, ctx, snapshot);
                found.retain(|v| !ctx.is_excepted(&v.path));
                violations.extend(found);
            }
        }
    }

    // Batch identical external checks and run each batch once. Only rules
    // that need evaluation contribute checks to the batches.
    let needed_rules: Vec<&LoadedRule> = catalog
        .iter()
        .filter(|r| needed.contains(r.id.as_str()))
        .collect();
    let batches = crate::adapters::plan_batches(&needed_rules);
    for (adapter, members) in batches {
        // Skip the tool entirely when no member rule's scope matches any index
        // path: an inapplicable check must not launch the tool.
        let member_ids: std::collections::BTreeSet<&str> =
            members.iter().map(|(r, _, _)| r.id.as_str()).collect();
        let any_targets = contexts.iter().any(|ctx| {
            member_ids.contains(ctx.rule.id.as_str())
                && snapshot.entries.iter().any(|e| ctx.scope.matches(&e.path))
        });
        if !any_targets {
            continue;
        }
        let config = members.first().map(|(_, c, _)| *c).unwrap();
        let version = members.first().and_then(|(_, _, v)| v.as_deref());
        match runner.run_batch(adapter, config, version) {
            Err(e) => {
                for (rule, _, _) in &members {
                    diagnostics.push(CheckDiagnostic {
                        rule_id: rule.id.clone(),
                        message: format!("external check `{}` failed: {e}", adapter.as_str()),
                        required: rule.file.required,
                    });
                }
            }
            Ok(findings) => {
                for (rule, _, _) in &members {
                    let Some(ctx) = contexts.iter().find(|c| std::ptr::eq(c.rule, *rule)) else {
                        continue;
                    };
                    let mut seen = std::collections::BTreeSet::new();
                    for f in &findings {
                        let applies = match &f.path {
                            Some(p) => {
                                ctx.scope.matches(p)
                                    && !ctx.is_excepted(p)
                                    && seen.insert((p.clone(), f.code.clone(), f.message.clone()))
                            }
                            // Whole-project findings apply only to
                            // project-global rules.
                            None => rule.granularity() == Granularity::ProjectGlobal,
                        };
                        if !applies {
                            continue;
                        }
                        let path = f.path.clone().unwrap_or_else(|| "(project)".into());
                        violations.push(Violation {
                            rule_id: rule.id.clone(),
                            rule_title: rule.file.title.clone(),
                            check: adapter.as_str().to_string(),
                            path: path.clone(),
                            condition: if f.code.is_empty() {
                                f.message.clone()
                            } else {
                                format!("{}: {}", f.code, f.message)
                            },
                            message: rule.file.message.replace("{path}", &path),
                            suggestion: None,
                            required: rule.file.required,
                        });
                    }
                }
            }
        }
    }

    if let Some(c) = cache {
        // Re-read the index: if it moved while checks ran, results describe a
        // superseded snapshot. Clean marks are withheld (the next run simply
        // re-evaluates); dirty marks stay because they only force re-checks.
        let stable = crate::index::load_snapshot(std::path::Path::new(&snapshot.root))
            .map(|s| crate::cache::ConformanceCache::index_signature(&s).0 == current_hash)
            .unwrap_or(false);
        let failing: std::collections::BTreeSet<&str> = violations
            .iter()
            .map(|v| v.rule_id.as_str())
            .chain(diagnostics.iter().map(|d| d.rule_id.as_str()))
            .collect();
        for rule in catalog {
            let id = rule.id.as_str();
            if failing.contains(id) {
                c.mark_dirty(id);
            } else if needed.contains(id) && stable {
                c.mark_clean(rule, &current_hash, &current_map, &rule_versions(rule));
            }
        }
        c.retain_rules(
            &catalog
                .iter()
                .map(|r| r.id.clone())
                .collect::<std::collections::BTreeSet<_>>(),
        );
        if !stable {
            diagnostics.push(CheckDiagnostic {
                rule_id: "guard".to_string(),
                message: "index changed while checks ran; conformance cache was not updated"
                    .to_string(),
                required: true,
            });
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
