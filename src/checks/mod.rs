//! Built-in structural checkers and the check dispatcher.
//!
//! Each checker implements one `CheckerId` from the rule contract. Checkers see
//! only the index snapshot (paths, modes, blob ids) — never working-tree
//! content — and never reimplement language analysis.

pub mod ag;
pub mod attestation;
pub mod baseline;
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
#[derive(Debug, Clone, Default)]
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
    /// Concrete, imperative remediation step for the agent to execute
    /// immediately (structured output contract `action`). Set for AG-* rules;
    /// non-AG violations keep their optional `suggestion`.
    pub action: Option<String>,
    /// 1-based line number when the finding is line-scoped; `None` for
    /// file/repo-scoped findings.
    pub line: Option<u32>,
    /// Canonical pointer into `aude-skills` for AG-* rules.
    pub remediation_ref: Option<String>,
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

/// One compiled exception: a path glob plus an optional provenance binding.
pub struct ExceptionMatcher {
    globs: GlobSet,
    attestation: Option<attestation::AttestationSpec>,
}

impl ExceptionMatcher {
    fn is_suppressed(&self, path: &str) -> bool {
        if !self.globs.is_match(path) {
            return false;
        }
        match &self.attestation {
            // Attestation unresolved (no spec) cannot happen: specs are
            // always resolved before checks run. Treat as not suppressed.
            Some(spec) => spec.is_attested(path),
            None => true,
        }
    }
}

pub struct RuleContext<'a> {
    pub rule: &'a LoadedRule,
    pub scope: ScopeMatcher,
    /// Attested exceptions; a violating path matching one is suppressed only
    /// when its provenance manifest verifies. Unattested exceptions merge
    /// into `unattested` below — `GlobSet::is_match` is an any-match, so the
    /// merge preserves suppression semantics while compiling once per rule.
    exceptions: Vec<ExceptionMatcher>,
    /// Merged globs of every exception without an attestation spec.
    unattested: GlobSet,
}

impl<'a> RuleContext<'a> {
    /// `lookup` returns the compiled set for a pattern list; callers share
    /// one precompiled map across the whole catalog so each unique list is
    /// built once. Lists are matched order-independently (sorted key).
    pub fn new<F>(rule: &'a LoadedRule, lookup: &F) -> Result<Self, String>
    where
        F: Fn(&[String]) -> Result<GlobSet, String>,
    {
        let scope = ScopeMatcher::from_glob_sets(
            lookup(&rule.file.scope.include)?,
            lookup(&rule.file.scope.exclude)?,
        );
        let mut unattested_paths: Vec<String> = Vec::new();
        let mut exceptions = Vec::new();
        for ex in &rule.file.exceptions {
            if ex.attestation.is_none() {
                unattested_paths.push(ex.path.clone());
                continue;
            }
            let spec = ex.attestation.as_ref().expect("checked above");
            let globs = lookup(std::slice::from_ref(&ex.path))?;
            exceptions.push(ExceptionMatcher {
                globs,
                attestation: Some(attestation::AttestationSpec {
                    manifest_glob: attestation::compile(spec)?,
                    expected: BTreeMap::new(),
                    conflicts: std::collections::BTreeSet::new(),
                    actual: std::sync::Arc::new(std::collections::HashMap::new()),
                    revision: String::new(),
                }),
            });
        }
        unattested_paths.sort();
        let unattested = lookup(&unattested_paths)?;
        Ok(Self {
            rule,
            scope,
            exceptions,
            unattested,
        })
    }

    /// Resolve every attested exception against the index: load manifests,
    /// then hash all registered blobs once for the whole catalog.
    pub fn resolve_attestations(
        &mut self,
        snapshot: &IndexSnapshot,
        diagnostics: &mut Vec<CheckDiagnostic>,
    ) {
        let mut problems: Vec<String> = Vec::new();
        for m in &mut self.exceptions {
            let Some(spec) = &mut m.attestation else {
                continue;
            };
            let (expected, conflicts, oids, errs) =
                attestation::resolve(&spec.manifest_glob, snapshot);
            spec.expected = expected;
            spec.conflicts = conflicts;
            spec.revision = oids.join(",");
            problems.extend(errs);
        }
        for p in problems {
            diagnostics.push(CheckDiagnostic {
                rule_id: self.rule.id.clone(),
                message: format!("attestation manifest problem: {p}"),
                required: self.rule.file.required,
            });
        }
    }

    /// Fill `actual` hashes on every attested spec from the shared map.
    pub fn seal_attestations(
        &mut self,
        actual: std::sync::Arc<std::collections::HashMap<String, String>>,
    ) {
        for m in &mut self.exceptions {
            if let Some(spec) = &mut m.attestation {
                spec.actual = actual.clone();
            }
        }
    }

    /// Combined revision of this rule's attestation manifests ("" if none).
    pub fn attestation_revision(&self) -> String {
        self.exceptions
            .iter()
            .filter_map(|m| m.attestation.as_ref())
            .map(|s| s.revision.as_str())
            .collect::<Vec<_>>()
            .join("|")
    }

    pub fn has_attestation(&self) -> bool {
        self.exceptions.iter().any(|m| m.attestation.is_some())
    }

    /// Specs awaiting hash resolution (for the shared hashing pass).
    pub fn attestation_specs(&self) -> Vec<&attestation::AttestationSpec> {
        self.exceptions
            .iter()
            .filter_map(|m| m.attestation.as_ref())
            .collect()
    }

    pub fn is_excepted(&self, path: &str) -> bool {
        self.unattested.is_match(path) || self.exceptions.iter().any(|m| m.is_suppressed(path))
    }
}

/// Compiled glob sets keyed by sorted pattern list; shared by scope,
/// exception, and `requires` matchers so each unique list builds once.
type GlobSetMap = std::collections::HashMap<Vec<String>, Result<GlobSet, String>>;

/// Compile every distinct glob set the catalog needs — scope include/exclude
/// lists, each rule's merged unattested-exception list, one single-pattern
/// list per attested exception, and every check's `requires` list —
/// deduplicate by sorted list, compile them in parallel, and assemble rule
/// contexts. Assembly only clones the results. The compiled map is returned
/// so applicability checks reuse the same sets instead of recompiling.
fn build_contexts<'a>(
    catalog: &'a [LoadedRule],
) -> (Vec<RuleContext<'a>>, Vec<CheckDiagnostic>, GlobSetMap) {
    let mut keys: std::collections::BTreeSet<Vec<String>> = std::collections::BTreeSet::new();
    for rule in catalog {
        for list in [&rule.file.scope.include, &rule.file.scope.exclude] {
            let mut key = (*list).clone();
            key.sort();
            keys.insert(key);
        }
        let mut unattested = Vec::new();
        for ex in &rule.file.exceptions {
            if ex.attestation.is_none() {
                unattested.push(ex.path.clone());
            } else {
                keys.insert(vec![ex.path.clone()]);
            }
        }
        unattested.sort();
        keys.insert(unattested);
        for check in &rule.checks {
            let req = check.requires();
            if !req.is_empty() {
                let mut key = req.to_vec();
                key.sort();
                keys.insert(key);
            }
        }
    }
    let key_vec: Vec<Vec<String>> = keys.into_iter().collect();
    let built = crate::rule::loader::build_glob_sets(&key_vec);
    let sets: GlobSetMap = key_vec.into_iter().zip(built).collect();
    let lookup = |patterns: &[String]| {
        let mut key = patterns.to_vec();
        key.sort();
        sets.get(&key)
            .cloned()
            .unwrap_or_else(|| Err(format!("glob set was not precompiled: {key:?}")))
    };

    let mut contexts = Vec::new();
    let mut diagnostics = Vec::new();
    for rule in catalog {
        match RuleContext::new(rule, &lookup) {
            Ok(ctx) => contexts.push(ctx),
            Err(e) => diagnostics.push(CheckDiagnostic {
                rule_id: rule.id.clone(),
                message: format!("rule setup failed: {e}"),
                required: rule.file.required,
            }),
        }
    }
    (contexts, diagnostics, sets)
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
/// Returns `(violations, diagnostics, baseline_candidates)`. The third
/// element lists every external finding that mapped to a rule — including
/// ones suppressed by `.guard/baseline.json` — so `check --emit-baseline`
/// can (re)generate the baseline without losing still-present entries.
pub fn run_catalog(
    catalog: &[LoadedRule],
    snapshot: &IndexSnapshot,
    runner: &mut crate::adapters::ExternalRunner,
    cache: Option<&mut crate::cache::ConformanceCache>,
) -> (
    Vec<Violation>,
    Vec<CheckDiagnostic>,
    std::collections::BTreeSet<baseline::BaselineEntry>,
) {
    let mut violations = Vec::new();
    let mut baseline_candidates = std::collections::BTreeSet::new();

    // The ambient-marker walk behind engine identity is independent of
    // rule contexts, so it runs on a worker while glob compilation proceeds.
    let (mut contexts, mut diagnostics, glob_sets) = std::thread::scope(|s| {
        let runner = &mut *runner;
        let ambient = s.spawn(move || runner.precompute_ambient_identity());
        let built = build_contexts(catalog);
        ambient.join().unwrap();
        built
    });

    // Resolve provenance-bound exceptions before any check runs: manifests are
    // read from the index, then every registered blob is hashed once through a
    // single `git cat-file --batch` process and shared by all specs.
    for ctx in &mut contexts {
        ctx.resolve_attestations(snapshot, &mut diagnostics);
    }
    {
        let specs: Vec<&attestation::AttestationSpec> = contexts
            .iter()
            .flat_map(|c| c.attestation_specs())
            .collect();
        if !specs.is_empty() {
            match attestation::hash_registered(snapshot, &specs) {
                Ok(map) => {
                    let shared = std::sync::Arc::new(map);
                    for ctx in &mut contexts {
                        ctx.seal_attestations(shared.clone());
                    }
                }
                Err(e) => diagnostics.push(CheckDiagnostic {
                    rule_id: "guard/attestation".to_string(),
                    message: e,
                    required: true,
                }),
            }
        }
    }
    let attestation_revisions: BTreeMap<String, String> = contexts
        .iter()
        .filter(|c| c.has_attestation())
        .map(|c| (c.rule.id.clone(), c.attestation_revision()))
        .collect();

    // Per-check applicability: a check whose `requires` globs match no index
    // path does not apply to this repository (e.g. knip without a JS package
    // manifest). Inapplicable checks never launch tools and never produce
    // diagnostics; the cache re-evaluates a rule when applicability flips.
    let index_paths: Vec<&str> = snapshot.entries.iter().map(|e| e.path.as_str()).collect();
    let mut applicability: Vec<Vec<bool>> = Vec::with_capacity(contexts.len());
    for ctx in &contexts {
        let mut row = Vec::with_capacity(ctx.rule.checks.len());
        for check in &ctx.rule.checks {
            let requires = check.requires();
            // `requires` globs were compiled alongside the scope/exception
            // sets; an empty list is unconditionally applicable.
            let applies = if requires.is_empty() {
                Ok(true)
            } else {
                let mut key = requires.to_vec();
                key.sort();
                glob_sets
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| Err(format!("glob set was not precompiled: {key:?}")))
                    .map(|set| index_paths.iter().any(|p| set.is_match(p)))
            };
            match applies {
                Ok(applies) => row.push(applies),
                Err(e) => {
                    diagnostics.push(CheckDiagnostic {
                        rule_id: ctx.rule.id.clone(),
                        message: format!("rule setup failed: {e}"),
                        required: ctx.rule.file.required,
                    });
                    row.push(false);
                }
            }
        }
        applicability.push(row);
    }

    // Repo baseline (`.guard/baseline.json`): accepted external findings.
    // A malformed file fails closed — diagnostic plus an empty baseline, so
    // nothing is silently accepted.
    let baseline = match baseline::Baseline::load(snapshot) {
        Ok(b) => b,
        Err(e) => {
            diagnostics.push(CheckDiagnostic {
                rule_id: "guard/baseline".to_string(),
                message: e,
                required: true,
            });
            baseline::Baseline::default()
        }
    };

    // Conformance cache: fingerprint the index, probe engine versions once,
    // and decide per rule whether anything it can observe has changed.
    let signature = cache
        .as_ref()
        .map(|_| crate::cache::ConformanceCache::index_signature(snapshot));
    let (current_hash, current_map) = signature.unwrap_or_default();
    let mut probed_versions = std::collections::BTreeMap::new();
    if cache.is_some() {
        // Probe only adapters used by applicable checks of rules whose scope
        // matches at least one index path — the same predicates that gate
        // batch execution.
        let mut adapters = std::collections::BTreeSet::new();
        for (i, ctx) in contexts.iter().enumerate() {
            if !snapshot.entries.iter().any(|e| ctx.scope.matches(&e.path))
                || !applicability[i].iter().any(|a| *a)
            {
                continue;
            }
            for (ki, c) in ctx.rule.checks.iter().enumerate() {
                if !applicability[i][ki] {
                    continue;
                }
                if let crate::rule::loader::ResolvedCheck::External { adapter, .. } = c {
                    adapters.insert(*adapter);
                }
            }
        }
        probed_versions = runner.engine_identities(&adapters);
    }
    let rule_versions = |rule: &LoadedRule| -> std::collections::BTreeMap<String, String> {
        let mut versions: std::collections::BTreeMap<String, String> = rule
            .checks
            .iter()
            .filter_map(|c| match c {
                crate::rule::loader::ResolvedCheck::External { adapter, .. } => probed_versions
                    .get(adapter.as_str())
                    .map(|v| (adapter.as_str().to_string(), v.clone())),
                _ => None,
            })
            .collect();
        // The baseline suppresses external findings, so its blob identity is
        // an observable input: editing it must re-evaluate external rules
        // even when no scope-matching path changed.
        if versions.values().next().is_some()
            || rule
                .checks
                .iter()
                .any(|c| matches!(c, crate::rule::loader::ResolvedCheck::External { .. }))
        {
            versions.insert(
                "__baseline__".to_string(),
                baseline.revision.clone().unwrap_or_else(|| "none".into()),
            );
        }
        // Attestation manifests decide suppression, so their blob identities
        // are observable inputs: editing a manifest must re-evaluate the rule.
        if let Some(rev) = attestation_revisions.get(&rule.id) {
            versions.insert("__attestation__".to_string(), rev.clone());
        }
        // Builtin checks execute inside guard itself, so the binary version
        // is their engine identity: a guard upgrade must re-evaluate them
        // even when every external input is unchanged.
        if rule
            .checks
            .iter()
            .any(|c| matches!(c, crate::rule::loader::ResolvedCheck::Builtin { .. }))
        {
            versions.insert(
                "__builtin__".to_string(),
                env!("CARGO_PKG_VERSION").to_string(),
            );
        }
        versions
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

    // Builtin checks run per rule for every applicable check of rules that
    // need evaluation. Their observable inputs — rule content, index
    // snapshot, applicability, exceptions, and the guard version recorded
    // as their engine identity — are all part of the conformance cache
    // fingerprint, so a cached-clean rule cannot hide builtin findings; a
    // guard upgrade changes `__builtin__` and forces re-evaluation.
    // Rules are independent, so the scans run on worker threads; results
    // merge in catalog order.
    let per_rule = crate::rule::loader::parallel_map(
        contexts.iter().enumerate().collect::<Vec<_>>().as_slice(),
        |(i, ctx)| {
            let mut found = Vec::new();
            if !needed.contains(ctx.rule.id.as_str()) {
                return found;
            }
            for (ki, check) in ctx.rule.checks.iter().enumerate() {
                if !applicability[*i][ki] {
                    continue;
                }
                if let crate::rule::loader::ResolvedCheck::Builtin {
                    checker, params, ..
                } = check
                {
                    let mut v = run_builtin(*checker, params, ctx, snapshot);
                    v.retain(|x| !ctx.is_excepted(&x.path));
                    found.extend(v);
                }
            }
            found
        },
    );
    for found in per_rule {
        violations.extend(found);
    }

    // Batch identical external checks and run each batch once. Only rules
    // that need evaluation contribute checks to the batches, and only their
    // applicable checks.
    let mut applicable_checks: Vec<(&LoadedRule, &crate::rule::loader::ResolvedCheck)> = Vec::new();
    for (i, ctx) in contexts.iter().enumerate() {
        if !needed.contains(ctx.rule.id.as_str()) {
            continue;
        }
        for (ki, c) in ctx.rule.checks.iter().enumerate() {
            if applicability[i][ki] {
                applicable_checks.push((ctx.rule, c));
            }
        }
    }
    let batches = crate::adapters::plan_batches(applicable_checks);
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
            Ok(mut findings) => {
                // Tool-reported paths use OS separators; rule scopes,
                // exceptions, and the baseline are `/`-normalized.
                for f in &mut findings {
                    if let Some(p) = &mut f.path {
                        *p = crate::rule::loader::normalize_path(p);
                    }
                }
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
                        let entry = baseline::BaselineEntry {
                            rule: rule.id.clone(),
                            path: f.path.clone(),
                            code: f.code.clone(),
                            message: f.message.clone(),
                        };
                        baseline_candidates.insert(entry.clone());
                        if baseline.contains(&entry) {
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
                            ..Default::default()
                        });
                    }
                }
            }
        }
    }

    if let Some(c) = cache {
        // Re-reading the index: if it moved while checks ran, results describe a
        // superseded snapshot. Clean marks are withheld (the next run simply
        // re-evaluates); dirty marks stay because they only force re-checks.
        // The stat stamp captured at load proves the common unchanged case
        // without a second rev-parse + ls-files pair; a moved stamp falls back
        // to the full signature compare, which also tolerates stat-only index
        // refreshes that rewrite the file without changing entries.
        let stable = if snapshot.index_unchanged() {
            true
        } else {
            crate::index::load_snapshot(std::path::Path::new(&snapshot.root))
                .map(|s| crate::cache::ConformanceCache::index_signature(&s).0 == current_hash)
                .unwrap_or(false)
        };
        let failing: std::collections::BTreeSet<&str> = violations
            .iter()
            .map(|v| v.rule_id.as_str())
            .chain(diagnostics.iter().map(|d| d.rule_id.as_str()))
            .collect();
        // When the scratch actually used diverged from the ambient identity
        // fingerprinted into engine versions, external results were produced
        // under a different environment than the cache key describes. Withhold
        // clean marks and drop existing ones for external-checking rules so a
        // later run re-evaluates instead of hitting a key that hides the
        // `not isolated` diagnostic.
        let ambient_diverged = runner.ambient_diverged();
        for rule in catalog {
            let id = rule.id.as_str();
            let has_external = rule
                .checks
                .iter()
                .any(|c| matches!(c, crate::rule::loader::ResolvedCheck::External { .. }));
            if failing.contains(id) || (ambient_diverged && has_external) {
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
    (violations, diagnostics, baseline_candidates)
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
