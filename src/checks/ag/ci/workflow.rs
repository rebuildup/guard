//! PR workflow routing and concurrency checks (AG-CI-001 / AG-CI-003,
//! `guard-rules.md` + ADR-0038 routing matrix).
//!
//! For every `.github/workflows/*.yml` that triggers on `pull_request`:
//!
//! - **AG-CI-001**: a workflow that runs an `integration` / E2E equivalent
//!   unconditionally must either delegate to the common CI router (a job
//!   `uses:` of a reusable workflow) or apply `base_ref` branching / diff
//!   scope (fast / changed). Waivers allowed (issue + expiry).
//! - **AG-CI-003**: the workflow must declare top-level `concurrency` with
//!   `cancel-in-progress: true`. Waivers allowed (issue + expiry).
//!
//! Workflow YAML that cannot be parsed fails closed with a required
//! diagnostic.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use serde_yml::Value;
use std::path::Path;

/// Raw-text markers accepted as `base_ref` branching / diff scope
/// (`fast` / `changed` lane selection). The common router sets these when it
/// delegates; hand-written lane selection must use one of them.
const DIFF_SCOPE_MARKERS: &[&str] = &[
    "base_ref",
    "github.event.pull_request.base",
    "validate:fast",
    "--changed",
    "changed-files",
    "paths-filter",
];

/// Raw-text markers accepted as an integration / E2E equivalent run.
const INTEGRATION_MARKERS: &[&str] = &[
    "validate:integration",
    "validate:release",
    "e2e",
    "playwright",
    "cypress",
];

pub fn check(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    out: &mut super::AuditOutcome,
) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        let Some(name) = entry.path.rsplit('/').next() else {
            continue;
        };
        let Some(parent) = entry.path.strip_suffix(name) else {
            continue;
        };
        if parent != ".github/workflows/" || !name.ends_with(".yml") {
            continue;
        }
        let text = match read_index_text(snapshot, cwd, &entry.path) {
            None => continue,
            Some(Err(e)) => {
                out.push_diagnostic(AgRuleId::AgCi001, e);
                continue;
            }
            Some(Ok(t)) => t,
        };
        let value = match serde_yml::from_str::<Value>(&text) {
            Ok(v) => v,
            Err(e) => {
                out.push_diagnostic(
                    AgRuleId::AgCi001,
                    format!("{} is not valid YAML: {e}", entry.path),
                );
                continue;
            }
        };
        if !is_pr_triggered(&value) {
            continue;
        }
        let pr_line = super::profile::find_line(&text, "pull_request");
        // AG-CI-001: unconditional integration/E2E without router or
        // base_ref/diff scope.
        if runs_integration(&text) && !uses_router(&value) && !has_diff_scope(&text, &value) {
            let line = INTEGRATION_MARKERS
                .iter()
                .find_map(|m| {
                    text.lines()
                        .enumerate()
                        .find(|(_, l)| l.contains(m))
                        .map(|(i, _)| (i + 1) as u32)
                })
                .unwrap_or(pr_line);
            violations.push(
                AgViolation::new(
                    AgRuleId::AgCi001,
                    &entry.path,
                    "PR-triggered workflow runs an integration/E2E equivalent unconditionally; delegate to the common CI router or add base_ref branching / diff scope (fast/changed)",
                )
                .at_line(line),
            );
        }
        // AG-CI-003: concurrency with cancel-in-progress.
        if !concurrency_cancels(&value) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgCi003,
                    &entry.path,
                    "PR-triggered workflow omits `concurrency` with `cancel-in-progress: true`",
                )
                .at_line(pr_line),
            );
        }
    }
    violations
}

/// Whether the workflow triggers on `pull_request`. The `on:` key may parse
/// as a plain string or (YAML 1.1) as boolean `true`.
pub(crate) fn is_pr_triggered(value: &Value) -> bool {
    let Some(on) = top_event(value) else {
        return false;
    };
    match on {
        Value::String(s) => s == "pull_request",
        Value::Sequence(items) => items.iter().any(|i| i.as_str() == Some("pull_request")),
        Value::Mapping(m) => m.iter().any(|(k, _)| k.as_str() == "pull_request"),
        _ => false,
    }
}

pub(crate) fn top_event(value: &Value) -> Option<&Value> {
    value
        .as_mapping()?
        .iter()
        .find_map(|(k, v)| if k == "on" { Some(v) } else { None })
}

/// A job-level `uses:` pointing at a reusable workflow is the common-router
/// delegation the routing matrix requires.
fn uses_router(value: &Value) -> bool {
    let Some(jobs) = value.as_mapping().and_then(|m| find_key(m, "jobs")) else {
        return false;
    };
    let Some(jobs) = jobs.as_mapping() else {
        return false;
    };
    jobs.iter().any(|(_, job)| {
        job.as_mapping()
            .and_then(|m| find_key(m, "uses"))
            .and_then(Value::as_str)
            .is_some_and(|uses| uses.contains(".github/workflows/"))
    })
}

fn has_diff_scope(text: &str, value: &Value) -> bool {
    if DIFF_SCOPE_MARKERS.iter().any(|m| text.contains(m)) {
        return true;
    }
    // A `paths:` filter on the pull_request trigger scopes the run to the
    // changed paths.
    let Some(on) = top_event(value) else {
        return false;
    };
    on.as_mapping()
        .and_then(|m| find_key(m, "pull_request"))
        .and_then(|pr| pr.as_mapping())
        .is_some_and(|pr| find_key(pr, "paths").is_some())
}

fn runs_integration(text: &str) -> bool {
    let lower = text.to_lowercase();
    INTEGRATION_MARKERS
        .iter()
        .any(|m| lower.contains(&m.to_lowercase()))
}

/// Top-level `concurrency` with a truthy `cancel-in-progress`. Literal
/// `true` (boolean or string) only; unevaluated expressions fail closed.
fn concurrency_cancels(value: &Value) -> bool {
    let Some(concurrency) = value.as_mapping().and_then(|m| find_key(m, "concurrency")) else {
        return false;
    };
    let cancel = concurrency
        .as_mapping()
        .and_then(|m| find_key(m, "cancel-in-progress"));
    match cancel {
        Some(Value::Bool(true)) => true,
        Some(Value::String(s)) => s == "true",
        _ => false,
    }
}

pub(crate) fn find_key<'a>(map: &'a serde_yml::Mapping, key: &str) -> Option<&'a Value> {
    map.iter()
        .find_map(|(k, v)| if k.as_str() == key { Some(v) } else { None })
}
