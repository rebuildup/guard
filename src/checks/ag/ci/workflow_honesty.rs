//! Workflow honesty checks (AG-CI-004, `guard-rules.md` + `gate-honesty.md`).
//!
//! For every tracked `.github/workflows/*.yml`:
//!
//! - **Checkout ref mismatch**: a `pull_request`-triggered workflow that
//!   references `GITHUB_HEAD_REF` must give every `actions/checkout` step an
//!   explicit `ref:`. Without it, `actions/checkout` fetches the merge tree
//!   while `GITHUB_HEAD_REF` names the head branch, so the comparison basis
//!   and the compared content come from different trees (`u-sekai #75` in
//!   `gate-honesty.md`).
//! - **`timeout-minutes`**: every job must declare `timeout-minutes`. Jobs
//!   that call a reusable workflow (`uses:`) are exempt: GitHub Actions does
//!   not accept `timeout-minutes` on a reusable-workflow caller job, so the
//!   timeout responsibility lies with the called workflow.
//! - **Duplicate full triggers**: a workflow that triggers on both `push`
//!   and `pull_request` without branch scoping on the `push` trigger runs
//!   the same full job set twice for one change (branch push + its PR).
//!   Branch scoping the `push` trigger (e.g. to the default branch) removes
//!   the duplication.
//!
//! Workflow YAML that cannot be parsed fails closed with a required
//! diagnostic (same contract as AG-CI-001/003).

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use serde_yml::Value;
use std::path::Path;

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
                out.push_diagnostic(AgRuleId::AgCi004, e);
                continue;
            }
            Some(Ok(t)) => t,
        };
        let value = match serde_yml::from_str::<Value>(&text) {
            Ok(v) => v,
            Err(e) => {
                out.push_diagnostic(
                    AgRuleId::AgCi004,
                    format!("{} is not valid YAML: {e}", entry.path),
                );
                continue;
            }
        };
        // Checkout ref honesty: only PR-triggered workflows that reference
        // GITHUB_HEAD_REF can mismatch the checked-out tree.
        if super::workflow::is_pr_triggered(&value) && text.contains("GITHUB_HEAD_REF") {
            for occurrence in unrefed_checkout_occurrences(&value) {
                violations.push(
                    AgViolation::new(
                        AgRuleId::AgCi004,
                        &entry.path,
                        "PR workflow references GITHUB_HEAD_REF but an actions/checkout step has no explicit `ref:`; the comparison basis and the compared content may come from different trees (pin `ref: ${{ github.event.pull_request.head.sha }}`)",
                    )
                    .at_line(nth_line(&text, "actions/checkout", occurrence)),
                );
            }
        }
        // timeout-minutes: every job (run jobs; reusable-workflow caller
        // jobs cannot declare it) must set an execution time limit.
        for job_id in jobs_without_timeout(&value) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgCi004,
                    &entry.path,
                    format!(
                        "job `{job_id}` omits `timeout-minutes`; a run without an execution time limit can hang the gate"
                    ),
                )
                .at_line(super::profile::find_line(&text, &format!("{job_id}:"))),
            );
        }
        // Duplicate full push + pull_request triggers without branch scoping.
        if unscoped_push_and_pr(&value) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgCi004,
                    &entry.path,
                    "workflow triggers on both `push` and `pull_request` without branch scoping, running the same full jobs twice per change; scope the `push` trigger to the default (protected) branch",
                )
                .at_line(super::profile::find_line(&text, "push")),
            );
        }
    }
    violations
}

/// 1-based line of the `n`-th occurrence (0-based) of `needle`, falling back
/// to the first occurrence and then to line 1. The line is the number of
/// newlines before the match plus 1, which is correct for a match at the
/// start of the file and for an indented, prefixed line alike.
fn nth_line(text: &str, needle: &str, n: usize) -> u32 {
    let matches: Vec<usize> = text
        .match_indices(needle)
        .map(|(offset, _)| text[..offset].matches('\n').count() + 1)
        .collect();
    match matches.get(n) {
        Some(&line) => line as u32,
        None => super::profile::find_line(text, needle),
    }
}

/// 0-based `actions/checkout` occurrence indices (in document order) of the
/// steps that lack an explicit non-empty `ref:`. `serde_yml` mappings
/// preserve insertion order and step sequences preserve order, so these
/// indices match the raw-text occurrence order consumed by [`nth_line`].
fn unrefed_checkout_occurrences(value: &Value) -> Vec<usize> {
    let Some(jobs) = job_mappings(value) else {
        return Vec::new();
    };
    let mut occurrences = Vec::new();
    let mut seen = 0usize;
    for job in jobs.values() {
        let Some(steps) = job
            .as_mapping()
            .and_then(|m| super::workflow::find_key(m, "steps"))
            .and_then(Value::as_sequence)
        else {
            continue;
        };
        for step in steps {
            let Some(step) = step.as_mapping() else {
                continue;
            };
            let uses = find_str(step, "uses").unwrap_or("");
            if !uses.starts_with("actions/checkout") {
                continue;
            }
            let has_ref = step.iter().any(|(k, v)| {
                if k.as_str() == "ref" {
                    v.as_str().is_some_and(|s| !s.trim().is_empty())
                } else if k.as_str() == "with" {
                    v.as_mapping()
                        .and_then(|w| super::workflow::find_key(w, "ref"))
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty())
                } else {
                    false
                }
            });
            if !has_ref {
                occurrences.push(seen);
            }
            seen += 1;
        }
    }
    occurrences
}

/// Job IDs of run jobs that omit `timeout-minutes`. Jobs with a top-level
/// `uses:` are reusable-workflow callers and are exempt (GitHub Actions does
/// not accept `timeout-minutes` on caller jobs).
fn jobs_without_timeout(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(jobs) = job_mappings(value) else {
        return out;
    };
    for (id, job) in jobs {
        let Some(job) = job.as_mapping() else {
            continue;
        };
        if find_str(job, "uses").is_some() {
            continue;
        }
        let present = super::workflow::find_key(job, "timeout-minutes").is_some_and(|v| match v {
            Value::String(s) => !s.trim().is_empty(),
            Value::Number(_) => true,
            _ => false,
        });
        if !present {
            out.push(id.to_string());
        }
    }
    out
}

/// Whether the workflow triggers on both `push` and `pull_request` without
/// branch scoping on the `push` trigger.
fn unscoped_push_and_pr(value: &Value) -> bool {
    let Some(on) = super::workflow::top_event(value) else {
        return false;
    };
    match on {
        // `on: [push, pull_request]` — a sequence carries no scoping at all.
        Value::Sequence(items) => {
            items.iter().any(|i| i.as_str() == Some("push"))
                && items.iter().any(|i| i.as_str() == Some("pull_request"))
        }
        Value::Mapping(m) => {
            if super::workflow::find_key(m, "pull_request").is_none() {
                return false;
            }
            let Some(push) = super::workflow::find_key(m, "push") else {
                return false;
            };
            !push.as_mapping().is_some_and(|p| {
                ["branches", "branches-ignore", "tags", "tags-ignore"]
                    .iter()
                    .any(|k| super::workflow::find_key(p, k).is_some())
            })
        }
        _ => false,
    }
}

fn find_str<'a>(map: &'a serde_yml::Mapping, key: &str) -> Option<&'a str> {
    super::workflow::find_key(map, key).and_then(Value::as_str)
}

fn job_mappings(value: &Value) -> Option<&serde_yml::Mapping> {
    value
        .as_mapping()
        .and_then(|m| super::workflow::find_key(m, "jobs"))
        .and_then(Value::as_mapping)
}
