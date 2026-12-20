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
        if runs_integration(&value) && !uses_router(&value) && !has_diff_scope(&text, &value) {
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

/// Whether the workflow's actual execution sites (`run:` command strings
/// and `uses:` references) run an integration / E2E equivalent. Names,
/// descriptions, and comments are not execution and do not satisfy
/// AG-CI-001's unconditional-run condition. Values reachable from those
/// sites through `${{ matrix.* }}` / `${{ env.* }}` / `$VAR` indirection
/// count as execution; unreferenced matrix / env values do not.
fn runs_integration(value: &Value) -> bool {
    let Some(jobs) = value
        .as_mapping()
        .and_then(|m| find_key(m, "jobs"))
        .and_then(Value::as_mapping)
    else {
        return false;
    };
    let workflow_env = value
        .as_mapping()
        .and_then(|m| find_key(m, "env"))
        .map(config_value_pairs)
        .unwrap_or_default();
    jobs.values().any(|job| {
        let mut defined = workflow_env.clone();
        if let Some(job_map) = job.as_mapping() {
            if let Some(env) = find_key(job_map, "env") {
                defined.extend(config_value_pairs(env));
            }
            if let Some(matrix) = find_key(job_map, "strategy")
                .and_then(|s| s.as_mapping())
                .and_then(|s| find_key(s, "matrix"))
            {
                defined.extend(config_value_pairs(matrix));
            }
        }
        let mut executed = Vec::new();
        collect_execution_strings(job, &mut executed);
        executed.iter().any(|s| {
            matches_markers(s)
                || referenced_keys(s)
                    .into_iter()
                    .any(|key| defined.iter().any(|(k, v)| k == &key && matches_markers(v)))
        })
    })
}

/// Marker match on arbitrary text, shared with the direct execution-string
/// scan.
fn matches_markers(s: &str) -> bool {
    let lower = s.to_lowercase();
    INTEGRATION_MARKERS
        .iter()
        .any(|m| lower.contains(&m.to_lowercase()))
}

/// Flatten a matrix / env mapping into `(key, string value)` pairs,
/// recursing through sequences (matrix value arrays, `include:` entries)
/// and nested mappings so
/// `matrix: {include: [{task: validate:integration}]}` yields
/// `("task", "validate:integration")`.
fn config_value_pairs(value: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    collect_pairs(value, None, &mut out);
    out
}

fn collect_pairs(value: &Value, key: Option<&str>, out: &mut Vec<(String, String)>) {
    match value {
        Value::Mapping(m) => {
            for (k, v) in m {
                collect_pairs(v, Some(k.as_str()), out);
            }
        }
        Value::Sequence(items) => {
            for item in items {
                collect_pairs(item, key, out);
            }
        }
        Value::String(s) => {
            if let Some(key) = key {
                out.push((key.to_string(), s.clone()));
            }
        }
        _ => {}
    }
}

/// Keys an execution string references that could carry a task value:
/// `${{ matrix.k }}` / `${{ env.K }}` expressions and shell-style `$K` /
/// `${K}` expansions. Keys with no matching matrix/env value have no
/// effect, so undefined variables (e.g. `$GITHUB_REF`) are never treated
/// as execution evidence.
fn referenced_keys(s: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find("${{") {
        let after = &rest[start + 3..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let expr = after[..end].trim();
        if let Some(key) = expr
            .strip_prefix("matrix.")
            .or_else(|| expr.strip_prefix("env."))
        {
            keys.push(key.trim().to_string());
        }
        rest = &after[end + 2..];
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if bytes.get(i + 1) == Some(&b'{') {
                if let Some(end) = s[i + 2..].find('}') {
                    keys.push(s[i + 2..i + 2 + end].to_string());
                    i += 2 + end + 1;
                    continue;
                }
            } else if bytes
                .get(i + 1)
                .is_some_and(|b| *b == b'_' || b.is_ascii_alphabetic())
            {
                let mut j = i + 2;
                while j < bytes.len() && (bytes[j] == b'_' || bytes[j].is_ascii_alphanumeric()) {
                    j += 1;
                }
                keys.push(s[i + 1..j].to_string());
                i = j;
                continue;
            }
        }
        i += 1;
    }
    keys
}

/// Collect string values under the execution keys `run` / `uses` by walking
/// the parsed workflow document (the only execution keys in the GitHub
/// Actions schema).
fn collect_execution_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Mapping(m) => {
            for (k, v) in m {
                if matches!(k.as_str(), "run" | "uses")
                    && let Some(s) = v.as_str()
                {
                    out.push(s.to_string());
                    continue;
                }
                collect_execution_strings(v, out);
            }
        }
        Value::Sequence(items) => {
            for item in items {
                collect_execution_strings(item, out);
            }
        }
        _ => {}
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Value {
        serde_yml::from_str::<Value>(yaml).unwrap()
    }

    #[test]
    fn matrix_indirection_runs_integration() {
        let value = parse(concat!(
            "concurrency:\n  group: ci\n  cancel-in-progress: true\n",
            "jobs:\n  test:\n    strategy:\n      matrix:\n",
            "        task: [validate:integration]\n",
            "    steps:\n      - run: mise run ${{ matrix.task }}\n",
        ));
        assert!(runs_integration(&value));
    }

    #[test]
    fn env_indirection_runs_integration() {
        let value = parse(concat!(
            "jobs:\n  test:\n    env:\n      TASK: validate:integration\n",
            "    steps:\n      - run: mise run $TASK\n",
        ));
        assert!(runs_integration(&value));
    }

    #[test]
    fn workflow_level_env_indirection_runs_integration() {
        let value = parse(concat!(
            "env:\n  TASK: validate:integration\n",
            "jobs:\n  test:\n    steps:\n      - run: mise run ${TASK}\n",
        ));
        assert!(runs_integration(&value));
    }

    #[test]
    fn unreferenced_matrix_value_is_not_execution() {
        let value = parse(concat!(
            "jobs:\n  test:\n    strategy:\n      matrix:\n",
            "        task: [validate:integration]\n",
            "    steps:\n      - run: mise run validate:fast\n",
        ));
        assert!(!runs_integration(&value));
    }

    #[test]
    fn undefined_variable_is_not_execution() {
        let value = parse("jobs:\n  test:\n    steps:\n      - run: mise run $OTHER\n");
        assert!(!runs_integration(&value));
    }

    #[test]
    fn direct_run_marker_still_detected() {
        let value =
            parse("jobs:\n  test:\n    steps:\n      - run: mise run validate:integration\n");
        assert!(runs_integration(&value));
    }
}
