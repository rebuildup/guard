//! Repository declaration contract (AG-CI-002, `guard-rules.md`).
//!
//! Each repository declares **what to run per lane** in a root-level
//! `quality-profile.yaml` (`aude-skills` confirmed schema,
//! `verification-stage-placement.md`). The mandatory lanes `fast` and
//! `integration` must be declared, and every referenced task/script must
//! exist in the repository (`mise.toml` tasks, `package.json` scripts, or a
//! tracked script file). Waivers are not allowed for this rule.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use serde_yml::Value;
use std::path::Path;

pub const PROFILE_PATH: &str = "quality-profile.yaml";

/// Locate and read `quality-profile.yaml` from the index.
///
/// - `Ok((path, Some(text)))`: the file exists and is valid UTF-8.
/// - `Ok((path, None))`: the file is absent.
/// - `Err(message)`: the file exists but cannot be read (unreadable waiver
///   and declaration config fails closed).
pub fn load_profile(
    snapshot: &IndexSnapshot,
    cwd: &Path,
) -> Result<(String, Option<String>), String> {
    match read_index_text(snapshot, cwd, PROFILE_PATH) {
        None => Ok((PROFILE_PATH.to_string(), None)),
        Some(Ok(text)) => Ok((PROFILE_PATH.to_string(), Some(text))),
        Some(Err(e)) => Err(e.to_string()),
    }
}

/// Validate the lane declarations of a readable profile.
pub fn check_lanes(
    path: &str,
    text: &str,
    snapshot: &IndexSnapshot,
    cwd: &Path,
) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    let value = match serde_yml::from_str::<Value>(text) {
        Ok(v) => v,
        Err(e) => {
            violations.push(AgViolation::new(
                AgRuleId::AgCi002,
                path,
                format!("quality-profile.yaml is not valid YAML: {e}"),
            ));
            return violations;
        }
    };
    let lanes = top_field(&value, "lanes").and_then(Value::as_mapping);
    let lanes = match lanes {
        Some(l) => l,
        None => {
            violations.push(AgViolation::new(
                AgRuleId::AgCi002,
                path,
                "quality-profile.yaml declares no `lanes` mapping; the mandatory lanes `fast` and `integration` are missing",
            ));
            return violations;
        }
    };
    for lane in ["fast", "integration"] {
        let entry = lanes
            .iter()
            .find(|(k, _)| k.as_str() == lane)
            .map(|(_, v)| v);
        match entry {
            None => violations.push(
                AgViolation::new(
                    AgRuleId::AgCi002,
                    path,
                    format!("mandatory lane `{lane}` is not declared"),
                )
                .at_line(find_line(text, &format!("{lane}:"))),
            ),
            Some(Value::String(command)) if !command.trim().is_empty() => {
                let line = find_line(text, &format!("{lane}:"));
                violations.extend(check_lane_command(path, lane, line, command, snapshot, cwd));
            }
            Some(_) => violations.push(
                AgViolation::new(
                    AgRuleId::AgCi002,
                    path,
                    format!("lane `{lane}` does not declare a command string"),
                )
                .at_line(find_line(text, &format!("{lane}:"))),
            ),
        }
    }
    violations
}

/// Resolve a lane command against the repository declaration files:
/// `mise run <task>` needs a `mise.toml` task, `bun|npm|pnpm|yarn run <s>`
/// needs a `package.json` script, and any path-like token (e.g.
/// `scripts/foo.sh`) must be tracked in the index.
fn check_lane_command(
    path: &str,
    lane: &str,
    lane_line: u32,
    command: &str,
    snapshot: &IndexSnapshot,
    cwd: &Path,
) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    let fail =
        |message: String| AgViolation::new(AgRuleId::AgCi002, path, message).at_line(lane_line);
    let tokens: Vec<&str> = command.split_whitespace().collect();
    if tokens.first().copied() == Some("mise") && tokens.get(1).copied() == Some("run") {
        let Some(task) = tokens
            .get(2)
            .map(|t| t.trim_matches('"').trim_matches('\''))
        else {
            return vec![fail(format!(
                "lane `{lane}` declares `mise run` without a task name"
            ))];
        };
        let mise = read_index_text(snapshot, cwd, "mise.toml");
        let tasks = mise
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .map(|t| mise_toml_tasks(t));
        match tasks {
            None => violations.push(fail(format!(
                "lane `{lane}` runs mise task `{task}` but mise.toml is not tracked"
            ))),
            Some(tasks) if !tasks.iter().any(|t| t == task) => violations.push(fail(format!(
                "lane `{lane}` runs mise task `{task}`, which mise.toml does not define"
            ))),
            _ => {}
        }
    } else if matches!(
        tokens.first().copied(),
        Some("bun") | Some("npm") | Some("pnpm") | Some("yarn")
    ) {
        let script = match tokens
            .iter()
            .position(|t| *t == "run")
            .and_then(|i| tokens.get(i + 1))
        {
            Some(s) => s.trim_matches('"').trim_matches('\''),
            None => {
                return vec![fail(format!(
                    "lane `{lane}` declares a package-manager run without a script name"
                ))];
            }
        };
        let package = read_index_text(snapshot, cwd, "package.json");
        let has_script = package
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .and_then(|text| {
                serde_json::from_str::<Value>(text)
                    .ok()?
                    .get("scripts")?
                    .get(script)
                    .cloned()
            });
        if has_script.is_none() {
            violations.push(fail(format!(
                "lane `{lane}` runs `{script}`, which no tracked package.json script defines"
            )));
        }
    }
    // Path-like tokens (e.g. `scripts/check.sh`) must be tracked files.
    for token in &tokens {
        let token = token.trim_matches(|c| c == '"' || c == '\'');
        if !looks_like_path(token) {
            continue;
        }
        let rel = token.strip_prefix("./").unwrap_or(token);
        if !snapshot.entries.iter().any(|e| e.path == rel) {
            violations.push(fail(format!(
                "lane `{lane}` references `{rel}`, which is not tracked in the index"
            )));
        }
    }
    violations
}

fn looks_like_path(token: &str) -> bool {
    token.contains('/') && token.contains('.') && !token.ends_with('/') && !token.starts_with('$')
}

/// Task names defined in a `mise.toml` document: `[tasks."name"]` /
/// `[tasks.name]` table headers and top-level `name = "cmd"` assignments.
pub(crate) fn mise_toml_tasks(text: &str) -> Vec<String> {
    let mut tasks = Vec::new();
    let mut in_root = true;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_root = false;
            if let Some(inner) = line
                .strip_prefix("[tasks.")
                .and_then(|s| s.strip_suffix(']'))
            {
                let name = inner.trim().trim_matches('"').trim_matches('\'');
                if !name.is_empty() {
                    tasks.push(name.to_string());
                }
            }
            continue;
        }
        if in_root && let Some((name, _)) = line.split_once('=') {
            let name = name.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_alphanumeric() || ":._-".contains(c))
            {
                tasks.push(name.to_string());
            }
        }
    }
    tasks
}

fn top_field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value
        .as_mapping()?
        .iter()
        .find_map(|(k, v)| if k.as_str() == name { Some(v) } else { None })
}

/// Best-effort 1-based line of the first line containing `needle`.
pub(crate) fn find_line(text: &str, needle: &str) -> u32 {
    text.lines()
        .enumerate()
        .find(|(_, l)| l.contains(needle))
        .map(|(i, _)| (i + 1) as u32)
        .unwrap_or(1)
}
