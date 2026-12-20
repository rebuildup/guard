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
        Some(Err(e)) => Err(e),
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
    // AG-CI-002: every declared lane's referenced task/script must exist,
    // and the mandatory lanes must be declared.
    for (key, entry) in lanes.iter() {
        let lane = key.as_str();
        let line = find_line(text, &format!("{lane}:"));
        match entry {
            Value::String(command) if !command.trim().is_empty() => {
                violations.extend(check_lane_command(path, lane, line, command, snapshot, cwd));
            }
            _ => violations.push(
                AgViolation::new(
                    AgRuleId::AgCi002,
                    path,
                    format!("lane `{lane}` does not declare a command string"),
                )
                .at_line(line),
            ),
        }
    }
    for lane in ["fast", "integration"] {
        if !lanes.iter().any(|(k, _)| k.as_str() == lane) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgCi002,
                    path,
                    format!("mandatory lane `{lane}` is not declared"),
                )
                .at_line(find_line(text, &format!("{lane}:"))),
            );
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
/// `[tasks.name]` table headers and short-form `name = "cmd"` assignments
/// inside the `[tasks]` table. Bare root-level keys are mise settings
/// (`min_version`, ...), not tasks, and are not registered.
pub(crate) fn mise_toml_tasks(text: &str) -> Vec<String> {
    /// Which table the current line belongs to.
    enum Section {
        Root,
        Tasks,
        Other,
    }
    let mut tasks = Vec::new();
    let mut section = Section::Root;
    // Open multi-line string delimiter (`"""` / `'''`), if any: content
    // inside a multi-line string is string payload, never a table header
    // or task assignment.
    let mut in_string: Option<&'static str> = None;
    for raw in text.lines() {
        for line in code_segments(raw, &mut in_string) {
            let line = line.trim();
            if line.starts_with('[') {
                section = Section::Other;
                if line == "[tasks]" {
                    section = Section::Tasks;
                } else if let Some(inner) = line
                    .strip_prefix("[tasks.")
                    .and_then(|s| s.strip_suffix(']'))
                {
                    // `[tasks.fast]` — and sub-tables such as
                    // `[tasks.fast.env]` imply the parent task exists.
                    if let Some(name) = task_header_name(inner) {
                        tasks.push(name);
                    }
                }
                continue;
            }
            if matches!(section, Section::Tasks)
                && let Some((name, _)) = line.split_once('=')
            {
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
    }
    tasks
}

/// Task name from a `[tasks.<inner>]` header body: a quoted single segment
/// or the first dot-separated segment of an unquoted one (sub-tables of a
/// task imply the task itself).
fn task_header_name(inner: &str) -> Option<String> {
    let inner = inner.trim();
    let name = if let Some(rest) = inner.strip_prefix('"') {
        rest.split('"').next()?
    } else if let Some(rest) = inner.strip_prefix('\'') {
        rest.split('\'').next()?
    } else {
        inner.split('.').next().unwrap_or(inner)
    };
    let name = name.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Split one raw TOML line into code segments outside multi-line strings.
/// `open` carries the active multi-line string delimiter across lines:
/// `None` outside a string, `Some(delim)` inside one opened by `delim`.
/// Segments are the code before, between, and after string payload, so
/// `fast = """cmd"""` on one line still yields `fast = ` as code, and a
/// line that is pure string payload (e.g. inside a `"""` block) yields no
/// segments at all.
fn code_segments<'a>(raw: &'a str, open: &mut Option<&'static str>) -> Vec<&'a str> {
    let mut segments = Vec::new();
    let mut rest = raw;
    loop {
        if let Some(delim) = *open {
            match rest.find(delim) {
                Some(i) => {
                    rest = &rest[i + delim.len()..];
                    *open = None;
                }
                None => return segments,
            }
        } else {
            let first = match (rest.find("\"\"\""), rest.find("'''")) {
                (None, Some(b)) => Some(("'''", b)),
                (Some(a), None) => Some(("\"\"\"", a)),
                (Some(a), Some(b)) if a <= b => Some(("\"\"\"", a)),
                (Some(_), Some(b)) => Some(("'''", b)),
                (None, None) => None,
            };
            match first {
                None => {
                    segments.push(rest);
                    return segments;
                }
                Some((delim, i)) => {
                    segments.push(&rest[..i]);
                    rest = &rest[i + delim.len()..];
                    *open = Some(delim);
                }
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiline_string_content_is_not_a_task() {
        let toml = concat!(
            "[tasks]\n",
            "fast = \"\"\"\n",
            "echo ok\n",
            "missing = echo not_a_task\n",
            "\"\"\"\n",
            "integration = \"cargo test\"\n",
        );
        let tasks = mise_toml_tasks(toml);
        assert!(tasks.contains(&"fast".to_string()), "{tasks:?}");
        assert!(tasks.contains(&"integration".to_string()), "{tasks:?}");
        assert!(!tasks.contains(&"missing".to_string()), "{tasks:?}");
    }

    #[test]
    fn single_line_and_table_form_tasks_still_parse() {
        let toml = concat!(
            "[tasks]\n",
            "fast = \"\"\"echo ok\"\"\"\n",
            "[tasks.\"worktree:setup\"]\n",
            "run = \"git status\"\n",
        );
        let tasks = mise_toml_tasks(toml);
        assert!(tasks.contains(&"fast".to_string()), "{tasks:?}");
        assert!(tasks.contains(&"worktree:setup".to_string()), "{tasks:?}");
    }
}
