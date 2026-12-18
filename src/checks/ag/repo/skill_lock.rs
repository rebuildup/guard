//! Skill lock and external-skill hygiene checks (AG-SKILL-001,
//! `guard-rules.md` registry table 5, `skill-selection` SKILL.md).
//!
//! Three failure conditions over the Git index:
//!
//! 1. **Malformed `skills-lock.json`**: invalid JSON syntax, or a violation
//!    of the schema the `skills` CLI and the aude-skills reference gate
//!    (`checks/gates/skill-lock.mts`) read — a top-level object with a
//!    `skills` object whose entries each carry a non-empty string
//!    `computedHash`. A present `version` must be a number (the gate
//!    defaults an absent one to 1).
//! 2. **Unrecorded vendoring**: tracked files under the external skill
//!    install locations (`.agents/skills/<name>/`, `.claude/skills/<name>/`)
//!    whose skill is not recorded in `skills-lock.json`. Vendoring is the
//!    explicit offline fallback (`--copy`); every vendored file outside the
//!    lock record is reported.
//! 3. **Missing `.gitignore` alignment**: a skill recorded in
//!    `skills-lock.json` that is neither present in the index nor covered by
//!    `.gitignore` at one of its install locations, so a fresh clone cannot
//!    be restored with `bunx skills install --frozen-lockfile` without
//!    dirtying the worktree.
//!
//! `.gitignore` coverage is evaluated with `git check-ignore` against the
//! repository — the same mechanism the reference gate uses — so nested
//! `.gitignore` files and global excludes are honored. No network access is
//! performed. Unreadable lock content fails closed with a required
//! diagnostic.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

pub const LOCK_PATH: &str = "skills-lock.json";

/// Install locations the `skills` CLI uses for `--gitignore`-installed
/// external skills (`checks/gates/skill-lock.mts`).
pub const INSTALL_LOCATIONS: &[&str] = &[".agents/skills/", ".claude/skills/"];

pub fn check(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    out: &mut super::AuditOutcome,
) -> Vec<AgViolation> {
    let mut violations = Vec::new();

    let lock_text = match read_index_text(snapshot, cwd, LOCK_PATH) {
        None => None,
        Some(Err(e)) => {
            out.push_diagnostic(AgRuleId::AgSkill001, e);
            None
        }
        Some(Ok(text)) => Some(text),
    };
    let recorded = match &lock_text {
        None => BTreeSet::new(),
        Some(text) => parse_lock(text, &mut violations),
    };

    // Tracked files under the install locations, grouped by skill name.
    let mut tracked: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for entry in &snapshot.entries {
        for loc in INSTALL_LOCATIONS {
            let Some(rest) = entry.path.strip_prefix(loc) else {
                continue;
            };
            let Some(name) = rest.split('/').next().filter(|n| !n.is_empty()) else {
                continue;
            };
            tracked.entry(name).or_default().push(entry.path.as_str());
        }
    }

    // Unrecorded vendoring: a tracked file under an install location whose
    // skill has no lock record.
    for (name, paths) in &tracked {
        if recorded.contains(*name) {
            continue;
        }
        for path in paths {
            violations.push(AgViolation::new(
                AgRuleId::AgSkill001,
                *path,
                format!(
                    "external skill `{name}` is vendored (tracked) but not recorded in `{LOCK_PATH}`; record it in the lock or install it with `--gitignore`"
                ),
            ));
        }
    }

    // .gitignore alignment: a recorded skill with no tracked files must be
    // covered by .gitignore at one of its install locations.
    let unplaced: Vec<&str> = recorded
        .iter()
        .map(String::as_str)
        .filter(|name| !tracked.contains_key(name))
        .collect();
    if !unplaced.is_empty() {
        let candidates: Vec<String> = unplaced
            .iter()
            .flat_map(|name| {
                INSTALL_LOCATIONS
                    .iter()
                    .map(move |loc| format!("{loc}{name}/"))
            })
            .collect();
        let ignored = git_ignored(cwd, &candidates);
        for name in unplaced {
            let covered = INSTALL_LOCATIONS
                .iter()
                .any(|loc| ignored.contains(&format!("{loc}{name}/")));
            if !covered {
                let line = lock_text.as_ref().map(|text| {
                    crate::checks::ag::profile::find_line(text, &format!("\"{name}\""))
                });
                let mut v = AgViolation::new(
                    AgRuleId::AgSkill001,
                    LOCK_PATH,
                    format!(
                        "skill `{name}` is recorded in `{LOCK_PATH}` but is neither present in the index nor matched by .gitignore; run `bunx skills install --frozen-lockfile` or add it with `--gitignore`"
                    ),
                );
                if let Some(line) = line {
                    v = v.at_line(line);
                }
                violations.push(v);
            }
        }
    }

    violations
}

/// Validate `skills-lock.json` and return the recorded skill names. Every
/// violation of the required schema produces an AG-SKILL-001 violation.
fn parse_lock(text: &str, violations: &mut Vec<AgViolation>) -> BTreeSet<String> {
    let mut recorded = BTreeSet::new();
    let value = match serde_json::from_str::<Value>(text) {
        Ok(v) => v,
        Err(e) => {
            violations.push(lock_violation(
                Some(e.line() as u32),
                format!("skills-lock.json is not valid JSON: {e}"),
            ));
            return recorded;
        }
    };
    let Some(obj) = value.as_object() else {
        violations.push(lock_violation(
            None,
            "skills-lock.json must be a JSON object",
        ));
        return recorded;
    };
    if let Some(version) = obj.get("version")
        && !version.is_number()
    {
        violations.push(lock_violation(
            Some(crate::checks::ag::profile::find_line(text, "\"version\"")),
            "`version` must be a number",
        ));
    }
    let Some(skills) = obj.get("skills").and_then(Value::as_object) else {
        violations.push(lock_violation(
            Some(crate::checks::ag::profile::find_line(text, "\"skills\"")),
            "skills-lock.json must have a `skills` object mapping skill names to their lock entries",
        ));
        return recorded;
    };
    for (name, entry) in skills {
        let line = crate::checks::ag::profile::find_line(text, &format!("\"{name}\""));
        let Some(entry) = entry.as_object() else {
            violations.push(lock_violation(
                Some(line),
                format!("skill `{name}`: entry must be a JSON object"),
            ));
            continue;
        };
        match entry.get("computedHash") {
            None => violations.push(lock_violation(
                Some(line),
                format!("skill `{name}`: missing `computedHash`"),
            )),
            Some(h) if h.as_str().is_none_or(str::is_empty) => violations.push(lock_violation(
                Some(line),
                format!("skill `{name}`: `computedHash` must be a non-empty string"),
            )),
            Some(_) => {
                recorded.insert(name.clone());
            }
        }
    }
    recorded
}

fn lock_violation(line: Option<u32>, message: impl Into<String>) -> AgViolation {
    let mut v = AgViolation::new(AgRuleId::AgSkill001, LOCK_PATH, message);
    if let Some(line) = line {
        v = v.at_line(line);
    }
    v
}

/// Ask `git check-ignore` which of `paths` are ignored, returning the
/// ignored subset. On any git failure the empty set is returned — the
/// stricter direction for this rule (a missing alignment is reported).
fn git_ignored(cwd: &Path, paths: &[String]) -> BTreeSet<String> {
    if paths.is_empty() {
        return BTreeSet::new();
    }
    let Ok(mut child) = Command::new("git")
        .args(["check-ignore", "-z", "--stdin", "--"])
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return BTreeSet::new();
    };
    {
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            return BTreeSet::new();
        };
        for path in paths {
            let _ = stdin
                .write_all(path.as_bytes())
                .and_then(|()| stdin.write_all(b"\0"));
        }
    }
    match child.wait_with_output() {
        // Exit 0: some paths ignored. Exit 1: none ignored (still a valid
        // answer). Anything else is a git failure.
        Ok(out) if matches!(out.status.code(), Some(0) | Some(1)) => {
            String::from_utf8_lossy(&out.stdout)
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        }
        _ => BTreeSet::new(),
    }
}
