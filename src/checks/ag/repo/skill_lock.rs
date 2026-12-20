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
//! diagnostic. Coverage evidence is restricted to what a fresh clone
//! carries: the staged (index) `.gitignore` files, checked with
//! `git check-ignore --no-index` inside a throwaway repository — unstaged
//! worktree edits, `$GIT_DIR/info/exclude`, and `core.excludesFile` are not
//! evidence.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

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
        // Ask about the lock-relevant file (`<loc><name>/SKILL.md`), the
        // same query the reference gate makes: a contents-only ignore
        // (e.g. `.agents/skills/*/SKILL.md`) does not ignore the directory
        // itself, while a directory ignore always covers the file inside.
        let candidates: Vec<String> = unplaced
            .iter()
            .flat_map(|name| {
                INSTALL_LOCATIONS
                    .iter()
                    .map(move |loc| format!("{loc}{name}/SKILL.md"))
            })
            .collect();
        let ignored = git_ignored(snapshot, cwd, &candidates);
        for name in unplaced {
            let covered = INSTALL_LOCATIONS
                .iter()
                .any(|loc| ignored.contains(&format!("{loc}{name}/SKILL.md")));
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
/// Ask `git check-ignore` which of `paths` are ignored, returning the
/// ignored subset. Evidence is restricted to what a fresh clone carries:
/// the staged (index) `.gitignore` files are materialized into a throwaway
/// repository and checked there with `--no-index`, so unstaged worktree
/// edits, `$GIT_DIR/info/exclude`, and `core.excludesFile` cannot satisfy
/// the alignment. On any failure the empty set is returned — the stricter
/// direction for this rule (a missing alignment is reported).
fn git_ignored(snapshot: &IndexSnapshot, cwd: &Path, paths: &[String]) -> BTreeSet<String> {
    if paths.is_empty() {
        return BTreeSet::new();
    }
    let Some(stage) = stage_staged_gitignores(snapshot, cwd) else {
        return BTreeSet::new();
    };
    let ignored = check_ignore_in(&stage, paths);
    let _ = std::fs::remove_dir_all(&stage);
    ignored
}

/// Materialize every staged `.gitignore` (root and nested) into a fresh
/// throwaway repository — the ignore configuration a fresh clone receives.
/// Any staged ignore whose content cannot be read discards the whole
/// evidence set (`None`): coverage cannot be proven while a staged rule
/// that could re-include it is unreadable, so the alignment fails closed.
/// Returns the scratch directory; the caller removes it.
fn stage_staged_gitignores(snapshot: &IndexSnapshot, cwd: &Path) -> Option<std::path::PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("guard-check-ignore-{}-{nanos}", std::process::id()));
    if std::fs::create_dir_all(&dir).is_err() {
        return None;
    }
    // `core.excludesFile` must not contribute rules a fresh clone would
    // not have; point it at an empty file inside the throwaway repo.
    let empty_excludes = dir.join("empty-excludes");
    if std::fs::write(&empty_excludes, b"").is_err() {
        let _ = std::fs::remove_dir_all(&dir);
        return None;
    }
    let mut staged = 0usize;
    for entry in &snapshot.entries {
        if !entry.path.ends_with(".gitignore") || entry.is_symlink() || entry.is_gitlink() {
            continue;
        }
        let Some(Ok(text)) = read_index_text(snapshot, cwd, &entry.path) else {
            // A staged ignore whose content cannot be read (unreadable
            // blob, non-UTF-8) cannot be trusted as evidence: keeping the
            // other ignores would let them argue coverage Git would deny
            // (the unreadable file may re-include exactly what they
            // cover). Discard the whole evidence set; no evidence means
            // the alignment is reported.
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        };
        let target = dir.join(&entry.path);
        let Some(parent) = target.parent() else {
            continue;
        };
        if std::fs::create_dir_all(parent).is_err() || std::fs::write(&target, text).is_err() {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        staged += 1;
    }
    // `check-ignore` refuses to run outside a repository, even with
    // `--no-index`; the throwaway repo itself carries no rules. With no
    // staged `.gitignore` at all there is no alignment evidence.
    let ok = isolated_git()
        .args(["init", "-q"])
        .current_dir(&dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok || staged == 0 {
        let _ = std::fs::remove_dir_all(&dir);
        return None;
    }
    Some(dir)
}

/// A `git` command that must operate on the throwaway repository only.
/// Inherited repo-selection variables would redirect it back to the
/// audited repository — guard itself runs with `GIT_DIR` set when invoked
/// as a pre-commit hook — so `git init` would re-initialize that
/// repository and `check-ignore` would adopt its `.git/info/exclude` as
/// evidence; `current_dir` alone does not override them.
fn isolated_git() -> Command {
    let mut cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_COMMON_DIR",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

/// Run `git check-ignore` inside `dir`, reading stdout concurrently with
/// writing stdin (see the module-level note on the pipe deadlock). A stdin
/// write failure reaps the child and fails closed.
fn check_ignore_in(dir: &Path, paths: &[String]) -> BTreeSet<String> {
    let Ok(mut child) = isolated_git()
        .args([
            "-c",
            // A fresh clone does not carry the developer's global excludes.
            &format!("core.excludesFile={}", dir.join("empty-excludes").display()),
            "check-ignore",
            "--no-index",
            "-z",
            "--stdin",
            "--",
        ])
        // Inherited GIT_CONFIG_* pairs could otherwise re-inject a global
        // excludesFile; count 0 disables them (the `-c` above still applies).
        .env("GIT_CONFIG_COUNT", "0")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return BTreeSet::new();
    };
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return BTreeSet::new();
    };
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(out) = stdout.as_mut() {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let mut write_failed = false;
    for path in paths {
        if stdin
            .write_all(path.as_bytes())
            .and_then(|()| stdin.write_all(b"\0"))
            .is_err()
        {
            write_failed = true;
            break;
        }
    }
    drop(stdin); // git sees EOF and can exit
    if write_failed {
        let _ = child.kill();
    }
    let output = reader.join().unwrap_or_default();
    let status = child.wait();
    // Exit 0: some paths ignored. Exit 1: none ignored (still a valid
    // answer). Anything else (or a failed write) is a failure: fail closed.
    if write_failed || !matches!(status.ok().and_then(|s| s.code()), Some(0) | Some(1)) {
        return BTreeSet::new();
    }
    String::from_utf8_lossy(&output)
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}
