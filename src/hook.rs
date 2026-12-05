//! Global pre-commit hook installation (`guard setup` / `guard setup --uninstall`).
//!
//! Guard installs a single shim into the user-level hooks directory and points
//! the *global* `core.hooksPath` at it. Git gives repo-local `core.hooksPath`
//! precedence, so repositories that manage their own hooks (Husky etc.) simply
//! bypass guard — `guard doctor` reports that as "not applied" rather than
//! fighting the local configuration.
//!
//! The shim chains the repository's default-location hook
//! (`<common-git-dir>/hooks/pre-commit`) before running `guard check`, so an
//! existing local hook keeps working and its failure still fails the commit.
//! `git commit --no-verify`, repo-local overrides, and plumbing/API commits
//! cannot be blocked by any client hook; the same `guard check` runs in CI.
//!
//! Setup never overwrites a foreign global `core.hooksPath`: an occupied value
//! is a conflict reported by `guard doctor`, not something to silently replace.

use crate::config;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Hook file name installed into the hooks directory.
pub const HOOK_NAME: &str = "pre-commit";

/// Marker comment inside the generated shim, used to recognize our file.
pub const MARKER: &str = "guard global pre-commit hook";

/// POSIX sh shim executed by Git for every commit in repos without a
/// repo-local `core.hooksPath` override.
pub fn hook_script() -> &'static str {
    r#"#!/bin/sh
# guard global pre-commit hook (installed by `guard setup`).
# Chains the repository's default-location hook, then checks the index.

GUARD_BIN="${GUARD_BIN:-guard}"
command -v "$GUARD_BIN" >/dev/null 2>&1 || {
    echo "guard: hook is installed but '$GUARD_BIN' is not on PATH." >&2
    echo "guard: fix PATH, run 'guard doctor', or remove it with 'guard setup --uninstall'." >&2
    exit 1
}

# The repository's own hook at the default location is shadowed by the global
# core.hooksPath; run it first so existing hook behavior is preserved. Skip it
# if it resolves to this very file (defensive: never recurse).
common_dir="$(git rev-parse --git-common-dir 2>/dev/null)" || common_dir=""
local_status=0
if [ -n "$common_dir" ] && [ -x "$common_dir/hooks/pre-commit" ] && ! [ "$common_dir/hooks/pre-commit" -ef "$0" ]; then
    "$common_dir/hooks/pre-commit" "$@" || local_status=$?
fi

guard_status=0
"$GUARD_BIN" check || guard_status=$?

if [ "$local_status" -ne 0 ]; then
    exit "$local_status"
fi
exit "$guard_status"
"#
}

/// Path of the installed hook file, when the config dir is known.
pub fn hook_file() -> Option<PathBuf> {
    config::hooks_dir().map(|d| d.join(HOOK_NAME))
}

/// Run `git config` and return stdout; `Ok(None)` when the key is unset.
fn git_config_get(key: &str, global: bool) -> Result<Option<String>, String> {
    let mut cmd = Command::new("git");
    cmd.args(["config"]);
    if global {
        cmd.arg("--global");
    }
    cmd.args(["--get", key]);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run git config: {e}"))?;
    if out.status.success() {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Ok(if v.is_empty() { None } else { Some(v) });
    }
    if out.status.code() == Some(1) {
        return Ok(None);
    }
    Err(format!(
        "git config --get {key} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// Effective (repo-aware) `core.hooksPath`, or `None` when unset.
pub fn effective_hooks_path() -> Result<Option<String>, String> {
    git_config_get("core.hooksPath", false)
}

/// Global `core.hooksPath`, or `None` when unset.
pub fn global_hooks_path() -> Result<Option<String>, String> {
    git_config_get("core.hooksPath", true)
}

fn git_config_set(key: &str, value: &Path, global: bool) -> Result<(), String> {
    let mut cmd = Command::new("git");
    cmd.args(["config"]);
    if global {
        cmd.arg("--global");
    }
    cmd.args([key, &value.to_string_lossy()]);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run git config: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "git config {key} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn git_config_unset(key: &str, global: bool) -> Result<(), String> {
    let mut cmd = Command::new("git");
    cmd.args(["config"]);
    if global {
        cmd.arg("--global");
    }
    cmd.args(["--unset", key]);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run git config: {e}"))?;
    if out.status.success() || out.status.code() == Some(5) {
        // 5 = "you try to unset an option which does not exist"
        return Ok(());
    }
    Err(format!(
        "git config --unset {key} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// Canonicalized hooks directory, creating it when needed.
fn ensure_hooks_dir() -> Result<PathBuf, String> {
    let dir = config::hooks_dir().ok_or_else(|| {
        "no guard config directory found (set GUARD_CONFIG_DIR or HOME)".to_string()
    })?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    std::fs::canonicalize(&dir).map_err(|e| format!("cannot resolve {}: {e}", dir.display()))
}

/// True when `path` refers to the same directory as the guard hooks dir.
pub fn is_our_hooks_path(value: &str) -> bool {
    let ours = config::hooks_dir().and_then(|d| std::fs::canonicalize(&d).ok());
    let theirs = std::fs::canonicalize(Path::new(value)).ok();
    match (ours, theirs) {
        (Some(a), Some(b)) => a == b,
        _ => {
            // Fall back to string comparison when canonicalization fails.
            value.trim_end_matches(['/', '\\'])
                == config::hooks_dir()
                    .map(|d| {
                        d.to_string_lossy()
                            .trim_end_matches(['/', '\\'])
                            .to_string()
                    })
                    .unwrap_or_default()
        }
    }
}

/// Install the global hook. Idempotent; refuses to replace a foreign
/// `core.hooksPath`. Returns human-readable action lines.
pub fn setup() -> Result<Vec<String>, String> {
    let hooks_dir = ensure_hooks_dir()?;

    if let Some(existing) = global_hooks_path()?
        && !is_our_hooks_path(&existing)
    {
        return Err(format!(
            "global core.hooksPath is already set to `{existing}`; \
             guard will not replace it. Reconcile manually or unset it first."
        ));
    }

    let mut actions = Vec::new();
    let hook = hooks_dir.join(HOOK_NAME);
    std::fs::write(&hook, hook_script())
        .map_err(|e| format!("cannot write {}: {e}", hook.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("cannot mark {} executable: {e}", hook.display()))?;
    }
    actions.push(format!("installed hook {}", hook.display()));

    // Ensure the default layout exists so first-run `guard check` has roots.
    if let Some(dir) = config::config_dir() {
        std::fs::create_dir_all(dir.join(config::RULES_DIR))
            .map_err(|e| format!("cannot create rules dir: {e}"))?;
        let cfg = dir.join(config::CONFIG_FILE);
        if !cfg.exists() {
            std::fs::write(&cfg, "{\n  \"rules\": []\n}\n")
                .map_err(|e| format!("cannot write {}: {e}", cfg.display()))?;
            actions.push(format!("created {}", cfg.display()));
        }
    }

    match global_hooks_path()? {
        Some(v) if is_our_hooks_path(&v) => {
            actions.push("global core.hooksPath already points at guard".to_string());
        }
        _ => {
            git_config_set("core.hooksPath", &hooks_dir, true)?;
            actions.push(format!(
                "set global core.hooksPath = {}",
                hooks_dir.display()
            ));
        }
    }
    Ok(actions)
}

/// Remove the global hook. Only ever unsets `core.hooksPath` when it still
/// points at the guard hooks dir; a foreign value is left untouched and
/// reported. Returns human-readable action lines.
pub fn uninstall() -> Result<Vec<String>, String> {
    let mut actions = Vec::new();
    match global_hooks_path()? {
        Some(v) if is_our_hooks_path(&v) => {
            git_config_unset("core.hooksPath", true)?;
            actions.push("unset global core.hooksPath".to_string());
        }
        Some(v) => actions.push(format!(
            "left global core.hooksPath = `{v}` untouched (not guard's)"
        )),
        None => actions.push("global core.hooksPath was not set".to_string()),
    }
    if let Some(hook) = hook_file() {
        if hook.exists() {
            std::fs::remove_file(&hook)
                .map_err(|e| format!("cannot remove {}: {e}", hook.display()))?;
            actions.push(format!("removed {}", hook.display()));
        }
        if let Some(dir) = hook.parent()
            && std::fs::read_dir(dir)
                .map(|mut d| d.next().is_none())
                .unwrap_or(false)
        {
            let _ = std::fs::remove_dir(dir);
        }
    }
    Ok(actions)
}
