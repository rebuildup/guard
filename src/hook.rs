//! Global hook installation (`guard setup` / `guard setup --uninstall`).
//!
//! Guard installs shim scripts into the user-level hooks directory — one per
//! Git hook name — and points the *global* `core.hooksPath` at it. Git gives
//! repo-local `core.hooksPath` precedence, so repositories that manage their
//! own hooks (Husky etc.) simply bypass guard — `guard doctor` reports that
//! as "not applied" rather than fighting the local configuration.
//!
//! Because `core.hooksPath` replaces hook lookup for *every* hook name, not
//! just `pre-commit`, the shim set covers the full client-side hook list.
//! Each shim chains the repository's default-location hook
//! (`<common-git-dir>/hooks/<name>`) with its original arguments, stdin, cwd,
//! and exit status preserved, so an existing local hook keeps working for
//! every hook type. Only `pre-commit` additionally runs `guard check`.
//! `git commit --no-verify`, repo-local overrides, and plumbing/API commits
//! cannot be blocked by any client hook; the same `guard check` runs in CI.
//!
//! Setup never overwrites a foreign global `core.hooksPath`: an occupied value
//! is a conflict reported by `guard doctor`, not something to silently replace.

use crate::config;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Hook names Git may invoke in a worktree or local bare repository. Server
/// side hooks are included because a globally-set `core.hooksPath` also
/// shadows them in local bare repositories.
pub const HOOK_NAMES: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
    "reference-transaction",
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
    "push-to-checkout",
];

/// The only hook that runs `guard check`; all others only chain.
pub const ENFORCING_HOOK: &str = "pre-commit";

/// Marker comment inside the generated shim, used to recognize our file.
pub const MARKER: &str = "guard global hook shim";

/// POSIX sh shim executed by Git for every hook event in repos without a
/// repo-local `core.hooksPath` override. The hook name is derived from the
/// invoked file name so one script body serves every hook.
pub fn hook_script() -> &'static str {
    r#"#!/bin/sh
# guard global hook shim (installed by `guard setup`).
# Chains the repository's default-location hook, preserving its arguments,
# stdin, working directory, and exit status. Only pre-commit runs `guard check`.

# Pure shell expansion: must not depend on external tools being on PATH.
# Git for Windows may pass $0 with backslash separators, so strip both.
hook_name="${0##*/}"
hook_name="${hook_name##*\\}"

# The repository's own hook at the default location is shadowed by the global
# core.hooksPath; run it first so existing hook behavior is preserved. Skip it
# if it resolves to this very file (defensive: never recurse).
common_dir="$(git rev-parse --git-common-dir 2>/dev/null)" || common_dir=""
local_hook=""
if [ -n "$common_dir" ]; then
    local_hook="$common_dir/hooks/$hook_name"
fi
local_status=0
if [ -n "$local_hook" ] && [ -x "$local_hook" ] && ! [ "$local_hook" -ef "$0" ]; then
    "$local_hook" "$@" || local_status=$?
fi

guard_status=0
if [ "$hook_name" = "pre-commit" ]; then
    GUARD_BIN="${GUARD_BIN:-guard}"
    command -v "$GUARD_BIN" >/dev/null 2>&1 || {
        echo "guard: hook is installed but '$GUARD_BIN' is not on PATH." >&2
        echo "guard: fix PATH, run 'guard doctor', or remove it with 'guard setup --uninstall'." >&2
        exit 1
    }
    GUARD_INVOCATION_SOURCE=pre-commit-hook "$GUARD_BIN" check || guard_status=$?
fi

if [ "$local_status" -ne 0 ]; then
    exit "$local_status"
fi
exit "$guard_status"
"#
}

/// Paths of the installed hook files, when the config dir is known.
pub fn hook_files() -> Vec<PathBuf> {
    match config::hooks_dir() {
        Some(dir) => HOOK_NAMES.iter().map(|n| dir.join(n)).collect(),
        None => Vec::new(),
    }
}

/// Path of the enforcing (pre-commit) hook file.
pub fn hook_file() -> Option<PathBuf> {
    config::hooks_dir().map(|d| d.join(ENFORCING_HOOK))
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
    // Git for Windows cannot spawn hooks via Rust's canonicalized verbatim
    // paths (\\\\?\\C:\\...). Persist a normal Git-compatible path instead.
    let path = value.to_string_lossy();
    #[cfg(windows)]
    let path = {
        let path = path.as_ref();
        if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
            format!("//{}", unc.replace('\\', "/"))
        } else {
            path.strip_prefix(r"\\?\")
                .unwrap_or(path)
                .replace('\\', "/")
        }
    };
    cmd.args([key, path.as_ref()]);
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
    for name in HOOK_NAMES {
        let hook = hooks_dir.join(name);
        std::fs::write(&hook, hook_script())
            .map_err(|e| format!("cannot write {}: {e}", hook.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("cannot mark {} executable: {e}", hook.display()))?;
        }
    }
    actions.push(format!(
        "installed {} hook shim(s) in {}",
        HOOK_NAMES.len(),
        hooks_dir.display()
    ));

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
    for hook in hook_files() {
        if !hook.exists() {
            continue;
        }
        // Only remove files that are actually guard shims; a foreign file
        // that happens to share a hook name is left untouched.
        let is_ours = std::fs::read_to_string(&hook)
            .map(|t| t.contains(MARKER))
            .unwrap_or(false);
        if is_ours {
            std::fs::remove_file(&hook)
                .map_err(|e| format!("cannot remove {}: {e}", hook.display()))?;
            actions.push(format!("removed {}", hook.display()));
        } else {
            actions.push(format!(
                "left {} untouched (not a guard shim)",
                hook.display()
            ));
        }
    }
    if let Some(dir) = config::hooks_dir()
        && std::fs::read_dir(&dir)
            .map(|mut d| d.next().is_none())
            .unwrap_or(false)
    {
        let _ = std::fs::remove_dir(&dir);
    }
    Ok(actions)
}
