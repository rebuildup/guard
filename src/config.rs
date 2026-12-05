//! User-level guard configuration: where trusted rule roots live.
//!
//! The configuration directory defaults to `$XDG_CONFIG_HOME/guard` or
//! `~/.config/guard` and can be relocated with `GUARD_CONFIG_DIR` (used by
//! tests and unusual installations). It is machine-local user state, not
//! repository state: a target repository cannot add, remove, or weaken the
//! rules that apply to it.
//!
//! Layout:
//! - `config.json` — optional `{ "rules": ["<dir>", ...] }` listing additive
//!   rule roots. Missing file means "use the default root".
//! - `rules/` — default rule root when no config file (or no `rules` key)
//!   is present.
//! - `hooks/` — directory referenced by the global `core.hooksPath`.

use serde::Deserialize;
use std::path::PathBuf;

/// File name of the optional JSON configuration inside the config dir.
pub const CONFIG_FILE: &str = "config.json";
/// Default rule root directory name inside the config dir.
pub const RULES_DIR: &str = "rules";
/// Directory holding the hook shim referenced by `core.hooksPath`.
pub const HOOKS_DIR: &str = "hooks";

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    #[serde(default)]
    rules: Vec<String>,
}

/// Resolve the guard configuration directory.
///
/// Order: `GUARD_CONFIG_DIR`, `$XDG_CONFIG_HOME/guard`, `~/.config/guard`
/// (Windows: `%APPDATA%\guard` then `%USERPROFILE%\.config\guard`).
pub fn config_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("GUARD_CONFIG_DIR") {
        let dir = PathBuf::from(dir);
        if !dir.as_os_str().is_empty() {
            return Some(dir);
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let dir = PathBuf::from(xdg).join("guard");
        if !dir.as_os_str().is_empty() {
            return Some(dir);
        }
    }
    #[cfg(unix)]
    {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("guard"))
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return Some(PathBuf::from(appdata).join("guard"));
        }
        std::env::var_os("USERPROFILE").map(|h| PathBuf::from(h).join(".config").join("guard"))
    }
}

/// Absolute path of the optional `config.json`.
pub fn config_file() -> Option<PathBuf> {
    config_dir().map(|d| d.join(CONFIG_FILE))
}

/// Absolute path of the hooks directory referenced by `core.hooksPath`.
pub fn hooks_dir() -> Option<PathBuf> {
    config_dir().map(|d| d.join(HOOKS_DIR))
}

/// Absolute path of the default rule root.
pub fn default_rules_dir() -> Option<PathBuf> {
    config_dir().map(|d| d.join(RULES_DIR))
}

/// Rule roots for a `check` run: explicit `--rules` arguments win; otherwise
/// `config.json` `rules` entries (expanded against the config dir when
/// relative); otherwise the default `rules/` directory.
pub fn rule_roots(explicit: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    if !explicit.is_empty() {
        return Ok(explicit.to_vec());
    }
    let Some(dir) = config_dir() else {
        return Err(
            "no guard config directory found; pass --rules <dir> or set GUARD_CONFIG_DIR"
                .to_string(),
        );
    };
    let file = dir.join(CONFIG_FILE);
    if file.exists() {
        let text = std::fs::read_to_string(&file)
            .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        let cfg: FileConfig = serde_json::from_str(&text)
            .map_err(|e| format!("{} is invalid: {e}", file.display()))?;
        if !cfg.rules.is_empty() {
            return Ok(cfg
                .rules
                .iter()
                .map(|r| {
                    let p = PathBuf::from(r);
                    if p.is_absolute() { p } else { dir.join(p) }
                })
                .collect());
        }
    }
    Ok(vec![dir.join(RULES_DIR)])
}
