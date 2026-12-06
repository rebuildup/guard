//! User-level guard configuration: where trusted rule roots live.
//!
//! The configuration directory defaults to `$XDG_CONFIG_HOME/guard` or
//! `~/.config/guard` and can be relocated with `GUARD_CONFIG_DIR` (used by
//! tests and unusual installations). It is machine-local user state, not
//! repository state: a target repository cannot add, remove, or weaken the
//! rules that apply to it.
//!
//! Layout:
//! - `config.json` — optional `{ "rules": ["<dir>", ...], "required": [...] }`
//!   listing additive rule roots plus roots that must contribute rules.
//!   Missing file means "use the default root".
//! - `rules/` — default rule root when no config file (or no `rules` key)
//!   is present.
//! - `hooks/` — directory referenced by the global `core.hooksPath`.

use serde::Deserialize;
use std::path::{Path, PathBuf};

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
    #[serde(default)]
    required: Vec<RequiredSpec>,
}

/// A rule root that must contribute rules for `check` to pass. Accepts either
/// a plain path string (minimum one rule) or an object with an explicit
/// `min_rules` floor.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum RequiredSpec {
    Path(String),
    Detailed {
        path: String,
        #[serde(default = "default_min_rules")]
        min_rules: usize,
    },
}

fn default_min_rules() -> usize {
    1
}

impl RequiredSpec {
    fn path(&self) -> &str {
        match self {
            Self::Path(p) => p,
            Self::Detailed { path, .. } => path,
        }
    }

    fn min_rules(&self) -> usize {
        match self {
            Self::Path(_) => 1,
            Self::Detailed { min_rules, .. } => *min_rules,
        }
    }
}

/// A resolved required root: absolute path plus the minimum number of rules
/// it must contribute.
pub struct RequiredRoot {
    pub path: PathBuf,
    pub min_rules: usize,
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

/// Read and parse `config.json`, or `None` when absent.
fn read_file_config(dir: &Path) -> Result<Option<FileConfig>, String> {
    let file = dir.join(CONFIG_FILE);
    if !file.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&file)
        .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let cfg: FileConfig =
        serde_json::from_str(&text).map_err(|e| format!("{} is invalid: {e}", file.display()))?;
    Ok(Some(cfg))
}

fn resolve_entry(dir: &std::path::Path, entry: &str) -> PathBuf {
    let p = PathBuf::from(entry);
    if p.is_absolute() { p } else { dir.join(p) }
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
    if let Some(cfg) = read_file_config(&dir)?
        && !cfg.rules.is_empty()
    {
        return Ok(cfg.rules.iter().map(|r| resolve_entry(&dir, r)).collect());
    }
    Ok(vec![dir.join(RULES_DIR)])
}

/// Required rule roots declared by `config.json`. Explicit `--rules` runs are
/// manual verification and bypass this adoption contract entirely.
pub fn required_rule_roots(explicit: &[PathBuf]) -> Result<Vec<RequiredRoot>, String> {
    if !explicit.is_empty() {
        return Ok(Vec::new());
    }
    let Some(dir) = config_dir() else {
        return Ok(Vec::new());
    };
    let Some(cfg) = read_file_config(&dir)? else {
        return Ok(Vec::new());
    };
    Ok(cfg
        .required
        .iter()
        .map(|r| RequiredRoot {
            path: resolve_entry(&dir, r.path()),
            min_rules: r.min_rules(),
        })
        .collect())
}
