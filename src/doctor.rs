//! `guard doctor`: diagnose hook installation, rule sources, tools, and cache.
//!
//! Reports `ok` / `warn` / `fail` lines. Exit status is 1 when any `fail`
//! exists so scripts and CI can gate on it; `warn` never fails.

use crate::adapters::ExternalRunner;
use crate::cache::ConformanceCache;
use crate::commands;
use crate::config;
use crate::hook;
use crate::index;
use crate::rule::loader;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Ok,
    Warn,
    Fail,
}

impl Level {
    fn tag(self) -> &'static str {
        match self {
            Level::Ok => "ok  ",
            Level::Warn => "warn",
            Level::Fail => "fail",
        }
    }
}

struct Item {
    level: Level,
    area: &'static str,
    message: String,
}

/// Run all diagnostics; returns rendered output and the process exit code.
pub fn run() -> (String, u8) {
    let mut items = Vec::new();
    hook_items(&mut items);
    repo_items(&mut items);
    rules_items(&mut items);
    cache_items(&mut items);

    let mut out = String::new();
    let mut failed = false;
    for i in &items {
        if i.level == Level::Fail {
            failed = true;
        }
        out.push_str(&format!("{} [{}] {}\n", i.level.tag(), i.area, i.message));
    }
    let counts = (
        items.iter().filter(|i| i.level == Level::Ok).count(),
        items.iter().filter(|i| i.level == Level::Warn).count(),
        items.iter().filter(|i| i.level == Level::Fail).count(),
    );
    out.push_str(&format!(
        "guard doctor: {} ok, {} warn, {} fail\n",
        counts.0, counts.1, counts.2
    ));
    (out, if failed { 1 } else { 0 })
}

fn hook_items(items: &mut Vec<Item>) {
    let mut add = |level, message: String| {
        items.push(Item {
            level,
            area: "hook",
            message,
        })
    };
    match hook::global_hooks_path() {
        Ok(Some(v)) if hook::is_our_hooks_path(&v) => {
            add(Level::Ok, format!("global core.hooksPath = {v}"));
        }
        Ok(Some(v)) => add(
            Level::Fail,
            format!(
                "global core.hooksPath = `{v}` is not guard's hooks dir; \
                 guard hook is not applied globally"
            ),
        ),
        Ok(None) => add(
            Level::Fail,
            "global core.hooksPath is unset; run `guard setup`".to_string(),
        ),
        Err(e) => add(Level::Fail, format!("cannot read git config: {e}")),
    }
    match config::hooks_dir() {
        Some(dir) => {
            let mut missing = 0usize;
            for path in hook::hook_files() {
                if !path.exists() {
                    missing += 1;
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                if !text.contains(hook::MARKER) {
                    add(
                        Level::Fail,
                        format!(
                            "{} exists but is not a guard hook; run `guard setup` to repair",
                            path.display()
                        ),
                    );
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let exec = std::fs::metadata(&path)
                        .map(|m| m.permissions().mode() & 0o111 != 0)
                        .unwrap_or(false);
                    if !exec {
                        add(Level::Fail, format!("{} is not executable", path.display()));
                        continue;
                    }
                }
            }
            if missing > 0 {
                add(
                    Level::Fail,
                    format!(
                        "{missing} hook shim(s) missing under {}; run `guard setup` to repair",
                        dir.display()
                    ),
                );
            } else {
                add(
                    Level::Ok,
                    format!(
                        "{} hook shim(s) in {}",
                        hook::HOOK_NAMES.len(),
                        dir.display()
                    ),
                );
            }
        }
        None => add(
            Level::Fail,
            "no guard config dir; cannot locate hook files".to_string(),
        ),
    }
}

fn repo_items(items: &mut Vec<Item>) {
    let mut add = |level, message: String| {
        items.push(Item {
            level,
            area: "repo",
            message,
        })
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match index::load_snapshot(&cwd) {
        Ok(snap) => {
            add(
                Level::Ok,
                format!(
                    "index snapshot: {} entries at {}",
                    snap.entries.len(),
                    snap.root
                ),
            );
            match hook::effective_hooks_path() {
                Ok(Some(v)) => {
                    let bypassed = match hook::global_hooks_path() {
                        Ok(Some(g)) => !hook::is_our_hooks_path(&g) || v != g,
                        _ => true,
                    };
                    if bypassed {
                        add(
                            Level::Warn,
                            format!(
                                "repo core.hooksPath = `{v}` overrides the global hook; \
                                 guard is not applied in this repository"
                            ),
                        );
                    }
                }
                Ok(None) => {}
                Err(e) => add(Level::Warn, format!("cannot read repo hooksPath: {e}")),
            }
            // Repo-local default hooks still fire via each shim's chain.
            if let Ok(common) = git_common_dir(&cwd) {
                let hooks = common.join("hooks");
                let chained: Vec<String> = hook::HOOK_NAMES
                    .iter()
                    .filter(|n| hooks.join(n).exists())
                    .map(|n| n.to_string())
                    .collect();
                if !chained.is_empty() {
                    add(
                        Level::Ok,
                        format!("repo-local hook(s) will be chained: {}", chained.join(", ")),
                    );
                }
            }
        }
        Err(e) => add(
            Level::Warn,
            format!("not inside a readable git worktree ({e}); repo checks skipped"),
        ),
    }
}

fn git_common_dir(cwd: &std::path::Path) -> Result<PathBuf, String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(["rev-parse", "--git-common-dir"])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("git rev-parse failed".to_string());
    }
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = PathBuf::from(p);
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(cwd.join(p))
    }
}

fn rules_items(items: &mut Vec<Item>) {
    let mut add = |level, message: String| {
        items.push(Item {
            level,
            area: "rules",
            message,
        })
    };
    match config::rule_roots(&[]) {
        Ok(roots) => {
            for r in &roots {
                if r.is_dir() {
                    add(Level::Ok, format!("rule root {}", r.display()));
                } else {
                    add(Level::Warn, format!("rule root missing: {}", r.display()));
                }
            }
            // Full catalog load needs a repo for command registries; do it
            // when a worktree is available.
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            if let Ok(snapshot) = index::load_snapshot(&cwd) {
                let repo_root = snapshot.root.clone();
                let registry = commands::load_registry(&snapshot, std::path::Path::new(&repo_root))
                    .ok()
                    .flatten();
                let load = loader::load_catalogs_detailed(&roots, registry.as_ref());
                match &load.catalog {
                    Ok(cat) => add(
                        Level::Ok,
                        format!("catalog: {} rule(s) loaded", cat.rules.len()),
                    ),
                    Err(e) => add(Level::Fail, format!("catalog load failed\n{e}")),
                }
                match config::required_rule_roots(&[]) {
                    Ok(required) => {
                        for req in &required {
                            add(
                                Level::Ok,
                                format!(
                                    "required root {} (min {} rule(s))",
                                    req.path.display(),
                                    req.min_rules
                                ),
                            );
                        }
                        if !required.is_empty()
                            && let Err(e) = loader::verify_required_roots_detailed(
                                &load,
                                &required,
                                registry.as_ref(),
                            )
                        {
                            add(Level::Fail, format!("required catalog check failed\n{e}"));
                        }
                    }
                    Err(e) => add(Level::Fail, e),
                }
            }
        }
        Err(e) => add(Level::Fail, e),
    }
}

fn cache_items(items: &mut Vec<Item>) {
    let mut add = |level, message: String| {
        items.push(Item {
            level,
            area: "cache",
            message,
        })
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let Ok(git_dir) = index::git_dir(&cwd) else {
        add(
            Level::Warn,
            "cannot resolve git dir; cache skipped".to_string(),
        );
        return;
    };
    let path = ConformanceCache::path_for_git_dir(&git_dir);
    if !path.exists() {
        add(Level::Ok, format!("no cache yet ({})", path.display()));
        return;
    }
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    if serde_json::from_str::<serde_json::Value>(&text).is_err() {
        add(
            Level::Warn,
            format!(
                "cache file is corrupt; next check runs full ({})",
                path.display()
            ),
        );
        return;
    }
    let cache = ConformanceCache::load(&git_dir);
    let (rules, snapshots) = cache.stats();
    add(
        Level::Ok,
        format!(
            "cache file {}: {rules} rule(s), {snapshots} snapshot(s)",
            path.display()
        ),
    );
}

/// Tool availability per adapter used by the catalog — kept for `status`.
pub fn tool_report(roots: &[PathBuf]) -> Vec<String> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut lines = Vec::new();
    let Ok(snapshot) = index::load_snapshot(&cwd) else {
        lines.push("tools: skipped (no git worktree)".to_string());
        return lines;
    };
    let repo_root = snapshot.root.clone();
    let registry = commands::load_registry(&snapshot, std::path::Path::new(&repo_root))
        .ok()
        .flatten();
    let Ok(cat) = loader::load_catalog_with_registry(roots, registry.as_ref()) else {
        lines.push("tools: skipped (catalog load failed)".to_string());
        return lines;
    };
    let mut runner = ExternalRunner::new(&snapshot, registry);
    let adapters: std::collections::BTreeSet<crate::rule::model::AdapterId> = cat
        .rules
        .iter()
        .flat_map(|r| r.checks.iter())
        .filter_map(|c| match c {
            loader::ResolvedCheck::External { adapter, .. } => Some(*adapter),
            _ => None,
        })
        .collect();
    let versions = runner.probe_versions(&adapters);
    for a in &adapters {
        if *a == crate::rule::model::AdapterId::Command {
            lines.push("tools: command (registry-driven)".to_string());
            continue;
        }
        match versions.get(a.as_str()) {
            Some(v) => lines.push(format!("tools: {} {}", a.as_str(), v)),
            None => lines.push(format!("tools: {} NOT FOUND", a.as_str())),
        }
    }
    lines
}
