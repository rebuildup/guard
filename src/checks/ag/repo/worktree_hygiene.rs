//! Worktree / Cargo build-cache hygiene (AG-WT-001, `guard-rules.md` +
//! the `worktree-workflow` skill).
//!
//! Two families of fail conditions:
//!
//! - **`.worktreeinclude` exposure**: an entry exposing `.env` / private-key
//!   material (`worktree-workflow`: "`.env`、credential、token、socket、DB、
//!   その他 mutable runtime state を含めない"), or a glob entry. The skill
//!   requires literal paths only ("`.worktreeinclude` は literal な path
//!   だけで書く。移植性のため glob を使わない"); the only sanctioned glob
//!   shape is the `target/` CoW seed allowlist, so a glob outside `target/`
//!   is reported as a broad unsafe glob.
//! - **Rust worktree lifecycle**: a Rust repository (root `Cargo.toml`
//!   tracked) that carries worktree tooling (`.worktreeinclude` or
//!   `.config/wt.toml`) must provide the repository-controlled entry points
//!   (`mise.toml` tasks `worktree:setup` and `worktree:teardown`) or a Cargo
//!   target-dir isolation config. A `.cargo/config.toml` that points
//!   `build.target-dir` / `build.build-dir` at a location shared across
//!   worktrees (absolute, `~/`, parent-relative, or env-var indirection)
//!   breaks the default per-worktree isolation and is a violation
//!   (ADR-0024 boundary: mutable build output is never shared).
//!
//! Waivers allowed (issue + expiry, AG-WAIVER-001).

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use std::path::Path;

pub fn check(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    out: &mut super::AuditOutcome,
) -> Vec<AgViolation> {
    let mut violations = Vec::new();

    // `.worktreeinclude` exposure: only evaluated when the file is tracked;
    // a repo without one has nothing to audit here (NOT_RUN is not reported
    // — the rule targets the file's contents, not its existence).
    let worktreeinclude = read_index_text(snapshot, cwd, ".worktreeinclude");
    if let Some(Ok(text)) = &worktreeinclude {
        violations.extend(include_entries(text));
    } else if let Some(Err(e)) = &worktreeinclude {
        out.push_diagnostic(AgRuleId::AgWt001, e.clone());
    }

    // Rust worktree lifecycle.
    let is_rust = snapshot.entries.iter().any(|e| e.path == "Cargo.toml");
    let has_tooling = snapshot
        .entries
        .iter()
        .any(|e| e.path == ".worktreeinclude" || e.path == ".config/wt.toml");
    if is_rust && has_tooling {
        violations.extend(rust_lifecycle(snapshot, cwd));
    }
    violations
}

/// Audit `.worktreeinclude` entries: secret exposure and broad unsafe globs.
fn include_entries(text: &str) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = (i + 1) as u32;
        let entry = raw.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        let entry = entry.trim_matches('"').trim_matches('\'');
        let entry = entry.strip_prefix("./").unwrap_or(entry);
        let tail = entry.rsplit('/').next().unwrap_or(entry);
        // Secret material: `.env` files (private, non-example) and
        // private-key files, matched on the raw entry so globs naming
        // secrets are caught too.
        if is_secret_entry(entry, tail) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgWt001,
                    ".worktreeinclude",
                    format!(
                        "entry `{entry}` exposes `.env` / private-key material to worktree seeding"
                    ),
                )
                .at_line(line),
            );
            continue;
        }
        // Globs: the skill requires literal paths; only the `target/` seed
        // allowlist may use glob shapes.
        if is_glob_shape(entry) && !entry.starts_with("target/") {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgWt001,
                    ".worktreeinclude",
                    format!("entry `{entry}` is a broad unsafe glob; `.worktreeinclude` takes literal paths only (only `target/` seed entries may be glob-shaped)"),
                )
                .at_line(line),
            );
        }
    }
    violations
}

/// Whether an entry uses glob syntax (`*`, `?`, or a `[...]` character
/// class). `.worktreeinclude` entries are matched gitignore-style
/// downstream, so these are wildcards, not literal filename characters.
fn is_glob_shape(entry: &str) -> bool {
    if entry.contains('*') || entry.contains('?') {
        return true;
    }
    match entry.find('[') {
        Some(i) => entry[i + 1..].contains(']'),
        None => false,
    }
}

fn is_secret_entry(entry: &str, tail: &str) -> bool {
    let lower_tail = tail.to_lowercase();
    // `.env` family, except the example/schema documentation variants.
    // Under the dotenv convention a `*.local` override (e.g.
    // `.env.example.local`) carries machine-local real values, so only the
    // exact template names are exempt.
    if entry == ".env" || entry.ends_with("/.env") {
        return true;
    }
    if lower_tail.starts_with(".env.")
        && lower_tail != ".env.example"
        && lower_tail != ".env.schema"
    {
        return true;
    }
    // Private-key files.
    if lower_tail.ends_with(".pem") || lower_tail.ends_with(".key") || lower_tail.ends_with(".ppk")
    {
        return true;
    }
    ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|k| lower_tail == *k || lower_tail.starts_with(&format!("{k}.")))
}

/// Rust worktree lifecycle: entry-point tasks and Cargo target isolation.
fn rust_lifecycle(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    let mise = read_index_text(snapshot, cwd, "mise.toml");
    match &mise {
        None => {
            violations.push(AgViolation::new(
                AgRuleId::AgWt001,
                "mise.toml",
                "Rust repository with worktree tooling but mise.toml is not tracked; the repository-controlled `worktree:setup`/`worktree:teardown` entry points cannot be declared",
            ));
        }
        Some(Err(e)) => {
            violations.push(AgViolation::new(AgRuleId::AgWt001, "mise.toml", e.clone()));
        }
        Some(Ok(text)) => {
            let tasks = crate::checks::ag::profile::mise_toml_tasks(text);
            for task in ["worktree:setup", "worktree:teardown"] {
                if !tasks.iter().any(|t| t == task) {
                    violations.push(
                        AgViolation::new(
                            AgRuleId::AgWt001,
                            "mise.toml",
                            format!("Rust repository with worktree tooling does not declare the `mise run {task}` entry point; worktree creation/removal handling must live in a repository-controlled task"),
                        )
                        .at_line(crate::checks::ag::profile::find_line(text, task)),
                    );
                }
            }
        }
    }
    // Cargo target-dir isolation: a shared `build.target-dir` /
    // `build.build-dir` across worktrees breaks the ADR-0024 boundary.
    for config_path in [".cargo/config.toml", ".cargo/config"] {
        let Some(Ok(text)) = read_index_text(snapshot, cwd, config_path) else {
            continue;
        };
        for (key, value) in shared_build_dirs(&text) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgWt001,
                    config_path,
                    format!(
                        "`{key}` points at `{value}`, which is shared across worktrees; mutable build output must stay per-worktree (ADR-0024)"
                    ),
                )
                .at_line(crate::checks::ag::profile::find_line(&text, &value)),
            );
        }
    }
    violations
}

/// `build.target-dir` / `build.build-dir` values that resolve outside the
/// checkout or through an env-var indirection, and therefore cannot be
/// per-worktree isolated. A value containing a template placeholder (`{{`)
/// is treated as per-worktree. Keys are resolved against the current table
/// header, so `build.target-dir = "…"` at the root and `target-dir = "…"`
/// under `[build]` (also written `["build"]` / `['build']`) are the same
/// key, and same-named keys in other tables
/// are not misattributed.
fn shared_build_dirs(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut table = String::new();
    for raw in text.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.starts_with('[') {
            // TOML also allows quoted table names (`["build"]` /
            // `['build']`), which denote the same table as `[build]`.
            table = line
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"');
        let value = value.trim().trim_matches('"').trim_matches('\'');
        let full = match (table.as_str(), key) {
            ("build", "target-dir") | ("", "build.target-dir") => "build.target-dir",
            ("build", "build-dir") | ("", "build.build-dir") => "build.build-dir",
            _ => continue,
        };
        let shared = !value.is_empty()
            && !value.contains("{{")
            && (value.starts_with('/')
                || value.starts_with("~/")
                || value.starts_with("../")
                || value.starts_with('$'));
        if shared {
            out.push((full.to_string(), value.to_string()));
        }
    }
    out
}

/// Remove a trailing TOML comment, respecting double-quoted strings.
fn strip_toml_comment(line: &str) -> &str {
    let mut in_string = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_string => escaped = true,
            '"' => in_string = !in_string,
            '#' if !in_string => return &line[..i],
            _ => {}
        }
    }
    line
}
