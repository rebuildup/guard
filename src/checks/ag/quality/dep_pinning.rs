//! Dependency pinning & supply-chain hygiene hints (AG-DEP-001,
//! `guard-rules.md` §10 + `skills/security-maintenance/SKILL.md`).
//!
//! Norm: "lockfileやgenerated SBOM等、再現可能なinventoryを優先する"
//! (security-maintenance §2) and the registry row: *"Pre-commit hint for
//! unpinned tool versions (`"latest"` in `mise.toml`), missing lockfile
//! alongside manifest, third-party GitHub Actions pinned to mutable branch
//! (`@main`/`@master`), or missing workflow `permissions:`."*
//!
//! All findings are **warning hints** (`required: false`): they never fail
//! the run (exit 0) and are never waiver-eligible ("N/A (warning)").
//!
//! Documented narrow readings of the registry wording:
//!
//! - `mise.toml` "latest": every tracked file named `mise.toml` (any depth,
//!   including `.config/mise.toml`) is line-scanned inside its `[tools]`
//!   table for tool values of exactly `latest` (quoted string or an inline
//!   table's `version = "latest"`). Prefixed versions (`latest-1`) and
//!   non-`tools` sections are not targeted.
//! - Missing lockfile: only **root-level** manifests are paired, and only
//!   the pairs the norm names: `package.json` → `bun.lock` /
//!   `bun.lockb` / `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`,
//!   `Cargo.toml` → `Cargo.lock`.
//!   Nested manifests (workspace members, sub-packages) share the root
//!   lockfile in both ecosystems and are not targeted.
//! - Mutable Action refs: raw-line scan of `.github/workflows/*.yml` for
//!   `uses:` values. Local (`./...`) and `docker://` references are not
//!   third-party Actions; the ref after the last `@` must not be exactly
//!   `main` or `master`. SHA- and tag-pinned references pass.
//! - Workflow `permissions:`: every tracked `.github/workflows/*.yml` must
//!   declare a top-level `permissions:` key (any value, including `{}`
//!   deny-all). Invalid YAML is not diagnosed here: AG-CI-004 already
//!   fails the run closed on every invalid workflow file, so this hint
//!   never turns an already-failing file into duplicate findings.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use serde_yml::Value;
use std::path::Path;

/// Root manifest → lockfiles that satisfy the reproducibility contract.
const MANIFEST_LOCKFILES: &[(&str, &[&str])] = &[
    (
        "package.json",
        &[
            "bun.lock",
            "bun.lockb",
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
        ],
    ),
    ("Cargo.toml", &["Cargo.lock"]),
];

/// Mutable branch names a third-party Action must not be pinned to.
const MUTABLE_BRANCHES: &[&str] = &["main", "master"];

pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() {
            continue;
        }
        let Some(basename) = entry.path.rsplit('/').next() else {
            continue;
        };
        if basename == "mise.toml"
            && let Some(Ok(text)) = read_index_text(snapshot, cwd, &entry.path)
        {
            violations.extend(mise_latest_hints(&entry.path, &text));
        }
        if parent_is_root(&entry.path)
            && let Some((lockfiles, kind)) = lockfiles_for(basename)
            && !lockfiles.iter().any(|l| index_has(snapshot, l))
        {
            violations.push(AgViolation::warning(
                AgRuleId::AgDep001,
                &entry.path,
                format!(
                    "root {kind} manifest is tracked without a lockfile (expected one of: {}); dependency resolution is not reproducible — commit the lockfile",
                    lockfiles.join(" / ")
                ),
            ));
        }
        if parent_is_workflows(&entry.path) && basename.ends_with(".yml") {
            let text = match read_index_text(snapshot, cwd, &entry.path) {
                Some(Ok(t)) => t,
                _ => continue,
            };
            violations.extend(mutable_action_hints(&entry.path, &text));
            violations.extend(permissions_hint(&entry.path, &text));
        }
    }
    violations
}

/// Whether the index contains the exact path (not a symlink/gitlink).
fn index_has(snapshot: &IndexSnapshot, path: &str) -> bool {
    snapshot
        .entries
        .iter()
        .any(|e| e.path == path && !e.is_symlink() && !e.is_gitlink())
}

/// Whether the entry sits directly at the repository root.
fn parent_is_root(path: &str) -> bool {
    !path.contains('/')
}

/// Whether the entry lives in `.github/workflows/`.
fn parent_is_workflows(path: &str) -> bool {
    let Some(name) = path.rsplit('/').next() else {
        return false;
    };
    match path.strip_suffix(name) {
        Some(parent) => parent == ".github/workflows/",
        None => false,
    }
}

fn lockfiles_for(basename: &str) -> Option<(&'static [&'static str], &'static str)> {
    match basename {
        "package.json" => Some((MANIFEST_LOCKFILES[0].1, "npm/Bun package")),
        "Cargo.toml" => Some((MANIFEST_LOCKFILES[1].1, "Rust crate")),
        _ => None,
    }
}

/// AG-DEP-001 hint: `latest` tool versions inside the `mise.toml` `[tools]`
/// table. Line-scanned (the file is small and tool tables are flat), with a
/// minimal section tracker instead of a full TOML parser.
fn mise_latest_hints(path: &str, text: &str) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    let mut section = String::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            section = line
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            continue;
        }
        if section != "tools" {
            continue;
        }
        let Some((_, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        // Strip trailing comments and unquote: `bun = "latest" # why` and
        // `bun = {version="latest"}` name `latest` just like `bun = "latest"`.
        let core = toml_value_core(value);
        let squeezed: String = core.split_whitespace().collect();
        let latest = core == "latest"
            || squeezed.contains("version=\"latest\"")
            || squeezed.contains("version='latest'");
        if latest {
            violations.push(
                AgViolation::warning(
                    AgRuleId::AgDep001,
                    path,
                    "mise.toml tool version is `latest`; tool versions are unpinned and builds are not reproducible — pin an exact version",
                )
                .at_line((i + 1) as u32),
            );
        }
    }
    violations
}

/// The payload of a TOML value with any trailing comment and the outer
/// quoting / inline-table braces separated (the `[tools]` scan only needs
/// string and inline-table shapes).
fn toml_value_core(value: &str) -> &str {
    if let Some(rest) = value.strip_prefix('{') {
        // Inline table: stop at the closing brace matching the opening one,
        // tracking nesting depth and skipping quoted strings, so an inner
        // `{}` (e.g. `install_env = {}`) does not truncate the scan. Text
        // after the table (e.g. ` # why`) is still not part of the value.
        let bytes = rest.as_bytes();
        let mut depth = 1usize;
        let mut quote: Option<u8> = None;
        let mut end = bytes.len();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            match quote {
                Some(q) => {
                    if b == b'\\' {
                        i += 1; // skip the escaped character
                    } else if b == q {
                        quote = None;
                    }
                }
                None => match b {
                    b'"' | b'\'' => quote = Some(b),
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = i;
                            break;
                        }
                    }
                    _ => {}
                },
            }
            i += 1;
        }
        return &rest[..end];
    }
    let bytes = value.as_bytes();
    if bytes.first() == Some(&b'"') || bytes.first() == Some(&b'\'') {
        // Quoted string: the value ends at the matching quote; anything
        // after it (e.g. ` # explanation`) is a comment.
        let quote = bytes[0] as char;
        return match value[1..].find(quote) {
            Some(i) => &value[1..1 + i],
            None => &value[1..],
        };
    }
    // Bare token: a TOML comment starts at ` #`.
    match value.find(" #") {
        Some(i) => value[..i].trim_end(),
        None => value,
    }
}

/// AG-DEP-001 hint: third-party GitHub Actions referenced by a mutable
/// branch instead of a SHA / release tag.
fn mutable_action_hints(path: &str, text: &str) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let candidate = line.strip_prefix("- ").map(str::trim).unwrap_or(line);
        let Some(value) = candidate.strip_prefix("uses:") else {
            continue;
        };
        let value = value.trim();
        // YAML scalar: a fully quoted scalar keeps its `#`; a plain scalar
        // ends at the first ` #` (YAML comments require preceding
        // whitespace), so `@main # v7` still names branch `@main`.
        let value = if let Some(rest) = value.strip_prefix('"') {
            rest.split('"').next().unwrap_or(rest)
        } else if let Some(rest) = value.strip_prefix('\'') {
            rest.split('\'').next().unwrap_or(rest)
        } else {
            match value.find(" #") {
                Some(i) => value[..i].trim_end(),
                None => value,
            }
        };
        let value = value.trim_matches(|c| c == '"' || c == '\'');
        if value.starts_with("./") || value.starts_with("docker://") || !value.contains('@') {
            continue;
        }
        let Some((_, branch)) = value.rsplit_once('@') else {
            continue;
        };
        if MUTABLE_BRANCHES.contains(&branch) {
            violations.push(
                AgViolation::warning(
                    AgRuleId::AgDep001,
                    path,
                    format!(
                        "third-party GitHub Action `{value}` is pinned to mutable branch `{branch}`; the Action code can change silently — pin a full commit SHA or a release tag"
                    ),
                )
                .at_line((i + 1) as u32),
            );
        }
    }
    violations
}

/// AG-DEP-001 hint: workflow without a top-level `permissions:` declaration.
/// Invalid YAML is skipped: AG-CI-004 already fails the run closed on it.
fn permissions_hint(path: &str, text: &str) -> Vec<AgViolation> {
    let Ok(value) = serde_yml::from_str::<Value>(text) else {
        return Vec::new();
    };
    let declared = value
        .as_mapping()
        .is_some_and(|m| m.iter().any(|(k, _)| k.as_str() == "permissions"));
    if declared {
        Vec::new()
    } else {
        vec![AgViolation::warning(
            AgRuleId::AgDep001,
            path,
            "workflow does not declare top-level `permissions:`; the job gets the default token scope — declare the minimal permissions the workflow needs",
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mise_latest_survives_comments_and_inline_table_spacing() {
        let bad = "[tools]\nbun = \"latest\" # explanation\nnode = {version=\"latest\"}\nrust = { version = 'latest' }\n";
        let hints = mise_latest_hints("mise.toml", bad);
        assert_eq!(hints.len(), 3, "{hints:?}");
        assert_eq!(hints[0].line, Some(2));
        assert_eq!(hints[1].line, Some(3));
        assert_eq!(hints[2].line, Some(4));
        // Pinned versions and prefixed values stay quiet.
        let ok = "[tools]\nbun = \"1.2.3\" # explanation\nnode = \"latest-1\"\n";
        assert!(mise_latest_hints("mise.toml", ok).is_empty());
    }

    #[test]
    fn mise_latest_scans_past_nested_inline_table_braces() {
        // The inner `{}` of `install_env` must not cut the tool-value scan
        // short: the trailing `version = "latest"` is still inspected.
        let bad = "[tools]\nnode = { install_env = {}, version = \"latest\" }\n";
        let hints = mise_latest_hints("mise.toml", bad);
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert_eq!(hints[0].line, Some(2));
        // Braces inside quoted strings do not confuse the depth scan, and a
        // trailing comment after the table stays excluded.
        let quoted = "[tools]\nnode = { desc = \"} not {}\", version = 'latest' } # why\n";
        assert_eq!(mise_latest_hints("mise.toml", quoted).len(), 1);
    }

    #[test]
    fn mutable_refs_ignore_inline_comments() {
        let text = "\
jobs:
  a:
    steps:
      - uses: actions/checkout@main # explanation
      - uses: actions/checkout@master#not-a-comment
      - uses: \"actions/checkout@master\" # v7
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
";
        let hints = mutable_action_hints("w.yml", text);
        assert_eq!(hints.len(), 2, "{hints:?}");
        assert_eq!(hints[0].line, Some(4));
        assert_eq!(hints[1].line, Some(6));
    }

    #[test]
    fn mise_latest_detection_scopes_to_tools_section() {
        let ok = "[tools]\nrust = \"1.100.1\"\n\n[settings]\ndefault = \"latest\"\n";
        assert!(mise_latest_hints("mise.toml", ok).is_empty());
        let bad =
            "[tools]\nbun = \"latest\"\nrust = { version = \"latest\", profile = \"minimal\" }\n";
        let hints = mise_latest_hints("mise.toml", bad);
        assert_eq!(hints.len(), 2, "{hints:?}");
        assert_eq!(hints[0].line, Some(2));
        assert_eq!(hints[1].line, Some(3));
    }

    #[test]
    fn mutable_refs_flag_main_and_master_only() {
        let text = "\
jobs:
  a:
    steps:
      - uses: actions/checkout@main
      - uses: actions/checkout@master
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
      - uses: actions/setup-node@v4
      - uses: ./.github/workflows/ci-router.yml
      - uses: docker://alpine:3.19
";
        let hints = mutable_action_hints("w.yml", text);
        assert_eq!(hints.len(), 2, "{hints:?}");
        assert_eq!(hints[0].line, Some(4));
        assert_eq!(hints[1].line, Some(5));
    }

    #[test]
    fn permissions_hint_requires_top_level_key() {
        let bad = "name: ci\non: [push]\njobs:\n  a: {runs-on: ubuntu-latest}\n";
        assert_eq!(permissions_hint("w.yml", bad).len(), 1);
        for ok in [
            "name: ci\npermissions: {}\njobs: {}\n",
            "name: ci\npermissions: read-all\njobs: {}\n",
        ] {
            assert!(permissions_hint("w.yml", ok).is_empty(), "{ok:?}");
        }
    }

    #[test]
    fn root_detection_and_worktree_detection() {
        assert!(parent_is_root("package.json"));
        assert!(!parent_is_root("app/package.json"));
        assert!(parent_is_workflows(".github/workflows/ci.yml"));
        assert!(!parent_is_workflows(".github/workflow/ci.yml"));
        assert!(!parent_is_workflows("ci.yml"));
    }
}
