//! Per-adapter command lines and report parsers.
//!
//! Each `run_*` function builds argv, executes the tool inside the
//! materialized index directory, and normalizes findings. Tool reports are
//! the source of truth: exit codes are not used to detect findings because
//! several tools exit non-zero on findings and others do not. A report that
//! cannot be parsed is an error, which the caller turns into a diagnostic.

use super::{Finding, run_process, run_process_with_env};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

static AST_GREP_TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn stdout_string(out: &std::process::Output) -> Result<String, String> {
    String::from_utf8(out.stdout.clone()).map_err(|_| "tool produced non-UTF-8 output".to_string())
}

fn stderr_tail(out: &std::process::Output) -> String {
    let s = String::from_utf8_lossy(&out.stderr);
    s.lines().last().unwrap_or("").chars().take(200).collect()
}

/// Parse a JSON document from stdout; `what` names the tool for errors.
fn parse_json_stdout(out: &std::process::Output, what: &str) -> Result<Value, String> {
    let text = stdout_string(out)?;
    serde_json::from_str(text.trim()).map_err(|e| {
        format!(
            "{what} produced unparseable output (exit {}): {e}; stderr: {}",
            out.status,
            stderr_tail(out)
        )
    })
}

// ---------- oxlint ----------

/// `oxlint --format json -D <rule>... .`
///
/// `-D` forces each requested rule on at error severity so repo config cannot
/// silence a guard-required rule. Findings are attributed by normalized rule
/// code (`eslint(no-unused-vars)` -> `eslint/no-unused-vars`); diagnostics
/// for unrequested rules are ignored because they belong to the repository's
/// own lint configuration, not to this rule.
pub fn run_oxlint(
    binary: &Path,
    config: &Value,
    index_dir: &Path,
    cfg_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<Vec<Finding>, String> {
    let rules = string_list(config, "rules")?;
    let mut args: Vec<String> = vec!["--format".into(), "json".into()];
    for r in &rules {
        args.push("--deny".into());
        args.push(r.clone());
    }
    if let Some(override_cfg) = config.get("config") {
        // An inline config object replaces config discovery for this run.
        // It is written under the scratch config dir, never into the index.
        let file = cfg_dir.join("oxlint.json");
        std::fs::write(&file, serde_json::to_string_pretty(override_cfg).unwrap())
            .map_err(|e| format!("oxlint config write: {e}"))?;
        args.push("--config".into());
        args.push(file.to_string_lossy().into_owned());
    }
    args.push(".".into());
    let out = run_process(binary, &args, index_dir, timeout, path_env)?;
    let json = parse_json_stdout(&out, "oxlint")?;
    let diagnostics = json
        .get("diagnostics")
        .and_then(Value::as_array)
        .ok_or_else(|| "oxlint output missing `diagnostics` array".to_string())?;
    Ok(diagnostics
        .iter()
        .filter_map(|d| {
            let code = normalize_oxlint_code(d.get("code")?.as_str()?)?;
            if !rules.iter().any(|r| rule_matches(r, &code)) {
                return None;
            }
            Some(Finding {
                path: d
                    .get("filename")
                    .and_then(Value::as_str)
                    .map(|f| f.trim_start_matches("./").to_string()),
                code,
                message: d
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            })
        })
        .collect())
}

fn normalize_oxlint_code(code: &str) -> Option<String> {
    // "eslint(no-unused-vars)" -> "eslint/no-unused-vars"
    if let Some(open) = code.find('(')
        && code.ends_with(')')
    {
        return Some(format!(
            "{}/{}",
            &code[..open],
            &code[open + 1..code.len() - 1]
        ));
    }
    Some(code.to_string())
}

// ---------- biome ----------

/// `biome lint --config-path <generated> --reporter=json --max-diagnostics=none .`
///
/// Biome has no per-rule CLI flags, so the adapter generates a minimal config
/// that enables exactly the requested rules at `error` severity. This keeps
/// guard-required rules immune to repository config while leaving analysis to
/// the tool. The generated file lives in the scratch config dir.
pub fn run_biome(
    binary: &Path,
    config: &Value,
    index_dir: &Path,
    cfg_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<Vec<Finding>, String> {
    let rules = string_list(config, "rules")?;
    let mut rule_map = serde_json::Map::new();
    for r in &rules {
        // Accept "lint/group/rule", "group/rule", or bare "group" is invalid.
        let trimmed = r.strip_prefix("lint/").unwrap_or(r);
        let (group, name) = trimmed
            .split_once('/')
            .ok_or_else(|| format!("biome rule `{r}` must be `group/rule`"))?;
        let entry = rule_map
            .entry(group.to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        entry
            .as_object_mut()
            .unwrap()
            .insert(name.to_string(), Value::String("error".into()));
    }
    let generated = serde_json::json!({
        "linter": { "enabled": true, "rules": Value::Object(rule_map) }
    });
    let cfg_file = cfg_dir.join("biome.json");
    std::fs::write(&cfg_file, serde_json::to_string_pretty(&generated).unwrap())
        .map_err(|e| format!("biome config write: {e}"))?;

    let args = vec![
        "lint".to_string(),
        "--config-path".to_string(),
        cfg_file.to_string_lossy().into_owned(),
        "--reporter=json".to_string(),
        "--max-diagnostics=none".to_string(),
        ".".to_string(),
    ];
    let out = run_process(binary, &args, index_dir, timeout, path_env)?;
    let json = parse_json_stdout(&out, "biome")?;
    let diagnostics = json
        .get("diagnostics")
        .and_then(Value::as_array)
        .ok_or_else(|| "biome output missing `diagnostics` array".to_string())?;
    Ok(diagnostics
        .iter()
        .filter_map(|d| {
            let category = d.get("category")?.as_str()?;
            let cat = category.strip_prefix("lint/").unwrap_or(category);
            if !rules.iter().any(|r| {
                let t = r.strip_prefix("lint/").unwrap_or(r);
                cat == t || cat.starts_with(&format!("{t}/"))
            }) {
                return None;
            }
            let path = d
                .pointer("/location/path")
                .and_then(Value::as_str)
                .map(|p| p.trim_start_matches("./").to_string());
            Some(Finding {
                path,
                code: category.to_string(),
                message: d
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            })
        })
        .collect())
}

// ---------- knip ----------

/// `knip --reporter json --no-config-hints [--include <types>]`
///
/// Issue types select which problem classes count; findings are keyed by the
/// file that owns the issue. Repository `package.json`/`knip.json` inside the
/// materialized index provide project configuration.
pub fn run_knip(
    binary: &Path,
    config: &Value,
    index_dir: &Path,
    cfg_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<Vec<Finding>, String> {
    let mut args: Vec<String> = vec![
        "--reporter".into(),
        "json".into(),
        "--no-config-hints".into(),
    ];
    if let Some(types) = config.get("issue_types").and_then(Value::as_array) {
        let joined = types
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(",");
        args.push("--include".into());
        args.push(joined);
    }
    if let Some(override_cfg) = config.get("config") {
        let file = cfg_dir.join("knip.json");
        std::fs::write(&file, serde_json::to_string_pretty(override_cfg).unwrap())
            .map_err(|e| format!("knip config write: {e}"))?;
        args.push("--config".into());
        args.push(file.to_string_lossy().into_owned());
    }
    let out = run_process(binary, &args, index_dir, timeout, path_env)?;
    let json = parse_json_stdout(&out, "knip")?;
    let issues = json
        .get("issues")
        .and_then(Value::as_array)
        .ok_or_else(|| "knip output missing `issues` array".to_string())?;
    Ok(issues
        .iter()
        .filter_map(|issue| {
            let file = issue.get("file")?.as_str()?;
            // Collect the concrete issue entries across requested types.
            // `cycles` entries are arrays of file lists; everything else is
            // an array of names or objects.
            let mut details = Vec::new();
            for (key, value) in issue.as_object()? {
                if matches!(
                    key.as_str(),
                    "file"
                        | "binaries"
                        | "catalog"
                        | "catalogReferences"
                        | "devDependencies"
                        | "duplicates"
                        | "optionalPeerDependencies"
                        | "subpaths"
                        | "unlisted"
                        | "unresolved"
                        | "namespaceMembers"
                        | "enumMembers"
                        | "nsExports"
                        | "nsTypes"
                ) {
                    continue;
                }
                match value {
                    Value::Array(arr) => {
                        for item in arr {
                            details.push(format!("{key}: {}", item_label(item)));
                        }
                    }
                    Value::Object(obj) if !obj.is_empty() => {
                        details.push(format!(
                            "{key}: {}",
                            serde_json::to_string(&Value::Object(obj.clone())).unwrap_or_default()
                        ));
                    }
                    _ => {}
                }
            }
            if details.is_empty() {
                return None;
            }
            Some(Finding {
                path: Some(file.trim_start_matches("./").to_string()),
                code: "knip".to_string(),
                message: details.join("; "),
            })
        })
        .collect())
}

fn item_label(item: &Value) -> String {
    item.as_str()
        .map(str::to_string)
        .or_else(|| item.get("name").and_then(Value::as_str).map(str::to_string))
        .or_else(|| serde_json::to_string(item).ok())
        .unwrap_or_default()
}

// ---------- ast-grep ----------

/// `ast-grep scan -c <sgconfig> --json=stream <index_dir>`
///
/// Rule objects from the catalog are written as individual YAML files under
/// a generated `sgconfig.yml` `ruleDirs` project. They are not passed via
/// `--inline-rules`: the inline payload is a multi-line YAML string, and
/// argv transport through the runtime's batch-file handling on Windows
/// rejects arguments it cannot represent. File paths are always safe argv
/// on every platform.
///
/// `cfg_dir` is the runner's per-run scratch config dir; the generated
/// project lives in a uniquely named subdirectory that is removed on every
/// exit path, so parallel batches and crashed predecessors never share or
/// leak rule files.
pub fn run_ast_grep(
    binary: &Path,
    config: &Value,
    index_dir: &Path,
    cfg_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<Vec<Finding>, String> {
    let rules = config
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| "ast-grep config requires rules array".to_string())?;
    let work = cfg_dir.join(format!(
        "ast-grep-{}-{}",
        std::process::id(),
        AST_GREP_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _cleanup = ScratchDir::create(&work)?;
    let rules_dir = work.join("rules");
    std::fs::create_dir_all(&rules_dir).map_err(|e| format!("ast-grep rules dir create: {e}"))?;
    for (i, rule) in rules.iter().enumerate() {
        let mut doc = rule.clone();
        // Ensure every rule reports at error severity so `--min-severity` is
        // never needed; matches are violations regardless of severity.
        if let Some(obj) = doc.as_object_mut() {
            obj.entry("severity".to_string())
                .or_insert(Value::String("error".into()));
        }
        let yaml = serde_yml::to_string(&doc).map_err(|e| format!("ast-grep rule yaml: {e}"))?;
        std::fs::write(rules_dir.join(format!("rule-{i}.yml")), yaml)
            .map_err(|e| format!("ast-grep rule write: {e}"))?;
    }
    let config_path = work.join("sgconfig.yml");
    std::fs::write(&config_path, generated_sgconfig(index_dir)?)
        .map_err(|e| format!("ast-grep config write: {e}"))?;
    let args = vec![
        "scan".to_string(),
        "-c".to_string(),
        config_path.to_string_lossy().into_owned(),
        // Project scans also report `unused-suppression` hints for
        // `ast-grep-ignore` comments that name rules outside this partial
        // rule set. Those suppressions may be valid for the repository's
        // own ast-grep project, so the diagnostic is not a guard finding.
        "--off=unused-suppression".to_string(),
        "--json=stream".to_string(),
        ".".to_string(),
    ];
    let out = run_process(binary, &args, index_dir, timeout, path_env)?;
    // ast-grep's exit contract: 0 = clean, 1 = error-level findings reported
    // on stdout as a JSON stream, every other status (6, 8, ...) is a tool
    // failure. Diagnostics or partial output on a failure exit must never be
    // mistaken for findings, and a findings exit without a parseable report
    // fails closed rather than passing silently.
    match out.status.code() {
        Some(0) | Some(1) => {}
        code => {
            return Err(format!(
                "ast-grep failed (exit {}): {}",
                code.map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".into()),
                stderr_tail(&out)
            ));
        }
    }
    let text = stdout_string(&out)?;
    let mut findings = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line)
            .map_err(|e| format!("ast-grep output line unparseable: {e}; line: {line:.120}"))?;
        findings.push(Finding {
            path: v
                .get("file")
                .and_then(Value::as_str)
                .map(|f| relativize_reported_path(f, index_dir)),
            code: v
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            message: v
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
                .to_string(),
        });
    }
    if out.status.code() == Some(1) && findings.is_empty() {
        return Err("ast-grep reported a findings exit without any report entries".to_string());
    }
    Ok(findings)
}

/// Serialize the generated `sgconfig.yml`: our `ruleDirs` project plus the
/// index's own `languageGlobs` and `utilDirs`, if any.
///
/// `-c` replaces the project configuration ast-grep would otherwise
/// discover, so project settings from the materialized index's
/// `sgconfig.yml`/`sgconfig.yaml` must be carried over explicitly —
/// without `languageGlobs`, files with custom extensions silently leave
/// the scan set, and without `utilDirs`, rules referencing utility rules
/// via `matches:` fail to parse and the whole scan errors out (the
/// former `--inline-rules` path still read the project config). Only the
/// index is consulted, never the working tree. An existing but
/// unparseable project config fails closed: it indicates repository
/// configuration rot that the old code path would also have surfaced.
fn generated_sgconfig(index_dir: &Path) -> Result<String, String> {
    let mut doc = serde_yml::Mapping::new();
    doc.insert(
        "ruleDirs".to_string(),
        serde_yml::to_value(vec!["rules"]).map_err(|e| format!("ast-grep sgconfig: {e}"))?,
    );
    for name in ["sgconfig.yml", "sgconfig.yaml"] {
        let path = index_dir.join(name);
        if !path.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("ast-grep project config read {}: {e}", path.display()))?;
        let project: serde_yml::Value = serde_yml::from_str(&text).map_err(|e| {
            format!(
                "ast-grep project config {} unparseable: {e}",
                path.display()
            )
        })?;
        if let Some(globs) = project.get("languageGlobs") {
            doc.insert("languageGlobs".to_string(), globs.clone());
        }
        if let Some(util_dirs) = project
            .get("utilDirs")
            .and_then(serde_yml::Value::as_sequence)
        {
            // utilDirs are project-root-relative; the generated config
            // lives in the runner scratch, so rewrite each entry to an
            // absolute path under the materialized index. `..` segments
            // keep their meaning (resolved against index_dir exactly as
            // the project config resolved them against its own root).
            let resolved: Vec<serde_yml::Value> = util_dirs
                .iter()
                .map(|entry| match entry.as_str() {
                    Some(dir) => {
                        serde_yml::Value::String(index_dir.join(dir).to_string_lossy().into_owned())
                    }
                    None => entry.clone(),
                })
                .collect();
            doc.insert("utilDirs".to_string(), serde_yml::Value::Sequence(resolved));
        }
        break;
    }
    serde_yml::to_string(&serde_yml::Value::Mapping(doc))
        .map_err(|e| format!("ast-grep sgconfig serialize: {e}"))
}

/// A scratch directory removed on drop, on every exit path including early
/// `?` returns and timeouts.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn create(path: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(path).map_err(|e| format!("ast-grep scratch create: {e}"))?;
        Ok(Self(path.to_path_buf()))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Normalize a tool-reported path to a `/`-separated index-relative path.
/// Reports may be `./`-prefixed, absolute under the materialized index, or
/// OS-separated. On Windows `\` is a path separator (and `\\?\` verbatim
/// prefixes may appear); on Unix a backslash is a legal filename character
/// and is preserved verbatim so distinct index entries never merge.
fn relativize_reported_path(file: &str, index_dir: &Path) -> String {
    #[cfg(windows)]
    let p = {
        let mut p = file.replace('\\', "/");
        for prefix in ["//?/", "//./"] {
            if let Some(rest) = p.strip_prefix(prefix) {
                p = rest.to_string();
                break;
            }
        }
        p
    };
    #[cfg(not(windows))]
    let p = file.to_string();
    let mut p = p.trim_start_matches("./").to_string();
    #[cfg(windows)]
    let index = index_dir.to_string_lossy().replace('\\', "/");
    #[cfg(not(windows))]
    let index = index_dir.to_string_lossy().into_owned();
    let index = index.trim_end_matches('/');
    if let Some(rest) = p.strip_prefix(index)
        && let Some(rel) = rest.strip_prefix('/')
    {
        p = rel.to_string();
    }
    p
}

// ---------- clippy ----------

/// `cargo clippy --offline --all-targets --message-format=json --manifest-path
/// <workspace>/Cargo.toml -- -D <lint>...`
///
/// Runs once per Cargo workspace discovered in the index, not only at the
/// index root: repositories whose Rust code lives in subdirectories
/// (`rust/`, `tools/` etc.) previously failed closed on "could not find
/// `Cargo.toml`" because the probe and the lint both assumed a root
/// manifest (issue #69). Each run keeps the index root as cwd so tool
/// env resolution (`MISE_CD`, trusted config paths, ancestor markers)
/// is unchanged; `--manifest-path` selects the workspace instead.
///
/// `--offline` guarantees no network access; repositories whose
/// dependencies are not already cached fail closed with a diagnostic.
///
/// `target_dir`, when resolved, is exported as `CARGO_TARGET_DIR` so the
/// materialized index — whose path changes every run — reuses dependency
/// build artifacts instead of recompiling the registry on every check
/// (issue #59). The caller guarantees the dir is machine-local and
/// worktree-scoped; cargo fingerprints keep toolchain/manifest changes
/// correct inside it.
///
/// A workspace manifest with zero members has no Rust targets to lint;
/// `cargo metadata --no-deps` reports `packages: []` and that workspace
/// is skipped (issue #61). Probe failures are ignored once at least one
/// workspace resolves, so a deliberately broken fixture manifest cannot
/// turn into a new diagnostic; when manifests exist but *no* probe
/// succeeds the check fails closed as before.
pub fn run_clippy(
    binary: &Path,
    config: &Value,
    index_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
    target_dir: Option<&Path>,
) -> Result<Vec<Finding>, String> {
    let lints = string_list(config, "lints")?;
    let scan = scan_cargo_workspaces(binary, index_dir, timeout, path_env);
    if scan.workspaces.is_empty() {
        if scan.saw_manifest && !scan.saw_success {
            return Err("cargo metadata failed for every Cargo.toml in the index".to_string());
        }
        return Ok(Vec::new());
    }
    let index_canon = canonicalize(index_dir);
    let mut findings = Vec::new();
    for workspace in &scan.workspaces {
        findings.extend(run_clippy_workspace(
            binary,
            &lints,
            index_dir,
            &index_canon,
            workspace,
            timeout,
            path_env,
            target_dir,
        )?);
    }
    Ok(findings)
}

/// One linted workspace: canonical root dir plus its path relative to the
/// canonical index root (empty when the workspace sits at the index root).
struct CargoWorkspace {
    root: PathBuf,
    root_rel: PathBuf,
}

struct WorkspaceScan {
    workspaces: Vec<CargoWorkspace>,
    saw_manifest: bool,
    saw_success: bool,
}

/// Enumerate every `Cargo.toml` in the materialized index and resolve each
/// manifest's workspace via `cargo metadata --no-deps --offline`. Probes
/// that fail are skipped; dedup happens on the canonical `workspace_root`
/// so member manifests collapse into their workspace root.
fn scan_cargo_workspaces(
    binary: &Path,
    index_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
) -> WorkspaceScan {
    let index_canon = canonicalize(index_dir);
    let mut manifest_dirs = Vec::new();
    collect_manifest_dirs(index_dir, &mut manifest_dirs);
    manifest_dirs.sort();
    manifest_dirs.dedup();

    let mut scan = WorkspaceScan {
        workspaces: Vec::new(),
        saw_manifest: !manifest_dirs.is_empty(),
        saw_success: false,
    };
    let mut seen = std::collections::HashSet::new();
    for dir in manifest_dirs {
        // `vendor/` trees hold third-party sources consumed as path
        // dependencies (e.g. patched upstream crates). They are not the
        // repository's own lint debt and frequently cannot build
        // standalone under `--all-targets`, so they are never linted.
        if dir.components().any(|c| c.as_os_str() == "vendor") {
            continue;
        }
        let out = match run_process(
            binary,
            &[
                "metadata".into(),
                "--no-deps".into(),
                "--offline".into(),
                "--format-version".into(),
                "1".into(),
            ],
            &dir,
            timeout,
            path_env,
        ) {
            Ok(out) if out.status.success() => out,
            _ => continue,
        };
        let Ok(text) = stdout_string(&out) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(text.trim()) else {
            continue;
        };
        scan.saw_success = true;
        let Some(workspace_root) = v
            .get("workspace_root")
            .and_then(Value::as_str)
            .map(PathBuf::from)
        else {
            continue;
        };
        let root = canonicalize(&workspace_root);
        if !root.starts_with(&index_canon) || !seen.insert(root.clone()) {
            continue;
        }
        let memberless = v
            .get("packages")
            .and_then(Value::as_array)
            .is_some_and(|packages| packages.is_empty());
        if memberless {
            continue;
        }
        let root_rel = root
            .strip_prefix(&index_canon)
            .unwrap_or(&root)
            .to_path_buf();
        scan.workspaces.push(CargoWorkspace { root, root_rel });
    }
    scan.workspaces.sort_by(|a, b| a.root_rel.cmp(&b.root_rel));
    scan
}

/// Filesystem walk for `Cargo.toml` manifests; the materialized index is a
/// plain tree (no `.git`, no build output) so a full walk is bounded.
fn collect_manifest_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_manifest_dirs(&path, out);
        } else if path.file_name().is_some_and(|n| n == "Cargo.toml")
            && let Some(parent) = path.parent()
        {
            out.push(parent.to_path_buf());
        }
    }
}

fn canonicalize(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// `cargo clippy` for a single resolved workspace. `work_dir` stays the
/// index root so version-manager env and ancestor checks see the same
/// config root as every other adapter; `--manifest-path` points cargo at
/// the workspace. Findings are re-anchored from workspace-root-relative
/// `file_name`s to index-relative paths.
#[allow(clippy::too_many_arguments)]
fn run_clippy_workspace(
    binary: &Path,
    lints: &[String],
    index_dir: &Path,
    index_canon: &Path,
    workspace: &CargoWorkspace,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
    target_dir: Option<&Path>,
) -> Result<Vec<Finding>, String> {
    let mut args: Vec<String> = vec![
        "clippy".into(),
        "--offline".into(),
        "--all-targets".into(),
        "--message-format=json".into(),
        "--manifest-path".into(),
        workspace
            .root
            .join("Cargo.toml")
            .to_string_lossy()
            .into_owned(),
    ];
    args.push("--".into());
    for l in lints {
        args.push("-D".into());
        args.push(l.clone());
    }
    let target_env: Vec<(&str, &str)> = target_dir
        .and_then(|dir| dir.to_str().map(|dir| ("CARGO_TARGET_DIR", dir)))
        .into_iter()
        .collect();
    let out = run_process_with_env(binary, &args, index_dir, timeout, path_env, &target_env)?;
    let text = stdout_string(&out)?;
    let mut findings = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue, // cargo emits non-JSON noise on some versions
        };
        if v.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let msg = &v["message"];
        let code = msg
            .pointer("/code/code")
            .and_then(Value::as_str)
            .unwrap_or("");
        if code.is_empty() || !lints.iter().any(|l| lint_matches(l, code)) {
            continue;
        }
        let level = msg.get("level").and_then(Value::as_str).unwrap_or("");
        if !matches!(level, "warning" | "error" | "failure-note") {
            continue;
        }
        let path = msg
            .get("spans")
            .and_then(Value::as_array)
            .and_then(|s| s.first())
            .and_then(|s| s.get("file_name"))
            .and_then(Value::as_str)
            .map(|f| {
                let f = f.trim_start_matches("./");
                let p = Path::new(f);
                if p.is_absolute() {
                    return p
                        .strip_prefix(index_canon)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .into_owned();
                }
                workspace.root_rel.join(p).to_string_lossy().into_owned()
            });
        findings.push(Finding {
            path,
            code: code.to_string(),
            message: msg
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    // cargo/clippy hard failures (offline resolution failure, broken
    // manifest) surface as diagnostics: nonzero exit with no parseable
    // lint output.
    if !out.status.success() && findings.is_empty() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let meaningful: Vec<&str> = stderr.lines().filter(|l| !l.trim().is_empty()).collect();
        if let Some(last) = meaningful.last() {
            return Err(format!("cargo clippy failed: {last}"));
        }
    }
    Ok(findings)
}

fn lint_matches(requested: &str, code: &str) -> bool {
    if code == requested {
        return true;
    }
    // `clippy::all` is the group containing every clippy lint.
    if requested == "clippy::all" && code.starts_with("clippy::") {
        return true;
    }
    // Group requests like `clippy::pedantic` cover `clippy::pedantic::*`.
    code.starts_with(&format!("{requested}::"))
}

// ---------- shared ----------

fn string_list(config: &Value, key: &str) -> Result<Vec<String>, String> {
    config
        .get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .ok_or_else(|| format!("adapter config requires `{key}` array"))
}

/// Does a requested rule cover a normalized finding code?
/// Exact match, or the request is a category prefix (`eslint` covers
/// `eslint/no-unused-vars`).
pub fn rule_matches(requested: &str, code: &str) -> bool {
    code == requested
        || code
            .strip_prefix(requested)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Unused import guard for PathBuf in older layouts.
#[allow(dead_code)]
fn _pathbuf(_: PathBuf) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Unique scratch dir under the OS temp dir, removed on drop.
    struct Tmp(PathBuf);

    impl Tmp {
        fn new(tag: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("guard-tools-test-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Write an `ast-grep` stub: `body` is the whole script/batch file that
    /// `scan ...` invocations execute.
    fn stub_ast_grep(dir: &Path, body_unix: &str, body_win: &str) -> PathBuf {
        let _ = (body_unix, body_win);
        #[cfg(unix)]
        {
            let p = dir.join("ast-grep");
            std::fs::write(&p, format!("#!/bin/sh\n{body_unix}\n")).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        }
        #[cfg(windows)]
        {
            let p = dir.join("ast-grep.cmd");
            std::fs::write(&p, format!("@echo off\r\n{body_win}\r\n")).unwrap();
            p
        }
    }

    fn ast_grep_config() -> Value {
        json!({"rules":[{"id":"r1","language":"TypeScript","rule":{"kind":"program"}}]})
    }

    /// Leftover `ast-grep-*` projects under `cfg_dir` must be empty after
    /// every run, including error exits.
    fn assert_no_scratch_leftovers(cfg_dir: &Path) {
        let leftovers: Vec<_> = std::fs::read_dir(cfg_dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with("ast-grep-"))
                    .collect()
            })
            .unwrap_or_default();
        assert!(leftovers.is_empty(), "scratch leftovers: {leftovers:?}");
    }

    #[test]
    fn ast_grep_scratch_project_is_removed_on_every_exit_path() {
        let tmp = Tmp::new("scratch");
        let index = tmp.0.join("index");
        std::fs::create_dir_all(&index).unwrap();
        let cfg_dir = tmp.0.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let bin_dir = tmp.0.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();

        // (unix body, windows body, expected result kind)
        let cases: &[(&str, &str, &str)] = &[
            ("exit 0", "exit /b 0", "ok-empty"),
            (
                "printf '%s\n' '{\"file\":\"src/a.ts\",\"ruleId\":\"r1\",\"text\":\"hit\"}'; exit 1",
                "echo {\"file\":\"src/a.ts\",\"ruleId\":\"r1\",\"text\":\"hit\"}& exit /b 1",
                "ok-findings",
            ),
            ("echo boom >&2; exit 8", "echo boom 1>&2& exit /b 8", "err"),
            (
                "printf '%s\n' '{\"file\":\"src/a.ts\",\"ruleId\":\"r1\",\"text\":\"hit\"}'; echo boom >&2; exit 8",
                "echo {\"file\":\"src/a.ts\",\"ruleId\":\"r1\",\"text\":\"hit\"}& echo boom 1>&2& exit /b 8",
                "err-partial-stdout",
            ),
            ("exit 1", "exit /b 1", "err-empty-report"),
            (
                "echo 'not json'; exit 0",
                "echo not-json& exit /b 0",
                "err-unparseable",
            ),
        ];
        for (i, (body_u, body_w, expect)) in cases.iter().enumerate() {
            // Overwrite the same stub path per case; each run_ast_grep call
            // spawns it fresh.
            let bin = stub_ast_grep(&bin_dir, body_u, body_w);
            let res = run_ast_grep(
                &bin,
                &ast_grep_config(),
                &index,
                &cfg_dir,
                Duration::from_secs(10),
                None,
            );
            assert_no_scratch_leftovers(&cfg_dir);
            match *expect {
                "ok-empty" => assert!(res.unwrap().is_empty(), "case {i}"),
                "ok-findings" => {
                    let findings = res.unwrap_or_else(|e| panic!("case {i}: {e}"));
                    assert_eq!(findings.len(), 1, "case {i}");
                    assert_eq!(findings[0].path.as_deref(), Some("src/a.ts"), "case {i}");
                }
                "err" | "err-partial-stdout" | "err-empty-report" | "err-unparseable" => {
                    assert!(res.is_err(), "case {i} expected error, got {res:?}");
                }
                _ => unreachable!(),
            }
        }

        // A config without a rules array fails before any scratch use.
        let bin = stub_ast_grep(&bin_dir, "exit 0", "exit /b 0");
        let err = run_ast_grep(
            &bin,
            &json!({}),
            &index,
            &cfg_dir,
            Duration::from_secs(10),
            None,
        )
        .unwrap_err();
        assert!(err.contains("rules"), "{err}");
        assert_no_scratch_leftovers(&cfg_dir);
    }

    #[test]
    fn relativize_reported_path_handles_tool_path_shapes() {
        #[cfg(unix)]
        {
            let idx = Path::new("/tmp/guard-idx");
            assert_eq!(relativize_reported_path("./src/a.ts", idx), "src/a.ts");
            assert_eq!(
                relativize_reported_path("/tmp/guard-idx/src/a.ts", idx),
                "src/a.ts"
            );
            // `\` is a legal Unix filename character and must be preserved.
            assert_eq!(
                relativize_reported_path("dir/weird\\name.ts", idx),
                "dir/weird\\name.ts"
            );
            // Prefix boundary: a sibling dir sharing the index prefix must
            // not be relativized.
            assert_eq!(
                relativize_reported_path("/tmp/guard-idx2/a.ts", idx),
                "/tmp/guard-idx2/a.ts"
            );
        }
        #[cfg(windows)]
        {
            let idx = Path::new("C:/repo/index");
            assert_eq!(relativize_reported_path("./src/a.ts", idx), "src/a.ts");
            assert_eq!(
                relativize_reported_path("src\\sub\\a.ts", idx),
                "src/sub/a.ts"
            );
            assert_eq!(
                relativize_reported_path("C:\\repo\\index\\src\\a.ts", idx),
                "src/a.ts"
            );
            // Verbatim prefixes collapse to the repo-relative path.
            assert_eq!(
                relativize_reported_path("\\\\?\\C:\\repo\\index\\src\\a.ts", idx),
                "src/a.ts"
            );
            assert_eq!(
                relativize_reported_path("\\\\.\\C:\\repo\\index\\src\\a.ts", idx),
                "src/a.ts"
            );
        }
    }
}
