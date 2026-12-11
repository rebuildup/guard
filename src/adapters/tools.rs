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

/// `ast-grep scan --inline-rules <yaml> --json=stream <index_dir>`
///
/// Rule objects from the catalog are serialized to YAML documents separated
/// by `---`, which is the only multi-rule input ast-grep accepts.
pub fn run_ast_grep(
    binary: &Path,
    config: &Value,
    index_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<Vec<Finding>, String> {
    let rules = config
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| "ast-grep config requires rules array".to_string())?;
    // Rules are passed as files, not `--inline-rules`: the inline payload is
    // a multi-line YAML string, and argv transport through `cmd /c` (the
    // only way to spawn npm `.cmd` shims on Windows) splits commands at
    // embedded newlines. File paths are always safe argv on every platform.
    let work = std::env::temp_dir().join(format!(
        "guard-ast-grep-{}-{}",
        std::process::id(),
        AST_GREP_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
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
    std::fs::write(&config_path, "ruleDirs:\n  - rules\n")
        .map_err(|e| format!("ast-grep config write: {e}"))?;
    let args = vec![
        "scan".to_string(),
        "-c".to_string(),
        config_path.to_string_lossy().into_owned(),
        "--json=stream".to_string(),
        ".".to_string(),
    ];
    let out = run_process(binary, &args, index_dir, timeout, path_env)?;
    let _ = std::fs::remove_dir_all(&work);
    if !out.status.success() && out.stdout.is_empty() {
        return Err(format!(
            "ast-grep failed (exit {}): {}",
            out.status,
            stderr_tail(&out)
        ));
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
            path: v.get("file").and_then(Value::as_str).map(|f| {
                f.trim_start_matches("./")
                    .trim_start_matches(&format!("{}/", index_dir.display()))
                    .to_string()
            }),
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
    Ok(findings)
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
