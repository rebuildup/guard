//! Trusted command contracts for the `command` adapter.
//!
//! Rule files may only reference contract IDs; the argv, outputs, and workdir
//! live in `.guard/commands.json`, which must be tracked in the Git index so
//! the registry itself is part of the inspected snapshot. Commands run as argv
//! arrays inside the materialized index — never through a shell — so a rule
//! file cannot smuggle arbitrary shell execution.

use crate::index::{IndexSnapshot, read_blob};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Repo-relative path of the registry file inside the index.
pub const REGISTRY_PATH: &str = ".guard/commands.json";

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    schema_version: u32,
    #[serde(default)]
    commands: Vec<CommandContract>,
}

/// One registered generation/verification contract.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandContract {
    pub id: String,
    /// argv array; argv[0] is resolved on PATH. No shell interpolation.
    pub argv: Vec<String>,
    /// Repo-relative globs for outputs the command is expected to produce.
    /// After the run, each matched file is compared byte-for-byte with the
    /// index blob; drift or untracked output is a violation.
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

/// The loaded registry, keyed by contract ID.
#[derive(Debug, Default, Clone)]
pub struct CommandRegistry {
    pub commands: BTreeMap<String, CommandContract>,
}

impl CommandRegistry {
    pub fn get(&self, id: &str) -> Option<&CommandContract> {
        self.commands.get(id)
    }

    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }
}

/// Load `.guard/commands.json` from the index snapshot.
///
/// Returns `Ok(None)` when the file is not tracked. A tracked but unreadable or
/// invalid registry is an error: command contracts must fail closed.
pub fn load_registry(
    snapshot: &IndexSnapshot,
    repo_root: &Path,
) -> Result<Option<CommandRegistry>, String> {
    let Some(entry) = snapshot.entries.iter().find(|e| e.path == REGISTRY_PATH) else {
        return Ok(None);
    };
    let bytes = read_blob(repo_root, &entry.oid)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{REGISTRY_PATH} is not valid UTF-8"))?;
    let file: RegistryFile = serde_json::from_str(&text)
        .map_err(|e| format!("{REGISTRY_PATH} schema violation: {e}"))?;
    if file.schema_version != 1 {
        return Err(format!(
            "{REGISTRY_PATH}: unsupported schema_version {}",
            file.schema_version
        ));
    }
    let mut commands = BTreeMap::new();
    for c in file.commands {
        if c.id.is_empty() {
            return Err(format!("{REGISTRY_PATH}: command id must be non-empty"));
        }
        if c.argv.is_empty() || c.argv.iter().any(|a| a.is_empty()) {
            return Err(format!(
                "{REGISTRY_PATH}: command `{}` needs a non-empty argv",
                c.id
            ));
        }
        if commands.insert(c.id.clone(), c).is_some() {
            return Err(format!("{REGISTRY_PATH}: duplicate command id"));
        }
    }
    Ok(Some(CommandRegistry { commands }))
}

/// A drift finding for one output path.
#[derive(Debug)]
pub struct DriftFinding {
    pub path: String,
    pub detail: String,
}

/// Run one registered contract inside the materialized index and compare its
/// declared outputs against the index blobs.
///
/// The command sees only index content: the materialized directory contains no
/// `.git`, no unstaged edits, and no untracked files. A non-zero exit, timeout,
/// or spawn failure is an `Err` (check failure), not a violation.
pub fn run_contract(
    contract: &CommandContract,
    snapshot: &IndexSnapshot,
    repo_root: &Path,
    materialized: &Path,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<Vec<DriftFinding>, String> {
    let program = resolve_on_path(&contract.argv[0], path_env).ok_or_else(|| {
        format!(
            "command `{}`: executable `{}` not found on PATH",
            contract.id, contract.argv[0]
        )
    })?;
    let timeout = contract
        .timeout_seconds
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_TIMEOUT);

    let mut cmd = tool_command(&program, &contract.argv[1..]);
    cmd.current_dir(materialized)
        .stdin(std::process::Stdio::null());
    configure_tool_env(&mut cmd, &program, materialized);
    if let Some(p) = path_env {
        cmd.env("PATH", p);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("command `{}` failed to start: {e}", contract.id))?;

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "command `{}` timed out after {}s",
                    contract.id,
                    timeout.as_secs()
                ));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("command `{}` wait failed: {e}", contract.id));
            }
        }
    };
    if !status.success() {
        return Err(format!(
            "command `{}` exited with {}",
            contract.id,
            status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        ));
    }

    compare_outputs(contract, snapshot, repo_root, materialized)
}

fn compare_outputs(
    contract: &CommandContract,
    snapshot: &IndexSnapshot,
    repo_root: &Path,
    materialized: &Path,
) -> Result<Vec<DriftFinding>, String> {
    let mut findings = Vec::new();
    let index_by_path: BTreeMap<&str, &crate::index::IndexEntry> = snapshot
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e))
        .collect();

    for pattern in &contract.outputs {
        let glob = globset::GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .map_err(|e| {
                format!(
                    "command `{}`: invalid output glob `{pattern}`: {e}",
                    contract.id
                )
            })?;
        let matched: Vec<&str> = index_by_path
            .keys()
            .copied()
            .filter(|p| glob.compile_matcher().is_match(p))
            .collect();
        for path in matched {
            let entry = index_by_path[path];
            let on_disk = materialized.join(path);
            let produced = std::fs::read(&on_disk).map_err(|e| {
                format!("command `{}`: cannot read output {path}: {e}", contract.id)
            })?;
            let expected = read_blob(repo_root, &entry.oid)?;
            if produced != expected {
                findings.push(DriftFinding {
                    path: path.to_string(),
                    detail: format!("output `{path}` differs from the registered generator result"),
                });
            }
        }
        // Outputs the generator produced that the index does not track are drift too.
        for entry in walk_files(materialized) {
            let rel = entry
                .strip_prefix(materialized)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if glob.compile_matcher().is_match(&rel) && !index_by_path.contains_key(rel.as_str()) {
                findings.push(DriftFinding {
                    path: rel,
                    detail: "generator produced an output that is not tracked in the index"
                        .to_string(),
                });
            }
        }
    }
    Ok(findings)
}

fn walk_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// Apply the sandbox environment every guard-spawned tool process receives.
///
/// `config_root` is the materialized index: version managers resolve
/// toolchains from index content plus trusted machine-global configuration,
/// never from the working tree or untracked files. Managers are also barred
/// from installing or fetching at check time — a missing tool or toolchain
/// fails closed instead of touching the network.
pub fn configure_tool_env(cmd: &mut Command, program: &Path, config_root: &Path) {
    // rustup proxies auto-install missing toolchains and components;
    // `RUSTUP_AUTO_INSTALL=0` makes them fail closed instead.
    cmd.env("RUSTUP_AUTO_INSTALL", "0");
    if crate::adapters::identity::is_mise_shim(program) {
        // mise discovers project config by walking up from MISE_CD; pointing
        // it at the materialized index removes the working tree from
        // discovery. Ancestors of the index itself (shared temp dirs) are
        // guarded separately: `ExternalRunner` rejects execution when project
        // markers exist there.
        cmd.env("MISE_CD", config_root);
        // The materialized index is the sanctioned config root: its content is
        // exactly the staged Git index, so tool entries that require trust
        // (e.g. non-scalar tool specs with backend options) must resolve.
        // Trust is per config root path and the index path changes every
        // run, so it is granted per-process rather than recorded globally.
        // The ambient value is preserved by appending, not replacing.
        let mut trusted = std::env::var_os("MISE_TRUSTED_CONFIG_PATHS")
            .map(|v| std::env::split_paths(&v).collect::<Vec<_>>())
            .unwrap_or_default();
        trusted.push(config_root.to_path_buf());
        if let Ok(joined) = std::env::join_paths(trusted) {
            cmd.env("MISE_TRUSTED_CONFIG_PATHS", joined);
        }
        cmd.env("MISE_AUTO_INSTALL", "false");
        cmd.env("MISE_EXEC_AUTO_INSTALL", "false");
        cmd.env("MISE_TASK_RUN_AUTO_INSTALL", "false");
        cmd.env("MISE_NOT_FOUND_AUTO_INSTALL", "false");
        // An ambient config-file override would bypass index discovery.
        cmd.env_remove("MISE_CONFIG_FILE");
    }
}

/// Resolve an executable name on the given PATH (or the process PATH).
pub fn resolve_on_path(name: &str, path_env: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let path = path_env
        .map(|p| p.to_os_string())
        .unwrap_or_else(|| std::env::var_os("PATH").unwrap_or_default());
    for dir in std::env::split_paths(&path) {
        #[cfg(windows)]
        {
            // PATHEXT-style resolution first: an extensionless file on
            // Windows is usually a shell shim (mise/npm `.bin` entries),
            // which CreateProcess cannot execute (os error 193).
            for ext in [".exe", ".com", ".cmd", ".bat"] {
                let c = dir.join(format!("{name}{ext}"));
                if c.is_file() {
                    return Some(c);
                }
            }
        }
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Build a `Command` for `program` plus `args`. On Windows, `.cmd`/`.bat`
/// shims (npm/mise `.bin` entries) cannot be spawned directly by
/// CreateProcess, so they are routed through `cmd /c`.
pub fn tool_command(program: &Path, args: &[String]) -> Command {
    #[cfg(windows)]
    if matches!(
        program.extension().and_then(|e| e.to_str()),
        Some("cmd" | "bat")
    ) {
        let mut cmd = Command::new("cmd");
        cmd.arg("/d").arg("/s").arg("/c").arg(program).args(args);
        return cmd;
    }
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.is_file()
        && p.metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}
