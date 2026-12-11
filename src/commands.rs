//! Trusted command contracts for the `command` adapter.
//!
//! Rule files may only reference contract IDs; the argv, outputs, and workdir
//! live in `.guard/commands.json`, which must be tracked in the Git index so
//! the registry itself is part of the inspected snapshot. Commands run as argv
//! arrays inside the materialized index — never through an explicit shell —
//! so a rule file cannot smuggle arbitrary shell execution. On Windows the
//! Rust runtime executes `.bat`/`.cmd` shims through `cmd.exe` itself with
//! validated argument escaping and refuses arguments that cannot be
//! represented (e.g. embedded newlines), which is the only safe way to run
//! npm/mise batch shims; guard adds no shell mediation of its own.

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

    // `Command::new` on a `.bat`/`.cmd` shim is handled by the Rust runtime:
    // it routes the spawn through `cmd.exe` with validated escaping, so
    // argv reaches the shim unchanged and unrepresentable arguments (e.g.
    // newlines) fail the spawn explicitly instead of being re-parsed.
    let mut cmd = Command::new(&program);
    cmd.args(&contract.argv[1..])
        .current_dir(materialized)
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

/// Resolve `name` to an executable path.
///
/// Resolution contract:
/// - An absolute path is used literally (it must name an existing file).
/// - A bare name (no path separator) is searched on `PATH` in order. On
///   Windows each directory is probed with the PATHEXT extensions —
///   `.COM;.EXE;.BAT;.CMD` by default, restricted to those executable
///   kinds — before the bare name, matching shell resolution order and
///   skipping extensionless shell shims that `CreateProcess` cannot run
///   (os error 193). Names that already carry an extension are matched
///   literally, without PATHEXT probing.
/// - A relative path containing a separator keeps the legacy behavior of
///   being joined under each `PATH` directory (so `PATH=.` still resolves
///   `./tool`); prefer bare names or absolute paths in contracts.
pub fn resolve_on_path(name: &str, path_env: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    resolve_on_path_with_pathext(name, path_env, pathext_env().as_deref())
}

/// `resolve_on_path` with an explicit PATHEXT value. Tests inject the
/// extension order instead of mutating process-wide environment, which
/// would race parallel tests and depend on the developer machine's
/// configuration.
#[cfg_attr(not(windows), allow(unused_variables))]
fn resolve_on_path_with_pathext(
    name: &str,
    path_env: Option<&std::ffi::OsStr>,
    pathext: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let path = path_env
        .map(|p| p.to_os_string())
        .unwrap_or_else(|| std::env::var_os("PATH").unwrap_or_default());
    let explicit = Path::new(name);
    if explicit.is_absolute() {
        return is_executable(explicit).then(|| explicit.to_path_buf());
    }
    for dir in std::env::split_paths(&path) {
        #[cfg(windows)]
        {
            // PATHEXT-style resolution first: an extensionless file on
            // Windows is usually a shell shim (mise/npm `.bin` entries),
            // which CreateProcess cannot execute (os error 193).
            if explicit.extension().is_none() {
                for ext in pathext_extensions(pathext) {
                    let c = dir.join(format!("{name}{ext}"));
                    if c.is_file() {
                        return Some(c);
                    }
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

#[cfg(windows)]
fn pathext_env() -> Option<std::ffi::OsString> {
    std::env::var_os("PATHEXT")
}

#[cfg(not(windows))]
fn pathext_env() -> Option<std::ffi::OsString> {
    None
}

/// PATHEXT extensions guard will execute, in PATHEXT order. Only the
/// executable kinds guard spawns directly are kept; scriptable extensions
/// outside that set (`.VBS`, `.MSC`, ...) are never resolved. Falls back to
/// the Windows default order when PATHEXT is unset or yields nothing
/// usable.
#[cfg(windows)]
fn pathext_extensions(raw: Option<&std::ffi::OsStr>) -> Vec<String> {
    const FALLBACK: &[&str] = &[".COM", ".EXE", ".BAT", ".CMD"];
    let raw = raw.unwrap_or_else(|| std::ffi::OsStr::new(""));
    let exts: Vec<String> = std::env::split_paths(raw)
        .filter_map(|e| e.to_str().map(str::to_string))
        .filter(|e| {
            let up = e.to_ascii_uppercase();
            matches!(up.as_str(), ".COM" | ".EXE" | ".BAT" | ".CMD")
        })
        .collect();
    if exts.is_empty() {
        FALLBACK.iter().map(|s| s.to_string()).collect()
    } else {
        exts
    }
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

#[cfg(test)]
mod tests {
    use super::resolve_on_path;
    use std::path::{Path, PathBuf};

    /// Unique temp dir per test; removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "guard-resolve-test-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn write(&self, name: &str, executable: bool) -> PathBuf {
            let _ = executable;
            let p = self.join(name);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&p, b"x").unwrap();
            #[cfg(unix)]
            if executable {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn path_env(dirs: &[&Path]) -> std::ffi::OsString {
        std::env::join_paths(dirs.iter().copied()).unwrap()
    }

    #[test]
    fn bare_name_resolves_first_path_dir_wins() {
        let t = TempDir::new("order");
        let a = t.join("a");
        let b = t.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        t.write("a/tool", true);
        t.write("b/tool", true);
        let got = resolve_on_path("tool", Some(&path_env(&[&a, &b]))).unwrap();
        assert_eq!(got, a.join("tool"));
        // Reversed PATH order resolves the other directory.
        let got = resolve_on_path("tool", Some(&path_env(&[&b, &a]))).unwrap();
        assert_eq!(got, b.join("tool"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_skips_non_executable_and_uses_exact_name() {
        let t = TempDir::new("unix");
        let dir = t.join("bin");
        std::fs::create_dir_all(&dir).unwrap();
        // Non-executable file must not resolve.
        t.write("bin/tool", false);
        assert!(resolve_on_path("tool", Some(&path_env(&[&dir]))).is_none());
        // No extension probing on Unix: tool.sh is not `tool`.
        t.write("bin/tool.sh", true);
        assert!(resolve_on_path("tool", Some(&path_env(&[&dir]))).is_none());
        // Exact name with extension resolves.
        assert_eq!(
            resolve_on_path("tool.sh", Some(&path_env(&[&dir]))).unwrap(),
            dir.join("tool.sh")
        );
    }

    #[cfg(windows)]
    use super::resolve_on_path_with_pathext as resolve_with_pathext;

    /// Windows tests inject PATHEXT explicitly: the process environment's
    /// extension order is a valid but arbitrary machine setting and must
    /// not decide assertion outcomes.
    #[cfg(windows)]
    const DEFAULT_PATHEXT: &str = ".COM;.EXE;.BAT;.CMD";

    #[cfg(windows)]
    #[test]
    fn windows_pathext_resolution_skips_extensionless_shim() {
        let t = TempDir::new("pathext");
        let dir = t.join("bin");
        std::fs::create_dir_all(&dir).unwrap();
        // The mise/npm `.bin` layout: an extensionless shell shim next to
        // the real `.cmd` entry point. The shim must never win.
        t.write("bin/tool", true);
        t.write("bin/tool.cmd", true);
        let got = resolve_with_pathext(
            "tool",
            Some(&path_env(&[&dir])),
            Some(std::ffi::OsStr::new(DEFAULT_PATHEXT)),
        )
        .unwrap();
        // Windows filesystems are case-insensitive; the returned path keeps
        // the PATHEXT extension's casing, which is a valid path either way.
        assert_eq!(
            got.to_string_lossy().to_lowercase(),
            dir.join("tool.cmd").to_string_lossy().to_lowercase()
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_pathext_order_and_uppercase_extension() {
        let t = TempDir::new("pathext-order");
        let dir = t.join("bin");
        std::fs::create_dir_all(&dir).unwrap();
        // Default PATHEXT order is .COM;.EXE;.BAT;.CMD: .com beats .exe in
        // the same directory, and PATH precedence beats extension order
        // across directories.
        t.write("bin/tool.com", true);
        t.write("bin/tool.exe", true);
        t.write("bin/tool.bat", true);
        let other = t.join("other");
        std::fs::create_dir_all(&other).unwrap();
        t.write("other/tool.exe", true);
        let pe = std::ffi::OsStr::new(DEFAULT_PATHEXT);
        let got = resolve_with_pathext("tool", Some(&path_env(&[&dir, &other])), Some(pe)).unwrap();
        assert_eq!(
            got.to_string_lossy().to_lowercase(),
            dir.join("tool.com").to_string_lossy().to_lowercase()
        );
        let got = resolve_with_pathext("tool", Some(&path_env(&[&other, &dir])), Some(pe)).unwrap();
        assert_eq!(
            got.to_string_lossy().to_lowercase(),
            other.join("tool.exe").to_string_lossy().to_lowercase()
        );
        // A different valid PATHEXT order must be honored as configured:
        // .EXE first means tool.exe wins over tool.com in the same dir.
        let reordered = std::ffi::OsStr::new(".EXE;.CMD;.COM;.BAT");
        let got = resolve_with_pathext("tool", Some(&path_env(&[&dir])), Some(reordered)).unwrap();
        assert_eq!(
            got.to_string_lossy().to_lowercase(),
            dir.join("tool.exe").to_string_lossy().to_lowercase()
        );
        // Uppercase extension on disk resolves through the PATHEXT probe.
        let t2 = TempDir::new("upper");
        let d2 = t2.join("bin");
        std::fs::create_dir_all(&d2).unwrap();
        t2.write("bin/tool.CMD", true);
        let got = resolve_with_pathext("tool", Some(&path_env(&[&d2])), Some(pe)).unwrap();
        assert!(got.to_string_lossy().to_lowercase().ends_with("tool.cmd"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_extensioned_name_is_literal() {
        let t = TempDir::new("extname");
        let dir = t.join("bin");
        std::fs::create_dir_all(&dir).unwrap();
        // `tool.exe` must not be probed as `tool.exe.exe`/`tool.exe.cmd`.
        t.write("bin/tool.exe", true);
        t.write("bin/tool.exe.cmd", true);
        let got = resolve_with_pathext(
            "tool.exe",
            Some(&path_env(&[&dir])),
            Some(std::ffi::OsStr::new(DEFAULT_PATHEXT)),
        )
        .unwrap();
        assert_eq!(got, dir.join("tool.exe"));
    }

    #[test]
    fn absolute_path_resolves_without_path_search() {
        let t = TempDir::new("absolute");
        let tool = t.write("deep/nested/tool", true);
        // Not on PATH at all: the absolute path alone must resolve.
        let got = resolve_on_path(tool.to_str().unwrap(), Some(&path_env(&[]))).unwrap();
        assert_eq!(got, tool);
        // Missing absolute path does not resolve.
        let missing = t.join("deep/nested/missing");
        assert!(resolve_on_path(missing.to_str().unwrap(), None).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn unix_absolute_path_requires_executable_bit() {
        let t = TempDir::new("abs-nonexec");
        let tool = t.write("tool", false);
        assert!(resolve_on_path(tool.to_str().unwrap(), None).is_none());
    }
}
