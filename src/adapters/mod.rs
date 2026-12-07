//! External checker adapters: run existing analyzers on the index snapshot.
//!
//! Adapters never reimplement analysis. They resolve the tool binary, verify
//! its version, execute it once per compatible `(adapter, config)` batch inside
//! a materialized index directory, normalize the report format, and map
//! findings back onto rule scopes. Missing tools, version mismatches,
//! timeouts, and unparseable output are diagnostics — never silent passes.
//!
//! Network access is not used: tools run with their normal offline behavior,
//! and `clippy` additionally passes `--offline` so dependency resolution never
//! reaches the network.

pub(crate) mod identity;
mod tools;

use crate::commands::{self, CommandRegistry};
use crate::index::{IndexSnapshot, materialize_index_into};
use crate::rule::loader::LoadedRule;
use crate::rule::model::AdapterId;
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// One normalized finding produced by an external tool.
#[derive(Debug, Clone)]
pub struct Finding {
    /// Repo-relative path, or `None` for whole-project findings.
    pub path: Option<String>,
    /// Tool rule/lint/issue identifier, when the report carries one.
    pub code: String,
    pub message: String,
}

/// Per-adapter execution specification.
struct ToolSpec {
    /// Candidate binary names, in preference order.
    binaries: &'static [&'static str],
    timeout: Duration,
    /// Extra argv appended for version probing.
    version_args: &'static [&'static str],
}

fn spec(adapter: AdapterId) -> ToolSpec {
    match adapter {
        AdapterId::Oxlint => ToolSpec {
            binaries: &["oxlint"],
            timeout: Duration::from_secs(120),
            version_args: &["--version"],
        },
        AdapterId::Biome => ToolSpec {
            binaries: &["biome"],
            timeout: Duration::from_secs(120),
            version_args: &["--version"],
        },
        AdapterId::Knip => ToolSpec {
            binaries: &["knip"],
            timeout: Duration::from_secs(300),
            version_args: &["--version"],
        },
        AdapterId::AstGrep => ToolSpec {
            binaries: &["ast-grep", "sg"],
            timeout: Duration::from_secs(120),
            version_args: &["--version"],
        },
        AdapterId::Clippy => ToolSpec {
            binaries: &["cargo"],
            timeout: Duration::from_secs(600),
            version_args: &["clippy", "--version"],
        },
        AdapterId::Command => ToolSpec {
            binaries: &[],
            timeout: Duration::from_secs(0),
            version_args: &[],
        },
    }
}

/// Runs external checks for a catalog against one index snapshot.
///
/// The materialized index and per-tool config files are created lazily on the
/// first external check and cleaned up on drop.
pub struct ExternalRunner<'a> {
    snapshot: &'a IndexSnapshot,
    /// Filesystem path of the repository toplevel (for git object access).
    repo_root: PathBuf,
    registry: Option<CommandRegistry>,
    /// PATH override for binary resolution and child processes (tests).
    path_env: Option<OsString>,
    /// Cargo target dir override for clippy (tests); `None` resolves
    /// `GUARD_CLIPPY_TARGET_DIR`, then `<git-dir>/guard/clippy-target`.
    clippy_target_dir: Option<PathBuf>,
    scratch: Option<PathBuf>,
    /// Scratch root override for tests; `None` uses the system temp dir.
    scratch_root: Option<PathBuf>,
    /// Ambient markers above the scratch dir, computed once per run.
    ambient: Option<identity::AmbientState>,
    /// Probed tool versions, keyed by adapter (one probe per tool per run).
    versions: std::collections::HashMap<AdapterId, String>,
    /// Command contract results shared across batches (one run per contract).
    command_results: std::collections::HashMap<String, Result<Vec<Finding>, String>>,
}

impl<'a> ExternalRunner<'a> {
    pub fn new(snapshot: &'a IndexSnapshot, registry: Option<CommandRegistry>) -> Self {
        Self {
            snapshot,
            repo_root: PathBuf::from(&snapshot.root),
            registry,
            path_env: None,
            clippy_target_dir: None,
            scratch: None,
            scratch_root: None,
            ambient: None,
            versions: std::collections::HashMap::new(),
            command_results: std::collections::HashMap::new(),
        }
    }

    /// Test hook: resolve tools and spawn children with a fixed PATH.
    pub fn with_path_env(mut self, path: OsString) -> Self {
        self.path_env = Some(path);
        self
    }

    /// Test hook: pin the clippy cargo target dir instead of resolving
    /// `GUARD_CLIPPY_TARGET_DIR` / `<git-dir>/guard/clippy-target`.
    pub fn with_clippy_target_dir(mut self, dir: PathBuf) -> Self {
        self.clippy_target_dir = Some(dir);
        self
    }

    /// Test hook: place the scratch dir under `root` instead of the system
    /// temp dir, so ancestor-isolation behavior can be exercised.
    pub fn with_scratch_root(mut self, root: PathBuf) -> Self {
        self.scratch_root = Some(root);
        self
    }

    fn scratch_dir(&mut self) -> Result<&Path, String> {
        if self.scratch.is_none() {
            let base = self.scratch_root.clone().unwrap_or_else(std::env::temp_dir);
            let dir = base.join(format!(
                "guard-ext-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            self.scratch = Some(dir);
        }
        Ok(self.scratch.as_ref().unwrap())
    }

    /// Ambient state above the scratch dir, computed once per run. Tool
    /// processes discover project config by walking up from the materialized
    /// index; markers in shared ancestors (system temp and above) would merge
    /// into that discovery, so they are detected, fingerprinted into engine
    /// identity, and rejected at execution time.
    fn ambient(&mut self) -> identity::AmbientState {
        if self.ambient.is_none() {
            let scratch = self
                .scratch_dir()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|_| PathBuf::from("."));
            self.ambient = Some(identity::ambient_state(&scratch));
        }
        self.ambient.clone().unwrap()
    }

    /// Materialize the index once per run; returns `<scratch>/index`.
    fn materialized(&mut self) -> Result<PathBuf, String> {
        let ambient = self.ambient();
        if !ambient.is_clean() {
            let shown = ambient
                .markers
                .iter()
                .take(3)
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "tool execution is not isolated: project config `{shown}` exists \
                 in a shared ancestor of the materialized index and would alter \
                 tool resolution; remove it or point TMPDIR at a private directory"
            ));
        }
        let scratch = self.scratch_dir()?.to_path_buf();
        let index_dir = scratch.join("index");
        if !index_dir.exists() {
            materialize_index_into(&self.repo_root, &index_dir)?;
        }
        Ok(index_dir)
    }

    fn config_dir(&mut self) -> Result<PathBuf, String> {
        let dir = self.scratch_dir()?.join("cfg");
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create tool config dir: {e}"))?;
        Ok(dir)
    }

    /// Cargo target dir handed to `cargo clippy` via `CARGO_TARGET_DIR`.
    ///
    /// The materialized index path changes every run, so without a stable
    /// target dir cargo rebuilds every registry dependency on every check
    /// and large workspaces exceed the tool timeout (issue #59). The cache
    /// lives under the worktree's own git dir — machine-local, never
    /// committed, and distinct per worktree so parallel worktrees cannot
    /// share or corrupt each other's artifacts. It is deliberately not
    /// the worktree's `target/`: check artifacts must not mix with the
    /// user's own build output. Cargo's own fingerprints key artifacts by
    /// rustc version, features, and dependency identity, so toolchain or
    /// manifest changes simply rebuild inside the same directory; deleting
    /// the directory is always safe (it is a pure cache).
    fn clippy_target_dir(&self) -> Option<PathBuf> {
        resolve_clippy_target_dir(
            self.clippy_target_dir.as_deref(),
            std::env::var_os("GUARD_CLIPPY_TARGET_DIR").as_deref(),
            &self.repo_root,
        )
    }

    /// Run one batch of identical external checks. `members` are the
    /// `(rule, check-config)` pairs sharing this batch; findings are returned
    /// once and attributed per rule by the caller.
    ///
    /// Returns `Err` with a reader-facing diagnostic when the check cannot
    /// execute at all; `Ok(findings)` may be empty.
    pub fn run_batch(
        &mut self,
        adapter: AdapterId,
        config: &Value,
        required_version: Option<&str>,
    ) -> Result<Vec<Finding>, String> {
        if adapter == AdapterId::Command {
            return self.run_command_batch(config);
        }
        let spec = spec(adapter);
        let binary = spec
            .binaries
            .iter()
            .find_map(|b| commands::resolve_on_path(b, self.path_env.as_deref()))
            .ok_or_else(|| {
                format!(
                    "required tool `{}` is not installed or not on PATH",
                    spec.binaries.join("/")
                )
            })?;
        // Materialize before probing: the probe must resolve the same
        // toolchain the check will use, which is discovered from the
        // index snapshot, not the working tree.
        let index_dir = self.materialized()?;
        let version = match self.versions.get(&adapter) {
            Some(v) => v.clone(),
            None => {
                let v = probe_version(
                    &binary,
                    spec.version_args,
                    &index_dir,
                    spec.timeout,
                    self.path_env.as_deref(),
                )?;
                self.versions.insert(adapter, v.clone());
                v
            }
        };
        if let Some(required) = required_version
            && !version.contains(required)
        {
            return Err(format!(
                "tool `{}` version `{version}` does not satisfy required `{required}`",
                binary.display()
            ));
        }
        match adapter {
            AdapterId::Oxlint => {
                let cfg = self.config_dir()?;
                tools::run_oxlint(
                    &binary,
                    config,
                    &index_dir,
                    &cfg,
                    spec.timeout,
                    self.path_env.as_deref(),
                )
            }
            AdapterId::Biome => {
                let cfg = self.config_dir()?;
                tools::run_biome(
                    &binary,
                    config,
                    &index_dir,
                    &cfg,
                    spec.timeout,
                    self.path_env.as_deref(),
                )
            }
            AdapterId::Knip => {
                let cfg = self.config_dir()?;
                tools::run_knip(
                    &binary,
                    config,
                    &index_dir,
                    &cfg,
                    spec.timeout,
                    self.path_env.as_deref(),
                )
            }
            AdapterId::AstGrep => tools::run_ast_grep(
                &binary,
                config,
                &index_dir,
                spec.timeout,
                self.path_env.as_deref(),
            ),
            AdapterId::Clippy => tools::run_clippy(
                &binary,
                config,
                &index_dir,
                spec.timeout,
                self.path_env.as_deref(),
                self.clippy_target_dir().as_deref(),
            ),
            AdapterId::Command => unreachable!(),
        }
    }

    /// `command` adapter: every contract ID is its own registered process.
    /// Identical IDs across rules share one execution.
    fn run_command_batch(&mut self, config: &Value) -> Result<Vec<Finding>, String> {
        let ids: Vec<String> = config
            .get("contracts")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let registry = self.registry.clone().ok_or_else(|| {
            "command adapter requires a `.guard/commands.json` registry in the index".to_string()
        })?;
        let index_dir = self.materialized()?;
        let mut findings = Vec::new();
        for id in ids {
            if !self.command_results.contains_key(&id) {
                let contract = registry
                    .get(&id)
                    .ok_or_else(|| format!("command contract `{id}` is not registered"))?;
                let result = commands::run_contract(
                    contract,
                    self.snapshot,
                    &self.repo_root,
                    &index_dir,
                    self.path_env.as_deref(),
                )
                .map(|drifts| {
                    drifts
                        .into_iter()
                        .map(|d| Finding {
                            path: Some(d.path),
                            code: format!("command/{id}"),
                            message: d.detail,
                        })
                        .collect()
                });
                self.command_results.insert(id.clone(), result);
            }
            match self.command_results.get(&id) {
                Some(Ok(fs)) => findings.extend(fs.iter().cloned()),
                Some(Err(e)) => return Err(e.clone()),
                None => unreachable!(),
            }
        }
        Ok(findings)
    }

    /// Engine identity for each adapter, once per run. Returns adapter id ->
    /// identity string used by the conformance cache to detect engine changes
    /// without running checks.
    ///
    /// Identity is a filesystem fingerprint (`fp:`) when the resolved binary
    /// is a real versioned artifact — no process is launched. Dispatcher
    /// shims and proxies get a composite manager-state fingerprint (`fx:`)
    /// covering installs, toolchains, configs, and selection env, so steady-
    /// state cache hits still launch nothing. It falls back to a `--version`
    /// probe (`ver:`) only for unrecognized dispatchers. A missing tool or
    /// failed probe yields no entry, so the cache treats the engine as
    /// changed and re-checks.
    pub fn engine_identities(
        &mut self,
        adapters: &std::collections::BTreeSet<AdapterId>,
    ) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut wrappers = identity::WrapperStates::new();
        // Ambient markers above the scratch dir change tool resolution without
        // touching index content or manager state; folding their fingerprint
        // into every identity keeps the conformance cache honest. `command`
        // contracts get the ambient identity alone — they have no tool probe.
        let ambient_fp = self.ambient().fingerprint;
        for &adapter in adapters {
            if adapter == AdapterId::Command {
                out.insert(adapter.as_str().to_string(), format!("amb:{ambient_fp}"));
                continue;
            }
            let tool = spec(adapter);
            let Some(binary) = tool
                .binaries
                .iter()
                .find_map(|b| commands::resolve_on_path(b, self.path_env.as_deref()))
            else {
                continue;
            };
            let identity = wrappers.identity(&binary).or_else(|| fingerprint(&binary));
            let identity = match identity {
                Some(fp) => fp,
                None => {
                    // The probe must resolve toolchains from the index
                    // snapshot; a materialization failure skips the adapter
                    // so the cache treats the engine as changed.
                    let Ok(index_dir) = self.materialized() else {
                        continue;
                    };
                    match probe_version(
                        &binary,
                        tool.version_args,
                        &index_dir,
                        Duration::from_secs(15),
                        self.path_env.as_deref(),
                    ) {
                        Ok(v) => {
                            self.versions.insert(adapter, v.clone());
                            format!("ver:{v}")
                        }
                        Err(_) => continue,
                    }
                }
            };
            out.insert(
                adapter.as_str().to_string(),
                format!("{identity}|amb:{ambient_fp}"),
            );
        }
        out
    }

    /// Probe `--version` for each adapter once per run. Used by `doctor`
    /// where a human-readable version is required; the conformance cache
    /// uses `engine_identities` instead so cache hits launch no processes.
    pub fn probe_versions(
        &mut self,
        adapters: &std::collections::BTreeSet<AdapterId>,
    ) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for &adapter in adapters {
            if adapter == AdapterId::Command {
                continue;
            }
            let tool = spec(adapter);
            let Some(binary) = tool
                .binaries
                .iter()
                .find_map(|b| commands::resolve_on_path(b, self.path_env.as_deref()))
            else {
                continue;
            };
            let Ok(index_dir) = self.materialized() else {
                continue;
            };
            if let Ok(v) = probe_version(
                &binary,
                tool.version_args,
                &index_dir,
                Duration::from_secs(15),
                self.path_env.as_deref(),
            ) {
                self.versions.insert(adapter, v.clone());
                out.insert(adapter.as_str().to_string(), v);
            }
        }
        out
    }
}

/// Resolution order for the clippy cargo target dir: explicit override
/// (tests), `GUARD_CLIPPY_TARGET_DIR`, then `<git-dir>/guard/clippy-target`.
/// `None` means no isolated cache could be resolved; clippy then runs
/// without `CARGO_TARGET_DIR` and inherits ambient behavior.
fn resolve_clippy_target_dir(
    override_dir: Option<&Path>,
    env_dir: Option<&std::ffi::OsStr>,
    repo_root: &Path,
) -> Option<PathBuf> {
    if let Some(dir) = override_dir {
        return Some(dir.to_path_buf());
    }
    if let Some(dir) = env_dir.filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    crate::index::git_dir(repo_root)
        .ok()
        .map(|git_dir| git_dir.join("guard").join("clippy-target"))
}

/// Filesystem fingerprint of a resolved tool binary: canonical path, length,
/// and mtime. Returns `None` when the path is a dispatcher shim — a symlink
/// whose canonical target's file name does not contain the invoked binary
/// name (e.g. `~/.local/share/mise/shims/oxlint` -> `mise`). In that case the
/// metadata describes the shared runtime, not the tool, so identity must come
/// from a version probe instead.
fn fingerprint(binary: &Path) -> Option<String> {
    let name = binary.file_name()?.to_str()?;
    let meta = std::fs::metadata(binary).ok()?;
    let canonical = std::fs::canonicalize(binary).ok()?;
    if canonical != binary {
        let target_name = canonical.file_name()?.to_str()?;
        if !target_name.contains(name) {
            return None;
        }
    }
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(format!(
        "fp:{}:{}:{}",
        canonical.display(),
        meta.len(),
        mtime.as_nanos()
    ))
}

/// Spawn a process with a timeout; kills and errors on expiry.
///
/// `work_dir` is both the process cwd and the version-manager config root:
/// it is the materialized index, so dispatcher shims and proxies resolve
/// toolchains exclusively from index content plus trusted machine-global
/// configuration. Working-tree and untracked config files are never visible.
pub fn run_process(
    program: &Path,
    args: &[String],
    work_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<Output, String> {
    run_process_with_env(program, args, work_dir, timeout, path_env, &[])
}

fn run_process_with_env(
    program: &Path,
    args: &[String],
    work_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
    extra_env: &[(&str, &str)],
) -> Result<Output, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    commands::configure_tool_env(&mut cmd, program, work_dir);
    if let Some(p) = path_env {
        cmd.env("PATH", p);
    }
    cmd.envs(extra_env.iter().copied());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to start {}: {e}", program.display()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{} stdout pipe unavailable", program.display()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| format!("{} stderr pipe unavailable", program.display()))?;
    // Drain both pipes while the child runs. Waiting for exit before reading
    // lets a checker block forever once its JSON report fills the OS pipe.
    let (sender, receiver) = mpsc::channel();
    let stdout_sender = sender.clone();
    thread::spawn(move || {
        let _ = stdout_sender.send(("stdout", read_pipe(stdout)));
    });
    thread::spawn(move || {
        let _ = sender.send(("stderr", read_pipe(stderr)));
    });
    let deadline = Instant::now() + timeout;
    let mut status = None;
    let mut stdout = None;
    let mut stderr = None;
    loop {
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(child_status)) => status = Some(child_status),
                Ok(None) => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("wait failed for {}: {e}", program.display()));
                }
            }
        }

        while let Ok((stream, result)) = receiver.try_recv() {
            let bytes = match output_bytes(result, stream, program) {
                Ok(bytes) => bytes,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error);
                }
            };
            match stream {
                "stdout" => stdout = Some(bytes),
                "stderr" => stderr = Some(bytes),
                _ => unreachable!("output reader sent an unknown stream"),
            }
        }

        if let Some(status) = status.as_ref().cloned() {
            match (stdout.take(), stderr.take()) {
                (Some(stdout), Some(stderr)) => {
                    return Ok(Output {
                        status,
                        stdout,
                        stderr,
                    });
                }
                (stdout_result, stderr_result) => {
                    stdout = stdout_result;
                    stderr = stderr_result;
                }
            }
        }

        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "{} timed out after {}s",
                program.display(),
                timeout.as_secs()
            ));
        }
        match receiver.recv_timeout((deadline - now).min(Duration::from_millis(50))) {
            Ok((stream, result)) => {
                let bytes = match output_bytes(result, stream, program) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(error);
                    }
                };
                match stream {
                    "stdout" => stdout = Some(bytes),
                    "stderr" => stderr = Some(bytes),
                    _ => unreachable!("output reader sent an unknown stream"),
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if stdout.is_none() || stderr.is_none() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "output streams closed unexpectedly for {}",
                        program.display()
                    ));
                }
            }
        }
    }
}

fn read_pipe(mut pipe: impl Read) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    pipe.read_to_end(&mut output)?;
    Ok(output)
}

fn output_bytes(
    result: std::io::Result<Vec<u8>>,
    stream: &str,
    program: &Path,
) -> Result<Vec<u8>, String> {
    result.map_err(|e| format!("failed to read {} {stream}: {e}", program.display()))
}

fn probe_version(
    binary: &Path,
    args: &[&str],
    work_dir: &Path,
    timeout: Duration,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<String, String> {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let out = run_process(binary, &argv, work_dir, timeout, path_env)?;
    if !out.status.success() {
        return Err(format!(
            "`{}` --version failed: {}",
            binary.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// One external check member: the rule, its config, and required version.
type BatchMember<'r> = (&'r LoadedRule, &'r Value, Option<String>);

/// Group external checks by `(adapter, canonical config, required version)`
/// so identical checks share one tool invocation. `checks` yields the
/// applicable `(rule, check)` pairs; returns batches in catalog order.
pub fn plan_batches<'r, I>(checks: I) -> Vec<(AdapterId, Vec<BatchMember<'r>>)>
where
    I: IntoIterator<Item = (&'r LoadedRule, &'r crate::rule::loader::ResolvedCheck)>,
{
    type Key = (AdapterId, String, String);
    let mut order: Vec<Key> = Vec::new();
    let mut groups: BTreeMap<Key, Vec<BatchMember<'r>>> = BTreeMap::new();
    for (rule, check) in checks {
        if let crate::rule::loader::ResolvedCheck::External {
            adapter,
            config,
            adapter_version,
            ..
        } = check
        {
            let config_key = serde_json::to_string(config).unwrap_or_default();
            let version_key = adapter_version.clone().unwrap_or_default();
            let k = (*adapter, config_key, version_key);
            if !groups.contains_key(&k) {
                order.push(k.clone());
            }
            groups
                .entry(k)
                .or_default()
                .push((rule, config, adapter_version.clone()));
        }
    }
    // Keep deterministic catalog order rather than BTreeMap order.
    order
        .into_iter()
        .filter_map(|k| groups.remove(&k).map(|v| (k.0, v)))
        .collect()
}

/// Drop the scratch directory when the runner is done.
impl Drop for ExternalRunner<'_> {
    fn drop(&mut self) {
        if let Some(dir) = self.scratch.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_clippy_target_dir, run_process_with_env};
    use std::io::Write;
    use std::path::Path;
    use std::process::Output;
    use std::time::Duration;

    const CHILD_MODE: &str = "GUARD_PROCESS_TEST_MODE";
    const CHILD_TEST: &str = "adapters::tests::process_output_child";

    #[test]
    fn process_drains_large_output_without_timing_out() {
        let output = run_output_child("large", Duration::from_secs(10)).unwrap();
        assert!(output.status.success());
        assert!(output.stdout.len() >= 256 * 1024);
        assert!(
            output
                .stdout
                .windows(256 * 1024)
                .any(|chunk| { chunk.iter().all(|byte| *byte == b'x') })
        );
        assert!(
            output
                .stderr
                .windows(256 * 1024)
                .any(|chunk| { chunk.iter().all(|byte| *byte == b'y') })
        );
    }

    #[test]
    fn process_timeout_still_kills_a_slow_child() {
        let error = run_output_child("sleep", Duration::from_millis(100)).unwrap_err();
        assert!(error.contains("timed out"));
    }

    #[test]
    fn process_output_child() {
        match std::env::var(CHILD_MODE).as_deref() {
            Ok("large") => {
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&vec![b'x'; 256 * 1024]).unwrap();
                let mut stderr = std::io::stderr().lock();
                stderr.write_all(&vec![b'y'; 256 * 1024]).unwrap();
            }
            Ok("sleep") => std::thread::sleep(Duration::from_secs(10)),
            _ => {}
        }
    }

    #[test]
    fn clippy_target_dir_prefers_override_over_env_and_git() {
        let override_dir = Path::new("/tmp/guard-override");
        let resolved = resolve_clippy_target_dir(
            Some(override_dir),
            Some(std::ffi::OsStr::new("/tmp/guard-env")),
            Path::new("/nonexistent-repo"),
        )
        .unwrap();
        assert_eq!(resolved, override_dir);
    }

    #[test]
    fn clippy_target_dir_env_beats_git_dir() {
        let resolved = resolve_clippy_target_dir(
            None,
            Some(std::ffi::OsStr::new("/tmp/guard-env")),
            Path::new("/nonexistent-repo"),
        )
        .unwrap();
        assert_eq!(resolved, Path::new("/tmp/guard-env"));
    }

    #[test]
    fn clippy_target_dir_defaults_under_git_dir() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let resolved = resolve_clippy_target_dir(None, None, repo_root).unwrap();
        assert!(resolved.ends_with(Path::new("guard").join("clippy-target")));
        assert!(resolved.is_absolute());
    }

    #[test]
    fn clippy_target_dir_unresolvable_without_git_dir() {
        assert!(resolve_clippy_target_dir(None, None, Path::new("/nonexistent-repo")).is_none());
        assert!(
            resolve_clippy_target_dir(
                None,
                Some(std::ffi::OsStr::new("")),
                Path::new("/nonexistent-repo"),
            )
            .is_none()
        );
    }

    fn run_output_child(mode: &str, timeout: Duration) -> Result<Output, String> {
        let executable = std::env::current_exe()
            .map_err(|error| format!("failed to locate test executable: {error}"))?;
        run_process_with_env(
            &executable,
            &["--exact".into(), CHILD_TEST.into(), "--nocapture".into()],
            &std::env::temp_dir(),
            timeout,
            None,
            &[(CHILD_MODE, mode)],
        )
    }
}
