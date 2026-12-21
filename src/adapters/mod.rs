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

/// Test-visible facade for probing ambient marker state.
#[doc(hidden)]
pub use identity::{AmbientState, ambient_state};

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
    /// Scratch root override for tests; `None` uses a stable per-worktree
    /// directory under the temp dir (or `GUARD_STATE_DIR`) so tool caches
    /// (cargo fingerprints key workspace members by manifest path) survive
    /// between runs (issue #67). An explicit root keeps the legacy
    /// unique-tempdir behavior used by isolation tests.
    scratch_root: Option<PathBuf>,
    /// `true` when `scratch` is the stable shared dir: it must survive
    /// this runner and is instead serialized by a lock file.
    scratch_is_stable: bool,
    /// Lock file held while a stable scratch dir is in use.
    scratch_lock: Option<PathBuf>,
    /// `true` once the index has been materialized into `scratch` this run.
    index_ready: bool,
    /// Ambient markers above the scratch dir, computed once per run.
    ambient: Option<identity::AmbientState>,
    /// Ambient markers above the *would-be* scratch dir, computed without
    /// acquiring it. Engine identity uses this so cache hits do not pay for
    /// scratch lock/sweep work they never use.
    ambient_identity: Option<identity::AmbientState>,
    /// Git dir already resolved by the index snapshot loader; `None` falls
    /// back to probing `git rev-parse` (tests, doctor).
    git_dir: Option<PathBuf>,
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
            scratch_is_stable: false,
            scratch_lock: None,
            index_ready: false,
            ambient: None,
            ambient_identity: None,
            git_dir: None,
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

    /// Production hook: supply the git dir already resolved while loading
    /// the index snapshot so scratch naming does not spawn `git rev-parse`
    /// a second time on every run.
    pub fn with_git_dir(mut self, dir: PathBuf) -> Self {
        self.git_dir = Some(dir);
        self
    }

    /// Git dir for scratch naming: the snapshot loader's answer when
    /// provided, else a fresh `git rev-parse` probe.
    fn resolved_git_dir(&self) -> Option<PathBuf> {
        self.git_dir
            .clone()
            .or_else(|| crate::index::git_dir(&self.repo_root).ok())
    }

    fn scratch_dir(&mut self) -> Result<&Path, String> {
        if self.scratch.is_none() {
            let dir = match &self.scratch_root {
                Some(root) => unique_scratch_dir(root),
                None => match self.resolved_git_dir().map(|gd| stable_scratch_dir(&gd)) {
                    Some(dir) => match acquire_scratch_lock(&dir) {
                        Ok(()) => {
                            self.scratch_is_stable = true;
                            self.scratch_lock = Some(dir.join(".guard-lock"));
                            // Stamp last use for the stable-scratch sweep
                            // (issue #73), then reclaim dirs idle past the
                            // max age. Our own dir is protected by the fresh
                            // lock the sweep probes.
                            let _ = std::fs::write(dir.join(".guard-last-use"), "");
                            sweep_stable_scratch(&stable_scratch_base(), STABLE_SCRATCH_MAX_AGE);
                            // Issue #115: the clippy cache moved to the
                            // common git dir; reclaim per-worktree copies
                            // orphaned by removed worktrees.
                            if let Ok(common) = crate::index::common_dir(&self.repo_root) {
                                sweep_legacy_clippy_targets(&common);
                            }
                            dir
                        }
                        // Another run holds the stable dir: fall back to a
                        // unique scratch. Correct but cold — cargo rebuilds.
                        Err(()) => unique_scratch_dir(&std::env::temp_dir()),
                    },
                    // No git dir could be resolved: same cold fallback.
                    None => unique_scratch_dir(&std::env::temp_dir()),
                },
            };
            self.scratch = Some(dir);
        }
        Ok(self.scratch.as_ref().unwrap())
    }

    /// Ambient state above the scratch dir actually in use, computed once
    /// per run. Tool processes discover project config by walking up from
    /// the materialized index; markers in shared ancestors (system temp and
    /// above) would merge into that discovery, so they are detected,
    /// fingerprinted into engine identity, and rejected at execution time.
    /// Callers must acquire `scratch_dir()` first so the state describes the
    /// real scratch location, including the lock-contention fallback.
    fn ambient(&mut self) -> identity::AmbientState {
        if self.ambient.is_none() {
            let scratch = self
                .scratch
                .as_ref()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."));
            self.ambient = Some(identity::ambient_state(&scratch));
        }
        self.ambient.clone().unwrap()
    }

    /// The scratch path a run would use without acquiring it: the stable
    /// per-worktree dir, or a unique dir when `scratch_root` is pinned or no
    /// git dir resolves. Lock contention is ignored — this path feeds only
    /// the engine-identity fingerprint, never the execution-time isolation
    /// check, so a stale guess can at worst perturb a cache key.
    fn scratch_identity_path(&self) -> PathBuf {
        match &self.scratch_root {
            Some(root) => unique_scratch_dir(root),
            None => self
                .resolved_git_dir()
                .map(|gd| stable_scratch_dir(&gd))
                .unwrap_or_else(|| unique_scratch_dir(&std::env::temp_dir())),
        }
    }

    /// Ambient fingerprint for engine identity, computed without acquiring
    /// the scratch dir so full cache hits skip lock/sweep work entirely.
    fn ambient_identity(&mut self) -> identity::AmbientState {
        if self.ambient_identity.is_none() {
            self.ambient_identity = Some(identity::ambient_state(&self.scratch_identity_path()));
        }
        self.ambient_identity.clone().unwrap()
    }

    /// Warm the ambient-identity cache early so the ancestor-marker walk can
    /// overlap other startup work; `engine_identities` reuses the result.
    pub(crate) fn precompute_ambient_identity(&mut self) {
        self.ambient_identity();
    }

    /// True when tool execution acquired a scratch dir whose ambient state
    /// differs from the path `engine_identities` fingerprinted (e.g. the
    /// stable lock was contended and a clean temp fallback ran). Results
    /// produced under the fallback must not be cached under the predicted
    /// identity, or a later run would hit the cache and mask the
    /// `not isolated` diagnostic the stable path would raise.
    pub(crate) fn ambient_diverged(&self) -> bool {
        match (&self.ambient, &self.ambient_identity) {
            (Some(actual), Some(predicted)) => actual.fingerprint != predicted.fingerprint,
            _ => false,
        }
    }

    /// Materialize the index once per run; returns `<scratch>/index`.
    fn materialized(&mut self) -> Result<PathBuf, String> {
        // Acquire first so the ambient check describes the scratch actually
        // used (stable dir, or the unique fallback when the lock is held).
        let scratch = self.scratch_dir()?.to_path_buf();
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
                 tool resolution; remove it or point GUARD_STATE_DIR/TMPDIR at a private directory"
            ));
        }
        let index_dir = scratch.join("index");
        if self.index_ready {
            return Ok(index_dir);
        }
        // The stable scratch dir persists between runs, so a leftover index
        // from a previous snapshot must be replaced wholesale: checkout-index
        // overwrites but never deletes files removed from the index.
        if index_dir.exists() {
            std::fs::remove_dir_all(&index_dir)
                .map_err(|e| format!("failed to clear materialized index: {e}"))?;
        }
        // Generated per-run tool configs under cfg/ must not survive from a
        // previous (possibly crashed) run either.
        let _ = std::fs::remove_dir_all(scratch.join("cfg"));
        materialize_index_into(&self.repo_root, &index_dir)?;
        self.index_ready = true;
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
    /// lives under the repository's *common* git dir — machine-local,
    /// never committed — so every linked worktree of the same repo shares
    /// one cargo target dir instead of growing a private copy per
    /// worktree (issue #115). Sharing is safe: cargo fingerprints
    /// artifacts by rustc version, features, and dependency identity, and
    /// serializes concurrent builds on the target dir's own lock; path
    /// scoped workspace members simply rebuild, which they must anyway
    /// because the checked-out code differs per worktree. It is
    /// deliberately not the worktree's `target/`: check artifacts must
    /// not mix with the user's own build output. Deleting the directory
    /// is always safe (it is a pure cache).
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
            AdapterId::AstGrep => {
                let cfg = self.config_dir()?;
                tools::run_ast_grep(
                    &binary,
                    config,
                    &index_dir,
                    &cfg,
                    spec.timeout,
                    self.path_env.as_deref(),
                )
            }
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
        let ambient_fp = self.ambient_identity().fingerprint;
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
/// (tests), `GUARD_CLIPPY_TARGET_DIR`, then
/// `<common-git-dir>/guard/clippy-target` — one cache shared by every
/// linked worktree of the repo (issue #115). `None` means no isolated
/// cache could be resolved; clippy then runs without `CARGO_TARGET_DIR`
/// and inherits ambient behavior.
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
    crate::index::common_dir(repo_root)
        .ok()
        .map(|common_dir| common_dir.join("guard").join("clippy-target"))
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
        // Windows resolves tool names through PATHEXT, so the invoked path
        // may carry the PATHEXT extension's casing (`tool.CMD`) while
        // canonicalize reports the on-disk casing (`tool.cmd`). The
        // filesystem is case-insensitive, so the dispatcher-shim check must
        // compare case-insensitively or every PATHEXT-resolved binary would
        // look like a shim and force a version probe on every run.
        #[cfg(windows)]
        let name_matches = target_name
            .to_ascii_lowercase()
            .contains(&name.to_ascii_lowercase());
        #[cfg(not(windows))]
        let name_matches = target_name.contains(name);
        if !name_matches {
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
    // `Command::new` handles `.bat`/`.cmd` shims on Windows through the
    // runtime's validated batch escaping; guard adds no shell of its own.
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

/// Drop releases the stable-scratch lock; the stable directory itself is
/// kept so the next run reuses tool caches, while unique tempdirs are
/// removed as before.
impl Drop for ExternalRunner<'_> {
    fn drop(&mut self) {
        if let Some(lock) = self.scratch_lock.take() {
            let _ = std::fs::remove_file(lock);
        }
        if let Some(dir) = self.scratch.take()
            && !self.scratch_is_stable
        {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// A unique scratch dir under `base`, used for test roots and as the
/// contention/unresolvable fallback.
fn unique_scratch_dir(base: &Path) -> PathBuf {
    base.join(format!(
        "guard-ext-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ))
}

/// Stable per-worktree scratch dir: `<base>/guard-stable-<key>` where
/// `key` hashes the worktree's absolute git dir, so every run of `guard
/// check` in the same worktree sees the same materialization path and
/// cargo's path-keyed fingerprints hit the existing target dir (issue
/// #67). `base` is `GUARD_STATE_DIR` when set, else the system temp dir —
/// keeping the scratch under temp preserves the ancestor-isolation
/// guarantee the unique-tempdir layout provided. Distinct worktrees get
/// distinct keys and cannot corrupt each other's materialized index.
fn stable_scratch_dir(git_dir: &Path) -> PathBuf {
    use sha2::Digest;
    let key = sha2::Sha256::digest(git_dir.to_string_lossy().as_bytes());
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    stable_scratch_base().join(format!("guard-stable-{}", &hex[..16]))
}

/// Root holding `guard-stable-*` scratch dirs: `GUARD_STATE_DIR` when set,
/// else the system temp dir.
fn stable_scratch_base() -> PathBuf {
    std::env::var_os("GUARD_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

/// Stable scratch dirs idle longer than this are reclaimed (issue #73).
/// A week keeps cargo fingerprints useful across normal work cycles while
/// bounding growth under parallel agent verification.
const STABLE_SCRATCH_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// Reclaim `guard-stable-*` dirs under `base` unused for `max_age`.
/// Last use is the `.guard-last-use` stamp written when a run acquires the
/// stable lock, falling back to the dir mtime for dirs created before the
/// stamp existed. A dir carrying `.guard-lock` is never swept: the lock may
/// belong to a live run, and a run older than the stale-lock window must not
/// lose its scratch mid-check (dirs orphaned by a crashed run are reclaimed
/// by the next real run's normal stale-lock acquire instead). Otherwise the
/// dir is removed only after winning its lock with a zero-wait probe and
/// re-verifying the stamp, so a concurrent stamp cannot be raced. On removal
/// failure the probe lock is dropped again, leaving the dir untouched.
/// Best-effort: any error leaves the dir in place.
fn sweep_stable_scratch(base: &Path, max_age: Duration) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let last_use = |dir: &Path, entry: &std::fs::DirEntry| {
        std::fs::metadata(dir.join(".guard-last-use"))
            .and_then(|m| m.modified())
            .or_else(|_| entry.metadata().and_then(|m| m.modified()))
            .unwrap_or(now)
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let is_stable = name.starts_with("guard-stable-");
        if !(is_stable || name.starts_with("guard-ext-"))
            || !entry.file_type().is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        let dir = entry.path();
        let observed = last_use(&dir, &entry);
        if now.duration_since(observed).unwrap_or(Duration::ZERO) < max_age {
            continue;
        }
        if !is_stable {
            // `guard-ext-*` dirs are unique per run and never re-acquired, so
            // no lock probe or rename-detach is needed: once idle past
            // `max_age` they are crash leftovers or failed retirements and
            // can be removed in place. This also reclaims dirs left behind
            // when a stable-dir retirement rename succeeded but the follow-up
            // `remove_dir_all` failed.
            let _ = std::fs::remove_dir_all(&dir);
            continue;
        }
        // Never break an existing lock during sweep, even if it looks stale.
        // Creating our lock changes directory mtime, so legacy dirs without
        // a stamp must retain the pre-acquire fallback timestamp.
        let lock = dir.join(".guard-lock");
        let Ok(mut file) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        else {
            continue;
        };
        // Tag the probe so ownership can be re-verified before acting on it:
        // a contender may break a stale lock and recreate this path while
        // the sweep holds its probe, and the recreated lock belongs to a
        // live run.
        let probe = format!(
            "sweep-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        use std::io::Write;
        if file.write_all(probe.as_bytes()).is_err() {
            drop(file);
            let _ = std::fs::remove_file(&lock);
            continue;
        }
        drop(file);
        let current = match std::fs::metadata(dir.join(".guard-last-use")) {
            Ok(metadata) => metadata.modified().unwrap_or(now),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => observed,
            Err(_) => now,
        };
        let probe_intact = std::fs::read(&lock).ok().as_deref() == Some(probe.as_bytes());
        if !probe_intact {
            continue;
        }
        let still_stale = now.duration_since(current).unwrap_or(Duration::ZERO) >= max_age;
        if still_stale {
            // Detach the locked directory before recursive deletion so a new
            // runner cannot acquire its original path during remove_dir_all.
            let retired = unique_scratch_dir(base);
            if std::fs::rename(&dir, &retired).is_ok() {
                let _ = std::fs::remove_dir_all(retired);
                continue;
            }
        }
        let _ = std::fs::remove_file(&lock);
    }
}

/// Reclaim `guard/clippy-target` caches left under `.git/worktrees/*` by
/// guard versions that keyed the cargo target dir per worktree (issue
/// #115). The live cache now sits at `<common>/guard/clippy-target`, so
/// every per-worktree copy is dead weight — but only *orphaned*
/// worktrees are reclaimed: `<wt>/gitdir` records the worktree's `.git`
/// file, and when that file no longer exists the worktree was removed
/// or pruned, so nothing can resolve or run inside it. Live worktrees
/// keep their legacy dir untouched (it is a pure cache a user may delete
/// by hand, but the sweep never guesses at active use). Only the
/// `guard/clippy-target` subdir is removed — git metadata and other
/// guard state are never touched. Best-effort: any error leaves entries
/// in place.
fn sweep_legacy_clippy_targets(common_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(common_dir.join("worktrees")) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let wt_git_dir = entry.path();
        let Ok(gitdir) = std::fs::read_to_string(wt_git_dir.join("gitdir")) else {
            continue;
        };
        // `gitdir` holds the path of the worktree's `.git` file: absolute,
        // or — with `git worktree add --relative-paths` /
        // `worktree.useRelativePaths` — relative to this worktree admin
        // directory.
        let raw = gitdir.trim();
        let target = if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            wt_git_dir.join(raw)
        };
        // `try_exists`, not `exists`: a lookup error (e.g. an unreadable
        // parent directory) is inconclusive, and only a definite `Ok(false)`
        // proves the worktree was removed. Fail-closed: keep the cache on
        // any error.
        if !matches!(target.try_exists(), Ok(false)) {
            continue;
        }
        let _ = std::fs::remove_dir_all(wt_git_dir.join("guard").join("clippy-target"));
    }
}

/// Identity tuple for stale-lock verification: a lock file recreated at the
/// same path differs in mtime and identity even when its size coincidentally
/// matches, so comparing all of them keeps a contender from deleting a fresh
/// lock it did not judge stale.
fn lock_identity(meta: &std::fs::Metadata) -> (std::time::SystemTime, u64, u64) {
    #[cfg(unix)]
    let index = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(windows)]
    let index = {
        use std::os::windows::fs::MetadataExt;
        // `file_index` is still unstable; creation time is stable and a
        // recreated lock file gets a fresh one.
        meta.creation_time()
    };
    #[cfg(not(any(unix, windows)))]
    let index = 0u64;
    (
        meta.modified().unwrap_or(std::time::UNIX_EPOCH),
        meta.len(),
        index,
    )
}

/// Serialize access to a stable scratch dir. The lock file is created
/// exclusively; a contender retries briefly, then reports `Err` so the
/// caller falls back to a unique scratch rather than blocking a commit
/// behind another run's clippy invocation.
fn acquire_scratch_lock(dir: &Path) -> Result<(), ()> {
    acquire_scratch_lock_with_timeout(dir, Duration::from_secs(30))
}

fn acquire_scratch_lock_with_timeout(dir: &Path, wait: Duration) -> Result<(), ()> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::time::Instant;
    std::fs::create_dir_all(dir).map_err(|_| ())?;
    // The stable dir persists between runs and holds a full index
    // materialization; keep it owner-only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let lock = dir.join(".guard-lock");
    let deadline = Instant::now() + wait;
    loop {
        match OpenOptions::new().write(true).create_new(true).open(&lock) {
            Ok(mut f) => {
                let _ = writeln!(f, "{}", std::process::id());
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // A lock older than an hour is stale (crashed run): break it,
                // but only after re-verifying that the file on disk is still
                // the same lock we judged stale — another run may have
                // removed it and a sweep may have recreated this path in
                // between, and deleting that probe would let us acquire a
                // lock while the sweep renames the live directory.
                let observed = std::fs::metadata(&lock).ok();
                let stale = observed
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .map(|t| {
                        t.elapsed()
                            .map(|d| d > Duration::from_secs(3600))
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                let current = std::fs::metadata(&lock).ok();
                let same_lock = match (&observed, &current) {
                    (Some(a), Some(b)) => lock_identity(a) == lock_identity(b),
                    _ => false,
                };
                if stale && same_lock && std::fs::remove_file(&lock).is_ok() {
                    continue;
                }
                if Instant::now() >= deadline {
                    return Err(());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => return Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_clippy_target_dir, run_process_with_env, unique_scratch_dir};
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

    #[cfg(windows)]
    #[test]
    fn fingerprint_tolerates_pathext_extension_casing() {
        // PATHEXT resolution produces `tool.CMD` while canonicalize reports
        // the on-disk `tool.cmd`; the dispatcher-shim check must not treat
        // the casing difference as a shim (issue #96).
        let dir = std::env::temp_dir().join(format!("guard-fp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let on_disk = dir.join("tool.cmd");
        std::fs::write(&on_disk, b"@echo off\r\n").unwrap();
        let invoked = dir.join("tool.CMD");
        assert!(super::fingerprint(&invoked).is_some());
        // A genuine dispatcher shim still fingerprints as None: the
        // canonical target's name must contain the invoked name.
        let shim = dir.join("shimtool");
        std::os::windows::fs::symlink_file(&on_disk, &shim).unwrap();
        assert!(super::fingerprint(&shim).is_none());
        let _ = std::fs::remove_dir_all(&dir);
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
    fn clippy_target_dir_defaults_under_common_git_dir() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let resolved = resolve_clippy_target_dir(None, None, repo_root).unwrap();
        assert!(resolved.ends_with(Path::new("guard").join("clippy-target")));
        assert!(resolved.is_absolute());
    }

    /// Issue #115: from a linked worktree the default target dir resolves
    /// under the repository's *common* git dir, so every worktree shares
    /// one cargo cache instead of growing a private copy per worktree.
    #[test]
    fn clippy_target_dir_shares_across_linked_worktrees() {
        let base = std::env::temp_dir().join(format!(
            "guard-clippy-wt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let repo = base.join("repo");
        let linked = base.join("linked");
        let git = |dir: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                // Fixture repos are not audit targets: keep ambient git
                // config (e.g. a globally installed core.hooksPath) from
                // firing hooks inside them (issue #157).
                .env("GIT_CONFIG_GLOBAL", dir.join("guard-test-empty-gitconfig"))
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr)
            );
        };
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        git(&repo, &["config", "user.email", "t@t"]);
        git(&repo, &["config", "user.name", "t"]);
        std::fs::write(repo.join("a.txt"), "a\n").unwrap();
        git(&repo, &["add", "a.txt"]);
        git(&repo, &["commit", "-qm", "init"]);
        git(
            &repo,
            &["worktree", "add", "--detach", linked.to_str().unwrap()],
        );

        let from_repo = resolve_clippy_target_dir(None, None, &repo).unwrap();
        let from_linked = resolve_clippy_target_dir(None, None, &linked).unwrap();
        assert_eq!(from_repo, from_linked);
        assert_eq!(
            from_linked,
            crate::index::common_dir(&linked)
                .unwrap()
                .join("guard")
                .join("clippy-target")
        );
        let _ = std::fs::remove_dir_all(&base);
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

    #[test]
    fn unique_scratch_dirs_are_distinct() {
        let base = std::env::temp_dir();
        assert_ne!(unique_scratch_dir(&base), unique_scratch_dir(&base));
    }

    #[test]
    fn scratch_lock_serializes_contenders() {
        let dir = std::env::temp_dir().join(format!(
            "guard-lock-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        super::acquire_scratch_lock_with_timeout(&dir, Duration::from_secs(5)).unwrap();
        // A second contender cannot take the lock while it is held.
        assert!(super::acquire_scratch_lock_with_timeout(&dir, Duration::from_millis(50)).is_err());
        let _ = std::fs::remove_file(dir.join(".guard-lock"));
        // After release the lock is acquirable again.
        super::acquire_scratch_lock_with_timeout(&dir, Duration::from_secs(5)).unwrap();
        let _ = std::fs::remove_file(dir.join(".guard-lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn backdate_modified(path: &Path, age: Duration) {
        // `futimens` needs no write access, so a read handle also works for
        // directories (used to age a `.guard-lock` directory in tests).
        let file = std::fs::File::options()
            .write(true)
            .open(path)
            .or_else(|_| std::fs::File::open(path))
            .unwrap();
        let when = std::time::SystemTime::now() - age;
        file.set_times(std::fs::FileTimes::new().set_modified(when))
            .unwrap();
    }

    #[test]
    fn sweep_reclaims_only_stale_unlocked_dirs() {
        let base = std::env::temp_dir().join(format!(
            "guard-sweep-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let stale = base.join("guard-stable-stale");
        let fresh = base.join("guard-stable-fresh");
        let locked = base.join("guard-stable-locked");
        let stale_lock = base.join("guard-stable-stale-lock");
        let ext_stale = base.join("guard-ext-stale");
        let unrelated = base.join("other-keep");
        for dir in [&stale, &fresh, &locked, &stale_lock, &ext_stale, &unrelated] {
            std::fs::create_dir_all(dir).unwrap();
        }
        // Stale dirs carry an old last-use stamp; pre-stamp dirs fall back
        // to dir mtime, so `unrelated` also gets an old stamp to prove the
        // name filter, not the age check, is what spares it.
        for dir in [&stale, &ext_stale, &unrelated] {
            let stamp = dir.join(".guard-last-use");
            std::fs::write(&stamp, "").unwrap();
            backdate_modified(&stamp, Duration::from_secs(8 * 24 * 3600));
        }
        std::fs::write(fresh.join(".guard-last-use"), "").unwrap();
        // A lock file means a run holds or held the dir: sweep must skip it
        // even though its stamp is old — including a lock older than the
        // stale-lock window, which a live >1h run could still own.
        for dir in [&locked, &stale_lock] {
            std::fs::write(dir.join(".guard-last-use"), "").unwrap();
            backdate_modified(
                &dir.join(".guard-last-use"),
                Duration::from_secs(8 * 24 * 3600),
            );
            std::fs::write(dir.join(".guard-lock"), "").unwrap();
        }
        backdate_modified(
            &stale_lock.join(".guard-lock"),
            Duration::from_secs(2 * 3600),
        );

        super::sweep_stable_scratch(&base, Duration::from_secs(7 * 24 * 3600));

        assert!(!stale.exists());
        // `guard-ext-*` leftovers (crash or failed retirement) are reclaimed
        // once idle past `max_age`.
        assert!(!ext_stale.exists());
        assert!(fresh.exists());
        assert!(locked.exists());
        assert!(stale_lock.exists());
        assert!(unrelated.exists());

        #[cfg(unix)]
        {
            let legacy = base.join("guard-stable-legacy");
            std::fs::create_dir(&legacy).unwrap();
            backdate_modified(&legacy, Duration::from_secs(8 * 24 * 3600));
            super::sweep_stable_scratch(&base, Duration::from_secs(7 * 24 * 3600));
            assert!(!legacy.exists());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Issue #115: the legacy per-worktree clippy sweep removes only
    /// `guard/clippy-target` under worktree git dirs whose `gitdir`
    /// target no longer exists. Live worktrees, entries without a
    /// `gitdir` file, other files inside the worktree git dir, and the
    /// shared `<common>/guard/clippy-target` are all left alone.
    #[test]
    fn legacy_clippy_sweep_reclaims_only_orphaned_worktrees() {
        let base = std::env::temp_dir().join(format!(
            "guard-legacy-sweep-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let common = base.join("common");
        let worktrees = common.join("worktrees");
        let live_wt = base.join("live-worktree");
        let live_git = worktrees.join("live");
        let orphan_git = worktrees.join("orphan");
        let no_gitdir = worktrees.join("no-gitdir");
        let shared = common.join("guard").join("clippy-target");

        // A live worktree: its `.git` file exists, so its gitdir entry
        // must keep the legacy cache.
        std::fs::create_dir_all(&live_wt).unwrap();
        std::fs::write(live_wt.join(".git"), "gitdir: x\n").unwrap();
        std::fs::create_dir_all(&live_git).unwrap();
        std::fs::write(
            live_git.join("gitdir"),
            format!("{}\n", live_wt.join(".git").display()),
        )
        .unwrap();
        // An orphan: gitdir points at a `.git` file that is gone.
        std::fs::create_dir_all(&orphan_git).unwrap();
        std::fs::write(
            orphan_git.join("gitdir"),
            format!("{}\n", base.join("gone").join(".git").display()),
        )
        .unwrap();
        // No gitdir file at all: unverifiable, must be skipped.
        std::fs::create_dir_all(&no_gitdir).unwrap();
        // A live worktree recorded with relative paths: `gitdir` is
        // relative to this admin dir and must resolve to the live `.git`
        // file, keeping the legacy cache.
        let relative_wt = base.join("relative-worktree");
        std::fs::create_dir_all(&relative_wt).unwrap();
        std::fs::write(relative_wt.join(".git"), "gitdir: x\n").unwrap();
        let relative_git = worktrees.join("relative");
        std::fs::create_dir_all(&relative_git).unwrap();
        std::fs::write(
            relative_git.join("gitdir"),
            "../../../relative-worktree/.git\n",
        )
        .unwrap();
        for git_dir in [&live_git, &orphan_git, &no_gitdir, &relative_git] {
            let cache = git_dir.join("guard").join("clippy-target");
            std::fs::create_dir_all(&cache).unwrap();
            std::fs::write(cache.join("dep.bin"), "x").unwrap();
            // Git metadata and non-guard state must survive everywhere.
            std::fs::create_dir_all(git_dir.join("refs")).unwrap();
        }
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(shared.join("dep.bin"), "x").unwrap();

        super::sweep_legacy_clippy_targets(&common);

        assert!(live_git.join("guard").join("clippy-target").exists());
        assert!(!orphan_git.join("guard").join("clippy-target").exists());
        assert!(no_gitdir.join("guard").join("clippy-target").exists());
        assert!(relative_git.join("guard").join("clippy-target").exists());
        assert!(shared.exists());
        for git_dir in [&live_git, &orphan_git, &no_gitdir, &relative_git] {
            assert!(git_dir.join("refs").exists());
            assert!(git_dir.join("gitdir").exists() || git_dir == &no_gitdir);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A lookup error on the worktree's `.git` file (parent made
    /// unsearchable) is inconclusive: the sweep must keep the cache
    /// (fail-closed), never treat the error as "worktree removed".
    #[cfg(unix)]
    #[test]
    fn sweep_keeps_cache_when_existence_lookup_fails() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "guard-legacy-sweep-perm-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let common = base.join("common");
        let admin = common.join("worktrees").join("secret");
        let wt = base.join("secret-worktree");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join(".git"), "gitdir: x\n").unwrap();
        std::fs::write(
            admin.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        let cache = admin.join("guard").join("clippy-target");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("dep.bin"), "x").unwrap();
        std::fs::set_permissions(&wt, std::fs::Permissions::from_mode(0o000)).unwrap();
        super::sweep_legacy_clippy_targets(&common);
        std::fs::set_permissions(&wt, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(cache.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A `.guard-lock` that `remove_file` can never delete (here a
    /// directory) must not spin the acquire loop forever: the stale-lock
    /// break is bounded by the same deadline as ordinary contention.
    #[cfg(unix)]
    #[test]
    fn unbreakable_stale_lock_is_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "guard-lock-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join(".guard-lock");
        std::fs::create_dir(&lock).unwrap();
        backdate_modified(&lock, Duration::from_secs(3700));

        let (tx, rx) = std::sync::mpsc::channel();
        let probe = dir.clone();
        std::thread::spawn(move || {
            let _ = tx.send(super::acquire_scratch_lock_with_timeout(
                &probe,
                Duration::ZERO,
            ));
        });
        // Without the deadline bound this never returns.
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(10)),
            Ok(Err(()))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
