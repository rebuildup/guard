//! Incremental conformance cache (issue #11).
//!
//! Stores per-rule "verified clean" state against a fingerprint of the index
//! it was checked with. On the next run, a cached rule is reused only when
//! nothing it can observe has changed:
//!
//! - `file-local`: no added/removed/content-changed path matching the rule
//!   scope, and no adapter config file the rule depends on changed.
//! - `directory-local`: additionally, no change inside any directory that is
//!   an ancestor of (or equal to) a scope-matching directory, since tree
//!   checks observe whole-directory membership.
//! - `project-global`: the index is byte-identical; any change re-evaluates.
//!
//! Rule content, check identities, adapter versions, exceptions, cache
//! absence, or corruption all force re-evaluation. Only fully clean rules are
//! stored; violations and diagnostics leave no conforming entry behind.
//!
//! The cache lives under the worktree's git dir (`guard/conformance-v1.json`),
//! is machine-local, and is written atomically (temp file + rename). Losing
//! it changes nothing except that the next run is a full check.

use crate::index::IndexSnapshot;
use crate::rule::loader::{LoadedRule, ScopeMatcher};
use crate::rule::model::{AdapterId, Granularity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const CACHE_VERSION: u32 = 1;
const FILE_NAME: &str = "conformance-v1.json";

/// Index signature: normalized path -> (blob oid, mode).
pub type IndexMap = BTreeMap<String, (String, String)>;

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    version: u32,
    /// Shared index snapshots referenced by rule entries, keyed by content hash.
    #[serde(default)]
    snapshots: BTreeMap<String, IndexMap>,
    #[serde(default)]
    rules: BTreeMap<String, RuleEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RuleEntry {
    /// SHA-256 of the raw rule file bytes at verification time.
    rule_hash: String,
    /// Canonical fingerprint of the rule's check set.
    checks_key: String,
    /// Widest granularity across the rule's checks.
    granularity: String,
    /// Hash of the `snapshots` entry this rule was verified against.
    snapshot: String,
    /// Adapter id -> probed tool version at verification time.
    #[serde(default)]
    versions: BTreeMap<String, String>,
}

/// Loaded cache state plus the file it was read from.
pub struct ConformanceCache {
    path: PathBuf,
    state: State,
    dirty: bool,
}

impl ConformanceCache {
    /// Cache file inside a git dir (worktree-specific, machine-local).
    pub fn path_for_git_dir(git_dir: &Path) -> PathBuf {
        git_dir.join("guard").join(FILE_NAME)
    }

    /// Load (or start empty) the cache for a repository's git dir.
    /// Missing or corrupt files degrade to an empty cache: every rule is
    /// re-evaluated and results are unchanged.
    pub fn load(git_dir: &Path) -> Self {
        let path = Self::path_for_git_dir(git_dir);
        let state = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<State>(&t).ok())
            .filter(|s| s.version == CACHE_VERSION)
            .unwrap_or_default();
        Self {
            path,
            state,
            dirty: false,
        }
    }

    /// Test hook: load from an explicit file path.
    pub fn load_at(path: PathBuf) -> Self {
        let state = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<State>(&t).ok())
            .filter(|s| s.version == CACHE_VERSION)
            .unwrap_or_default();
        Self {
            path,
            state,
            dirty: false,
        }
    }

    /// Fingerprint of the current index: content hash plus the map itself.
    pub fn index_signature(snapshot: &IndexSnapshot) -> (String, IndexMap) {
        let map: IndexMap = snapshot
            .entries
            .iter()
            .map(|e| (e.path.clone(), (e.oid.clone(), e.mode.clone())))
            .collect();
        let mut h = Sha256::new();
        for (p, (oid, mode)) in &map {
            h.update(p.as_bytes());
            h.update(b"\0");
            h.update(oid.as_bytes());
            h.update(b"\0");
            h.update(mode.as_bytes());
            h.update(b"\n");
        }
        let hash = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        (hash, map)
    }

    /// Canonical fingerprint of everything that defines a rule's checks.
    pub fn checks_key(rule: &LoadedRule) -> String {
        let mut h = Sha256::new();
        for check in &rule.checks {
            match check {
                crate::rule::loader::ResolvedCheck::Builtin {
                    checker,
                    granularity,
                    params,
                    requires,
                } => {
                    h.update(b"builtin\0");
                    h.update(checker.as_str().as_bytes());
                    h.update(b"\0");
                    h.update(format!("{granularity:?}").as_bytes());
                    h.update(b"\0");
                    h.update(format!("{params:?}").as_bytes());
                    h.update(b"\0");
                    h.update(
                        serde_json::to_string(requires)
                            .unwrap_or_default()
                            .as_bytes(),
                    );
                    h.update(b"\n");
                }
                crate::rule::loader::ResolvedCheck::External {
                    adapter,
                    adapter_version,
                    granularity,
                    config,
                    requires,
                } => {
                    h.update(b"external\0");
                    h.update(adapter.as_str().as_bytes());
                    h.update(b"\0");
                    h.update(adapter_version.clone().unwrap_or_default().as_bytes());
                    h.update(b"\0");
                    h.update(format!("{granularity:?}").as_bytes());
                    h.update(b"\0");
                    h.update(serde_json::to_string(config).unwrap_or_default().as_bytes());
                    h.update(b"\0");
                    h.update(
                        serde_json::to_string(requires)
                            .unwrap_or_default()
                            .as_bytes(),
                    );
                    h.update(b"\n");
                }
            }
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Does this rule need (re)evaluation against `current`?
    ///
    /// `versions` maps adapter id -> probed version for this run; a changed
    /// engine version invalidates the cached state.
    pub fn needs_check(
        &self,
        rule: &LoadedRule,
        scope: &ScopeMatcher,
        current_hash: &str,
        current: &IndexMap,
        versions: &BTreeMap<String, String>,
    ) -> bool {
        let Some(entry) = self.state.rules.get(&rule.id) else {
            return true;
        };
        if entry.rule_hash != rule.content_hash
            || entry.checks_key != Self::checks_key(rule)
            || entry.versions != *versions
        {
            return true;
        }
        let Some(old) = self.state.snapshots.get(&entry.snapshot) else {
            return true;
        };
        // Snapshots are keyed by their index fingerprint, so a matching
        // snapshot hash means the stored map is the current index; skip the
        // full map comparison for every rule sharing this snapshot.
        if entry.snapshot == *current_hash {
            return false;
        }
        if old == current {
            return false; // identical index: nothing can have changed
        }
        if requires_applicability_changed(rule, old, current) {
            return true;
        }
        match rule.granularity() {
            Granularity::ProjectGlobal => true,
            Granularity::FileLocal => {
                file_local_affected(rule, scope, old, current)
                    || adapter_configs_changed(rule, old, current)
            }
            Granularity::DirectoryLocal => {
                directory_local_affected(rule, scope, old, current)
                    || adapter_configs_changed(rule, old, current)
            }
        }
    }

    /// Record a rule as verified clean against the current index signature.
    pub fn mark_clean(
        &mut self,
        rule: &LoadedRule,
        current_hash: &str,
        current: &IndexMap,
        versions: &BTreeMap<String, String>,
    ) {
        let granularity = rule.granularity();
        self.state
            .snapshots
            .entry(current_hash.to_string())
            .or_insert_with(|| current.clone());
        self.state.rules.insert(
            rule.id.clone(),
            RuleEntry {
                rule_hash: rule.content_hash.clone(),
                checks_key: Self::checks_key(rule),
                granularity: format!("{granularity:?}"),
                snapshot: current_hash.to_string(),
                versions: versions.clone(),
            },
        );
        self.dirty = true;
    }

    /// A rule that produced violations or diagnostics is not conforming: drop
    /// any stale clean claim so the next run re-evaluates it.
    pub fn mark_dirty(&mut self, rule_id: &str) {
        if self.state.rules.remove(rule_id).is_some() {
            self.dirty = true;
        }
    }

    /// Number of cached rule entries and retained snapshots (status/doctor).
    pub fn stats(&self) -> (usize, usize) {
        (self.state.rules.len(), self.state.snapshots.len())
    }

    /// Drop entries for rules no longer in the catalog.
    pub fn retain_rules(&mut self, ids: &BTreeSet<String>) {
        let before = self.state.rules.len();
        self.state.rules.retain(|id, _| ids.contains(id));
        if self.state.rules.len() != before {
            self.dirty = true;
        }
    }

    /// Persist if anything changed. Atomic: temp file + rename in the same dir.
    pub fn save(&mut self) -> Result<(), String> {
        if !self.dirty {
            return Ok(());
        }
        self.state.version = CACHE_VERSION;
        // Drop snapshots no longer referenced by any rule.
        let referenced: BTreeSet<&str> = self
            .state
            .rules
            .values()
            .map(|r| r.snapshot.as_str())
            .collect();
        self.state
            .snapshots
            .retain(|k, _| referenced.contains(k.as_str()));
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("cache dir create failed: {e}"))?;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = self
            .path
            .with_extension(format!("tmp-{}-{nanos}", std::process::id()));
        let json = serde_json::to_string(&self.state)
            .map_err(|e| format!("cache serialize failed: {e}"))?;
        std::fs::write(&tmp, json).map_err(|e| format!("cache write failed: {e}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("cache rename failed: {e}"))?;
        self.dirty = false;
        Ok(())
    }
}

/// `requires` applicability is an observable input: a manifest appearing or
/// disappearing flips whether a check applies, regardless of scope
/// granularity. Compares the per-check applicability vector between the
/// cached and current index; an uncompilable glob fails closed.
fn requires_applicability_changed(rule: &LoadedRule, old: &IndexMap, new: &IndexMap) -> bool {
    let signature = |map: &IndexMap| -> Option<String> {
        let mut s = String::with_capacity(rule.checks.len());
        for check in &rule.checks {
            let applies = crate::rule::loader::requires_applies(
                check.requires(),
                map.keys().map(String::as_str),
            )
            .ok()?;
            s.push(if applies { '1' } else { '0' });
        }
        Some(s)
    };
    match (signature(old), signature(new)) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

/// Paths that changed between two index maps: added, removed, or with a
/// different blob/mode. Returns repo-relative paths (union of both sides).
fn changed_paths(old: &IndexMap, new: &IndexMap) -> Vec<String> {
    let mut out = Vec::new();
    for (p, v) in new {
        match old.get(p) {
            Some(ov) if ov == v => {}
            _ => out.push(p.clone()),
        }
    }
    for p in old.keys() {
        if !new.contains_key(p) {
            out.push(p.clone());
        }
    }
    out
}

fn scope_paths<'a>(scope: &ScopeMatcher, map: &'a IndexMap) -> Vec<&'a str> {
    map.keys()
        .map(String::as_str)
        .filter(|p| scope.matches(p))
        .collect()
}

/// file-local: any changed path matching the rule scope invalidates it.
fn file_local_affected(
    _rule: &LoadedRule,
    scope: &ScopeMatcher,
    old: &IndexMap,
    new: &IndexMap,
) -> bool {
    changed_paths(old, new).iter().any(|p| scope.matches(p))
}

/// directory-local: tree checks observe whole-directory membership, so a
/// change affects the rule when it happens inside any directory that is an
/// ancestor of a scope-matching path, when the scope-matching set itself
/// changes, or when an in-scope path changes.
fn directory_local_affected(
    _rule: &LoadedRule,
    scope: &ScopeMatcher,
    old: &IndexMap,
    new: &IndexMap,
) -> bool {
    // Watched directories: every proper ancestor of every scope-matching
    // path, plus the parent directory itself is already an ancestor. Also
    // include ancestors of scope-matching implied directories, since tree
    // checks evaluate directory pseudo-paths.
    let mut watched: BTreeSet<String> = BTreeSet::new();
    for map in [old, new] {
        for p in scope_paths(scope, map) {
            for (i, _) in p.match_indices('/') {
                watched.insert(p[..i].to_string());
            }
            // A scope-matching path at the repository root makes the root
            // directory itself an evaluation target (tree checks group by
            // parent, and the root's parent key is "").
            if !p.contains('/') {
                watched.insert(String::new());
            }
        }
        // Implied directories that match the scope are evaluation targets;
        // their ancestors are watched too.
        let paths: Vec<String> = map.keys().cloned().collect();
        for d in crate::rule::loader::implied_directories(&paths) {
            if scope.matches(&d) {
                for (i, _) in d.match_indices('/') {
                    watched.insert(d[..i].to_string());
                }
                // A scope-matching directory at the root makes the root
                // group an evaluation target for directory-local checks
                // (e.g. path.sibling groups root-level dirs under "").
                if !d.contains('/') {
                    watched.insert(String::new());
                }
                watched.insert(d);
            }
        }
    }
    for q in changed_paths(old, new) {
        let parent = q.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        if watched.contains(parent) || scope.matches(&q) {
            return true;
        }
    }
    false
}

/// Tool configuration files that live outside a rule's scope but change the
/// analyzer's verdict. A change to any of them re-evaluates rules using that
/// adapter regardless of granularity.
/// Repo-root version-manager config files. Tool resolution runs inside the
/// materialized index, so only root-level files apply; nested configs affect
/// processes under their own directory and are not inputs to project-wide
/// checks.
const MISE_CONFIG_PATHS: &[&str] = &[
    "mise.toml",
    ".mise.toml",
    ".config/mise.toml",
    ".config/mise/config.toml",
    ".tool-versions",
    "mise.lock",
];

const RUSTUP_CONFIG_PATHS: &[&str] = &[
    "rust-toolchain.toml",
    "rust-toolchain",
    ".cargo/config.toml",
    ".cargo/config",
];

fn adapter_config_globs(adapter: AdapterId) -> &'static [&'static str] {
    match adapter {
        AdapterId::Oxlint => &[
            "**/.oxlintrc.json",
            "**/.oxlintrc.jsonc",
            "**/oxlint.json",
            "**/oxlint.jsonc",
        ],
        AdapterId::Biome => &["**/biome.json", "**/biome.jsonc"],
        AdapterId::Knip => &[
            "**/knip.json",
            "**/knip.jsonc",
            "**/knip.ts",
            "**/knip.js",
            "**/package.json",
            "**/package-lock.json",
            "**/pnpm-lock.yaml",
            "**/yarn.lock",
            "**/bun.lock",
            "**/bun.lockb",
            "**/tsconfig.json",
        ],
        AdapterId::AstGrep => &["**/sgconfig.yml", "**/sgconfig.yaml"],
        AdapterId::Clippy => &[
            "**/Cargo.toml",
            "**/clippy.toml",
            "**/.clippy.toml",
            "**/Cargo.lock",
        ],
        AdapterId::Command => &[crate::commands::REGISTRY_PATH],
    }
}

fn adapter_configs_changed(rule: &LoadedRule, old: &IndexMap, new: &IndexMap) -> bool {
    let adapters: BTreeSet<AdapterId> = rule
        .checks
        .iter()
        .filter_map(|c| match c {
            crate::rule::loader::ResolvedCheck::External { adapter, .. } => Some(*adapter),
            _ => None,
        })
        .collect();
    if adapters.is_empty() {
        return false;
    }
    let changed = changed_paths(old, new);
    // `.guard/baseline.json` suppresses external findings, so it is an input
    // to every external check regardless of the rule's file scope.
    if changed
        .iter()
        .any(|p| p == crate::checks::baseline::BASELINE_PATH)
    {
        return true;
    }
    let any_match = |pats: &[&str]| {
        pats.iter().any(|pat| {
            let glob = globset::GlobBuilder::new(pat)
                .literal_separator(true)
                .build()
                .expect("adapter config glob is a constant");
            let m = glob.compile_matcher();
            changed.iter().any(|p| m.is_match(p))
        })
    };
    for adapter in adapters {
        if any_match(adapter_config_globs(adapter)) {
            return true;
        }
        // mise config can steer any dispatcher-resolved tool, including a
        // mise-managed Rust toolchain behind the cargo proxy or a shim
        // invoked by a command contract; rustup config only affects clippy.
        if any_match(MISE_CONFIG_PATHS) {
            return true;
        }
        if adapter == AdapterId::Clippy && any_match(RUSTUP_CONFIG_PATHS) {
            return true;
        }
    }
    false
}
