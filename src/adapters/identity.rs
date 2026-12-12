//! Engine identity for dispatcher-managed tool binaries.
//!
//! Version probes launch a process, which the conformance cache must avoid on
//! a full hit. When the resolved binary is a shim or proxy whose real artifact
//! lives behind a version manager, a filesystem fingerprint of the manager's
//! state replaces the probe: any install, upgrade, config, or toolchain change
//! alters the fingerprint and safely forces re-checking. Managers we cannot
//! fingerprint deterministically fall back to a `--version` probe.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Fingerprint inputs shared by every binary resolved through the same
/// manager, so `engine_identities` computes each manager state once per run.
pub struct WrapperStates {
    rustup: Option<String>,
    mise: Option<String>,
    /// Per-binary payload fingerprints for mise-managed tools, keyed by
    /// binary path. Version dirs nest executables deep inside `node_modules`
    /// trees, so each binary gets a recursive fingerprint scoped to the
    /// plugin that can back it.
    mise_deep: BTreeMap<String, String>,
}

impl WrapperStates {
    pub fn new() -> Self {
        Self {
            rustup: None,
            mise: None,
            mise_deep: BTreeMap::new(),
        }
    }

    /// Identity for `binary`, or `None` when the binary is not a recognized
    /// dispatcher artifact and the caller should use a plain fingerprint or
    /// version probe instead.
    pub fn identity(&mut self, binary: &Path) -> Option<String> {
        if self.is_rustup_proxy(binary) || self.is_mise_rust_proxy(binary) {
            return Some(format!("fx:ru:{}", self.rustup_fingerprint(binary)));
        }
        if self.is_mise_managed(binary) {
            let key = binary.to_string_lossy().into_owned();
            let name = binary
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let deep = self
                .mise_deep
                .entry(key)
                .or_insert_with(|| mise_payload_fingerprint(&name, binary).unwrap_or_default())
                .clone();
            // mise's rust backend proxies into rustup, whose toolchains live
            // outside `installs/`; folding the rustup fingerprint into every
            // mise identity keeps those rewrites visible (safe over-invalidation).
            let proxy = cargo_home_bin()
                .map(|d| d.join("cargo"))
                .unwrap_or_else(|| binary.to_path_buf());
            let ru = self.rustup_fingerprint(&proxy);
            return Some(format!("fx:mi:{}:{}:{}", self.mise_fingerprint(), deep, ru));
        }
        None
    }

    /// `true` when `binary` resolves anywhere inside the mise data dir —
    /// shims, `installs/<plugin>/<version>/` payloads (activated mise puts
    /// versioned bin dirs directly on PATH), or `rust-proxies`.
    fn is_mise_managed(&self, binary: &Path) -> bool {
        mise_data_dir()
            .map(|d| binary.starts_with(&d))
            .unwrap_or(false)
    }

    /// mise's rust backend keeps rustup-style proxies under
    /// `<data>/rust-proxies`; they dispatch into `RUSTUP_HOME` toolchains.
    fn is_mise_rust_proxy(&self, binary: &Path) -> bool {
        mise_data_dir()
            .map(|d| d.join("rust-proxies"))
            .map(|d| binary.starts_with(&d))
            .unwrap_or(false)
    }

    fn is_rustup_proxy(&self, binary: &Path) -> bool {
        cargo_home_bin()
            .map(|d| binary.starts_with(&d))
            .unwrap_or(false)
    }

    fn mise_fingerprint(&mut self) -> String {
        self.mise
            .get_or_insert_with(|| mise_state_fingerprint().unwrap_or_default())
            .clone()
    }

    fn rustup_fingerprint(&mut self, binary: &Path) -> String {
        if self.rustup.is_none() {
            self.rustup = Some(rustup_state_fingerprint(binary).unwrap_or_default());
        }
        self.rustup.clone().unwrap_or_default()
    }
}

/// `true` when `binary` resolves inside the mise shims directory, i.e. it is
/// a dispatcher artifact whose version config is discovered from the process
/// cwd — which for guard is a materialized index in the system temp dir, not
/// the checked repository.
pub(crate) fn is_mise_shim(binary: &Path) -> bool {
    mise_data_dir()
        .map(|d| binary.starts_with(d.join("shims")))
        .unwrap_or(false)
}

/// User home across platforms: `HOME` on unix-likes, `USERPROFILE` (with
/// `HOMEDRIVE`+`HOMEPATH` fallback) on Windows.
fn home_dir() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("HOME") {
        return Some(PathBuf::from(h));
    }
    if let Some(p) = std::env::var_os("USERPROFILE") {
        return Some(PathBuf::from(p));
    }
    match (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH")) {
        (Some(d), Some(p)) => Some(PathBuf::from(d).join(p)),
        _ => None,
    }
}

fn cargo_home_bin() -> Option<PathBuf> {
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".cargo")))?;
    Some(home.join("bin"))
}

/// mise data dir: `MISE_DATA_DIR` is authoritative when set. Otherwise the
/// platform conventions apply — `XDG_DATA_HOME`/`~/.local/share` on unix,
/// `%LOCALAPPDATA%`/`%APPDATA%` on Windows (matching mise's own `dirs`-based
/// resolution). Among platform candidates the first existing directory wins;
/// when none exist the first candidate keeps fingerprints deterministic.
fn mise_data_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("MISE_DATA_DIR") {
        return Some(PathBuf::from(d));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    #[cfg(unix)]
    {
        if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
            candidates.push(Path::new(&x).join("mise"));
        }
    }
    #[cfg(windows)]
    for var in ["LOCALAPPDATA", "APPDATA"] {
        if let Some(d) = std::env::var_os(var) {
            candidates.push(Path::new(&d).join("mise"));
        }
    }
    if let Some(h) = home_dir() {
        candidates.push(h.join(".local/share/mise"));
    }
    candidates
        .iter()
        .find(|p| p.is_dir())
        .cloned()
        .or_else(|| candidates.into_iter().next())
}

fn rustup_home() -> Option<PathBuf> {
    std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".rustup")))
}

fn feed(hasher: &mut Sha256, label: &str, payload: &[u8]) {
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    hasher.update(payload);
    hasher.update(b"\0");
}

/// Record one path's type/size/mtime. `NotFound` records `missing`; any other
/// error records the error kind so unreadable state can never alias to a
/// legitimately absent or empty path (fail-closed).
fn feed_path_stat(hasher: &mut Sha256, label: &str, path: &Path) {
    match std::fs::metadata(path) {
        Ok(m) => {
            let mtime = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            feed(
                hasher,
                label,
                format!("{}:{}:{}", m.len(), mtime, m.is_dir()).as_bytes(),
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => feed(hasher, label, b"missing"),
        Err(e) => feed(hasher, label, format!("error:{}", e.kind()).as_bytes()),
    }
}

fn feed_file_contents(hasher: &mut Sha256, label: &str, path: &Path) {
    match std::fs::read(path) {
        Ok(bytes) => {
            let digest = Sha256::digest(&bytes);
            feed(hasher, label, &digest);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => feed(hasher, label, b"missing"),
        Err(e) => feed(hasher, label, format!("error:{}", e.kind()).as_bytes()),
    }
}

/// Record `dir` plus every direct child: sorted name, type, and stat. One
/// level only — callers compose levels explicitly to bound the walk.
fn feed_dir_map(hasher: &mut Sha256, label: &str, dir: &Path) {
    feed_path_stat(hasher, label, dir);
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            feed(
                hasher,
                &format!("{label}/!read"),
                format!("{}", e.kind()).as_bytes(),
            );
            return;
        }
    };
    let mut entries: Vec<(String, bool)> = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
        entries.push((name, is_dir));
    }
    entries.sort();
    for (name, is_dir) in entries {
        let child = dir.join(&name);
        let clabel = format!("{label}/{name}");
        feed(hasher, &clabel, if is_dir { b"d" } else { b"f" });
        feed_path_stat(hasher, &clabel, &child);
    }
}

fn feed_env_vars(hasher: &mut Sha256, keep: impl Fn(&str) -> bool, skip: &[&str]) {
    let vars: BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| keep(k) && !skip.contains(&k.as_str()))
        .collect();
    for (k, v) in vars {
        feed(hasher, &format!("env:{k}"), v.as_bytes());
    }
}

/// mise resolves `<data>/installs/<plugin>/<version>`; version selection is a
/// function of config files plus the installed version set, so the fingerprint
/// covers the installs plugin/version map (names + dir mtimes), machine-global
/// config files, and MISE_* env. Repository config files are *not* part of
/// engine identity: they are index content, and the conformance cache already
/// re-evaluates affected rules when index paths change (see
/// `adapter_config_globs`). Working-tree ancestors of the guard process are
/// deliberately excluded — tool resolution never reads them.
fn mise_state_fingerprint() -> Option<String> {
    let mut h = Sha256::new();
    if let Some(root) = mise_data_dir() {
        feed(&mut h, "data", root.to_string_lossy().as_bytes());
        feed_path_stat(&mut h, "data", &root);
        let installs = root.join("installs");
        feed_dir_map(&mut h, "installs", &installs);
        if let Ok(rd) = std::fs::read_dir(&installs) {
            for plugin in rd.flatten() {
                if plugin.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    feed_dir_map(
                        &mut h,
                        &format!("installs/{}", plugin.file_name().to_string_lossy()),
                        &plugin.path(),
                    );
                }
            }
        }
    }
    if let Some(home) = home_dir() {
        let home = home.as_path();
        feed_file_contents(
            &mut h,
            "global-config",
            &home.join(".config/mise/config.toml"),
        );
        feed_file_contents(
            &mut h,
            "global-config-local",
            &home.join(".config/mise/config.local.toml"),
        );
        feed_file_contents(&mut h, "global-mise-toml", &home.join(".mise.toml"));
    }
    feed_env_vars(&mut h, |k| k.starts_with("MISE_"), &["MISE_DATA_DIR"]);
    Some(hex(&h.finalize()))
}

/// Normalize a tool or plugin name for matching: case-folded with `-`, `_`,
/// and `.` removed, so `ast-grep` matches plugin `npm-ast-grep-cli` and
/// `cargo-cleaner` matches `cargo-cargo-cleaner`.
fn normalize_tool_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Recursive stat fingerprint of one version dir: every entry's name, type,
/// size, and mtime, depth-first with sorted siblings for determinism. Symlink
/// entries record both the link stat and the resolved target stat; symlinked
/// directories are never descended (their real dirs are walked directly, and
/// descending would risk cycles). Read failures feed the error kind so
/// unreadable state can never alias to an absent or empty tree.
fn feed_tree(hasher: &mut Sha256, label: &str, dir: &Path) {
    feed_path_stat(hasher, label, dir);
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            feed(
                hasher,
                &format!("{label}/!read"),
                format!("{}", e.kind()).as_bytes(),
            );
            return;
        }
    };
    let mut entries: Vec<(String, Option<std::fs::FileType>)> = Vec::new();
    let mut iter_errors = 0u32;
    for e in rd {
        match e {
            Ok(e) => entries.push((
                e.file_name().to_string_lossy().into_owned(),
                e.file_type().ok(),
            )),
            Err(_) => iter_errors += 1,
        }
    }
    if iter_errors > 0 {
        feed(
            hasher,
            &format!("{label}/!iter"),
            iter_errors.to_string().as_bytes(),
        );
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, ftype) in entries {
        let child = dir.join(&name);
        let clabel = format!("{label}/{name}");
        let Some(ftype) = ftype else {
            feed(hasher, &clabel, b"error:FileType");
            continue;
        };
        feed(
            hasher,
            &clabel,
            if ftype.is_dir() {
                b"d"
            } else if ftype.is_symlink() {
                b"l"
            } else {
                b"f"
            },
        );
        // lstat the entry itself, then stat the target for symlinks so a
        // retargeted link changes the fingerprint even when the link text
        // (which we do not read) stays the same length.
        match std::fs::symlink_metadata(&child) {
            Ok(m) => {
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                feed(
                    hasher,
                    &format!("{clabel}$"),
                    format!("{}:{}:{}", m.len(), mtime, m.is_dir()).as_bytes(),
                );
            }
            Err(e) => feed(
                hasher,
                &format!("{clabel}$"),
                format!("error:{}", e.kind()).as_bytes(),
            ),
        }
        if ftype.is_symlink() {
            feed_path_stat(hasher, &format!("{clabel}>"), &child);
        }
        if ftype.is_dir() {
            feed_tree(hasher, &clabel, &child);
        }
    }
}

/// Deep fingerprint of the installed payload behind a mise shim. The shallow
/// `mise_state_fingerprint` covers the plugin/version map but not file
/// contents below each version dir, so an in-place rewrite of a nested
/// executable (e.g. a `.node` binding under `node_modules`) would go
/// unnoticed. Scoping the recursive walk to plugins that can back `tool`
/// keeps the cost proportional to the checkers actually in use; when no
/// plugin name matches, every version dir is walked so the coverage stays
/// sound for exotic plugin naming.
fn mise_payload_fingerprint(tool: &str, binary: &Path) -> Option<String> {
    let data = mise_data_dir()?;
    let installs = data.join("installs");
    let mut h = Sha256::new();
    feed_path_stat(&mut h, "resolved", binary);
    // Activated mise puts `installs/<plugin>/<version>/` bin dirs directly on
    // PATH, so the binary's own location authoritatively names the plugin —
    // no name matching needed and no sibling plugins are walked.
    if let Ok(rest) = binary.strip_prefix(&installs) {
        let mut comps = rest.components();
        if let (Some(plugin), Some(_version), _) = (comps.next(), comps.next(), comps.next_back()) {
            let plugin = plugin.as_os_str().to_string_lossy().into_owned();
            feed_tree(&mut h, &format!("plugin:{plugin}"), &installs.join(&plugin));
            return Some(hex(&h.finalize()));
        }
    }
    let needle = normalize_tool_name(tool.trim_end_matches(".exe"));
    let mut plugins: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&installs) {
        for p in rd.flatten() {
            if p.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                plugins.push(p.path());
            }
        }
    }
    plugins.sort();
    // Match on the full tool name and on its first `-`/`_`/`.`-separated
    // segment, so suffixed shim names (`knip-bun`, `oxlint-darwin-arm64`)
    // still scope to their plugin (`npm-knip`, `npm-oxlint`).
    let mut needles: Vec<String> = vec![needle.clone()];
    if let Some(first) = tool
        .trim_end_matches(".exe")
        .split(['-', '_', '.'])
        .find(|s| !s.is_empty())
    {
        let n = normalize_tool_name(first);
        if n.len() >= 3 && !needles.contains(&n) {
            needles.push(n);
        }
    }
    let mut matched = false;
    for plugin in &plugins {
        let pname = plugin
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let pnorm = normalize_tool_name(&pname);
        if !needles.iter().any(|n| pnorm.contains(n)) {
            continue;
        }
        matched = true;
        feed_tree(&mut h, &format!("plugin:{pname}"), plugin);
    }
    if !matched {
        // No plugin name contains the tool name (e.g. a renamed bin such as
        // `sg` for `npm-ast-grep-cli`): coverage cannot be scoped, so walk
        // every version dir. Rare and slow, but never silently shallow.
        for plugin in &plugins {
            let pname = plugin
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            feed_tree(&mut h, &format!("plugin:{pname}"), plugin);
        }
    }
    Some(hex(&h.finalize()))
}

/// rustup proxies are hardlinks to the rustup binary and resolve the active
/// toolchain at exec time from the process cwd — the materialized index —
/// plus machine-global state. The fingerprint covers the proxy itself,
/// every installed toolchain's `bin/` entries, rustup settings, and
/// toolchain-selection env vars. Repository `rust-toolchain*` files are
/// index content handled by the conformance cache's config globs, not by
/// engine identity.
fn rustup_state_fingerprint(binary: &Path) -> Option<String> {
    let mut h = Sha256::new();
    feed_path_stat(&mut h, "proxy", binary);
    if let Some(root) = rustup_home() {
        feed(&mut h, "home", root.to_string_lossy().as_bytes());
        feed_file_contents(&mut h, "settings", &root.join("settings.toml"));
        let toolchains = root.join("toolchains");
        feed_dir_map(&mut h, "toolchains", &toolchains);
        if let Ok(rd) = std::fs::read_dir(&toolchains) {
            for tc in rd.flatten() {
                if tc.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    feed_dir_map(
                        &mut h,
                        &format!("bin:{}", tc.file_name().to_string_lossy()),
                        &tc.path().join("bin"),
                    );
                }
            }
        }
    }
    feed_env_vars(
        &mut h,
        |k| k.starts_with("RUSTUP_"),
        &["RUSTUP_HOME", "CARGO_HOME"],
    );
    Some(hex(&h.finalize()))
}

/// Result of scanning the ancestors of the tool-execution scratch dir for
/// files that tools discover by walking up from their cwd.
#[derive(Debug, Clone)]
pub struct AmbientState {
    /// Fingerprint of every marker found; constant when the environment is
    /// clean, so it can be folded into engine identities safely.
    pub fingerprint: String,
    /// Marker paths found in the scratch dir or any ancestor, nearest first.
    pub markers: Vec<PathBuf>,
}

impl AmbientState {
    pub fn is_clean(&self) -> bool {
        self.markers.is_empty()
    }
}

/// Project markers that version managers, language toolchains, and analyzers
/// discover by walking *up* from the process cwd. Tool processes run inside a
/// materialized index under the system temp dir, whose ancestors are shared
/// and uncontrolled — a stray `mise.toml`, `Cargo.toml`, or `.git` there would
/// silently merge into tool resolution, violating the index-content-only
/// contract. The set is deliberately broad: detection fails closed rather than
/// guessing which of the spawned tools would be affected.
const ANCESTOR_MARKERS: &[&str] = &[
    // version managers and toolchain selectors
    ".tool-versions",
    "mise.toml",
    ".mise.toml",
    ".config/mise/config.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".nvmrc",
    ".node-version",
    ".python-version",
    ".ruby-version",
    ".go-version",
    ".java-version",
    ".perl-version",
    ".php-version",
    ".rvmrc",
    ".sdkmanrc",
    // rust / cargo
    "Cargo.toml",
    ".cargo/config",
    ".cargo/config.toml",
    // javascript / typescript ecosystem
    "package.json",
    "node_modules",
    "pnpm-workspace.yaml",
    ".npmrc",
    ".yarnrc.yml",
    "deno.json",
    "deno.jsonc",
    "biome.json",
    "biome.jsonc",
    ".oxlintrc.json",
    "oxlint.json",
    "knip.json",
    "knip.ts",
    "sgconfig.yml",
    "sgconfig.yaml",
    "eslint.config.js",
    "eslint.config.mjs",
    "eslint.config.cjs",
    "eslint.config.ts",
    ".eslintrc",
    ".eslintrc.js",
    ".eslintrc.cjs",
    ".eslintrc.json",
    ".eslintrc.yml",
    ".eslintrc.yaml",
    "tsconfig.json",
    "jsconfig.json",
    ".babelrc",
    "babel.config.js",
    "babel.config.cjs",
    "babel.config.mjs",
    "babel.config.json",
    ".prettierrc",
    ".prettierrc.json",
    "prettier.config.js",
    "prettier.config.mjs",
    "prettier.config.cjs",
    // python
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    // go
    "go.mod",
    "go.work",
    // ruby / php / jvm
    "Gemfile",
    "composer.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    // nix / direnv
    "flake.nix",
    "devenv.nix",
    "shell.nix",
    "default.nix",
    ".envrc",
    // VCS escape: tools that shell out to git/jj would leave the index and
    // read an unrelated repository's metadata.
    ".git",
    ".jj",
];

/// Collect every marker found in `dir` itself or any ancestor. `dir` is the
/// guard-owned scratch root: its own entries are ours, and everything above
/// it is shared machine state that must not influence tool resolution.
pub fn ancestor_markers(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for ancestor in dir.ancestors() {
        for marker in ANCESTOR_MARKERS {
            let candidate = ancestor.join(marker);
            // symlink_metadata (not exists) also catches dangling symlinks,
            // which tools may still attempt to read.
            if std::fs::symlink_metadata(&candidate).is_ok() {
                found.push(candidate);
            }
        }
    }
    found
}

/// Fingerprint the ambient state above `dir`: marker paths plus a stat of
/// each, so content edits that bump mtime still invalidate engine identity.
pub fn ambient_state(dir: &Path) -> AmbientState {
    let markers = ancestor_markers(dir);
    let mut h = Sha256::new();
    for marker in &markers {
        feed(&mut h, "marker", marker.to_string_lossy().as_bytes());
        feed_path_stat(&mut h, "stat", marker);
    }
    AmbientState {
        fingerprint: hex(&h.finalize()),
        markers,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapper_fingerprints_track_manager_state() {
        let tmp = std::env::temp_dir().join(format!("guard-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        // Fake mise layout: <data>/shims/oxlint, installs/<plugin>/<version>
        let mise_data = tmp.join("mise");
        let shims = mise_data.join("shims");
        let installs = mise_data.join("installs").join("npm-oxlint").join("1.0.0");
        std::fs::create_dir_all(&shims).unwrap();
        std::fs::create_dir_all(&installs).unwrap();
        std::fs::write(shims.join("oxlint"), b"shim").unwrap();
        std::fs::write(installs.join("oxlint"), b"bin").unwrap();
        // Fake rustup layout: <cargo_home>/bin/cargo + toolchains/<tc>/bin/*
        let cargo_home = tmp.join("cargo");
        let rustup = tmp.join("rustup");
        std::fs::create_dir_all(cargo_home.join("bin")).unwrap();
        std::fs::create_dir_all(rustup.join("toolchains").join("stable-x").join("bin")).unwrap();
        std::fs::write(cargo_home.join("bin").join("cargo"), b"proxy").unwrap();
        std::fs::write(
            rustup
                .join("toolchains")
                .join("stable-x")
                .join("bin")
                .join("cargo"),
            b"cargo",
        )
        .unwrap();
        std::fs::write(
            rustup.join("settings.toml"),
            b"default_toolchain = \"stable-x\"",
        )
        .unwrap();

        // These variables are read only by this module; all env-dependent
        // assertions live in this single test so no parallel test observes
        // the mutated values.
        unsafe {
            std::env::set_var("MISE_DATA_DIR", &mise_data);
            std::env::set_var("CARGO_HOME", &cargo_home);
            std::env::set_var("RUSTUP_HOME", &rustup);
        }

        let shim = shims.join("oxlint");
        let proxy = cargo_home.join("bin").join("cargo");
        let mut states = WrapperStates::new();
        let mi1 = states.identity(&shim).unwrap();
        let mi2 = states.identity(&shim).unwrap();
        assert!(mi1.starts_with("fx:mi:"));
        assert_eq!(mi1, mi2, "mise fingerprint must be deterministic");
        let ru1 = states.identity(&proxy).unwrap();
        assert!(ru1.starts_with("fx:ru:"));
        assert_ne!(mi1, ru1);

        // A new installed version changes the mise fingerprint.
        std::fs::create_dir_all(mise_data.join("installs").join("npm-oxlint").join("1.1.0"))
            .unwrap();
        let mut states2 = WrapperStates::new();
        let mi3 = states2.identity(&shim).unwrap();
        assert_ne!(mi1, mi3, "new mise version must change identity");

        // A toolchain bin change changes the rustup fingerprint.
        std::fs::write(
            rustup
                .join("toolchains")
                .join("stable-x")
                .join("bin")
                .join("clippy-driver"),
            b"new",
        )
        .unwrap();
        let mut states3 = WrapperStates::new();
        let ru2 = states3.identity(&proxy).unwrap();
        assert_ne!(ru1, ru2, "toolchain change must change identity");

        // An in-place rewrite of a nested executable changes the mise
        // payload fingerprint even though no version dir was added.
        let nested = installs.join("node_modules").join(".bin").join("oxlint");
        std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
        std::fs::write(&nested, b"entry-v1").unwrap();
        let mut states4 = WrapperStates::new();
        let mi4 = states4.identity(&shim).unwrap();
        assert_ne!(mi3, mi4, "nested payload add must change identity");
        std::fs::write(&nested, b"entry-v2-rewritten-in-place").unwrap();
        let mut states5 = WrapperStates::new();
        let mi5 = states5.identity(&shim).unwrap();
        assert_ne!(mi4, mi5, "in-place rewrite must change identity");

        // A binary resolved inside `installs/<plugin>/<version>/` (activated
        // mise PATH style) is scoped to its own plugin: payload changes
        // invalidate, unrelated plugin churn does not.
        let payload_bin = installs.join("node_modules").join(".bin").join("oxlint");
        let mut states6 = WrapperStates::new();
        let pi1 = states6.identity(&payload_bin).unwrap();
        assert!(pi1.starts_with("fx:mi:"));
        let other = mise_data
            .join("installs")
            .join("npm-unrelated")
            .join("2.0.0");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("bin"), b"x").unwrap();
        let mut states7 = WrapperStates::new();
        let pi2 = states7.identity(&payload_bin).unwrap();
        // The shallow installs-map fingerprint still covers every plugin, so
        // unrelated churn invalidates too (safe over-invalidation); the deep
        // payload walk is what adds nested-file coverage.
        assert_ne!(pi1, pi2, "installs map change must change identity");
        std::fs::write(&nested, b"entry-v3").unwrap();
        let mut states8 = WrapperStates::new();
        let pi3 = states8.identity(&payload_bin).unwrap();
        assert_ne!(pi2, pi3, "payload rewrite must change installs identity");

        unsafe {
            std::env::remove_var("MISE_DATA_DIR");
            std::env::remove_var("CARGO_HOME");
            std::env::remove_var("RUSTUP_HOME");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ancestor_markers_find_project_config_above_scratch() {
        let tmp = std::env::temp_dir().join(format!("guard-amb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        // <tmp>/polluted/Cargo.toml, scratch at <tmp>/polluted/scratch/x
        let polluted = tmp.join("polluted");
        let scratch = polluted.join("scratch").join("x");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::write(polluted.join("Cargo.toml"), b"[workspace]\n").unwrap();
        // Index content inside the scratch dir is not an ancestor marker.
        std::fs::write(scratch.join("mise.toml"), b"[tools]\n").unwrap();

        let state = ambient_state(&scratch);
        assert!(!state.is_clean());
        assert!(
            state
                .markers
                .iter()
                .any(|p| p.ends_with("Cargo.toml") && p.starts_with(&polluted)),
            "{:?}",
            state.markers
        );
        // The marker inside `scratch` itself is scanned because `scratch` is
        // treated as guard-owned root input; callers pass the scratch *root*,
        // whose direct children are ours. Here `x` plays that role, so
        // `x/mise.toml` is legitimately reported — what matters is that
        // `polluted/Cargo.toml` above it is caught.
        assert!(state.markers.iter().any(|p| p.ends_with("mise.toml")));

        // A tree with no project markers reports none of its own; ambient
        // user-level markers (e.g. ~/.config/mise) may legitimately sit
        // above the temp dir, so assert none are inside the scratch tree
        // and that the fingerprint is stable across calls.
        let clean = tmp.join("clean").join("scratch");
        std::fs::create_dir_all(&clean).unwrap();
        let c1 = ambient_state(&clean);
        let c2 = ambient_state(&clean);
        assert!(
            c1.markers.iter().all(|m| !m.starts_with(&clean)),
            "{:?}",
            c1.markers
        );
        assert_eq!(c1.fingerprint, c2.fingerprint);

        // Editing the marker changes the fingerprint (mtime-based invalidation).
        std::fs::write(polluted.join("Cargo.toml"), b"[workspace]\n# edit\n").unwrap();
        let state2 = ambient_state(&scratch);
        assert_ne!(state.fingerprint, state2.fingerprint);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
