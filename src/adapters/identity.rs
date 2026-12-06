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
}

impl WrapperStates {
    pub fn new() -> Self {
        Self {
            rustup: None,
            mise: None,
        }
    }

    /// Identity for `binary`, or `None` when the binary is not a recognized
    /// dispatcher artifact and the caller should use a plain fingerprint or
    /// version probe instead.
    pub fn identity(&mut self, binary: &Path) -> Option<String> {
        if self.is_mise_shim(binary) {
            return Some(format!("fx:mi:{}", self.mise_fingerprint()));
        }
        if self.is_rustup_proxy(binary) {
            return Some(format!("fx:ru:{}", self.rustup_fingerprint(binary)));
        }
        None
    }

    fn is_mise_shim(&self, binary: &Path) -> bool {
        mise_data_dir()
            .map(|d| d.join("shims"))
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

/// Record one path's type/size/mtime — or `missing` — under `label`.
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
        Err(_) => feed(hasher, label, b"missing"),
    }
}

fn feed_file_contents(hasher: &mut Sha256, label: &str, path: &Path) {
    match std::fs::read(path) {
        Ok(bytes) => {
            let digest = Sha256::digest(&bytes);
            feed(hasher, label, &digest);
        }
        Err(_) => feed(hasher, label, b"missing"),
    }
}

/// Record `dir` plus every direct child: sorted name, type, and stat. One
/// level only — callers compose levels explicitly to bound the walk.
fn feed_dir_map(hasher: &mut Sha256, label: &str, dir: &Path) {
    feed_path_stat(hasher, label, dir);
    let mut entries: Vec<(String, bool)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            entries.push((name, is_dir));
        }
    }
    entries.sort();
    for (name, is_dir) in entries {
        let child = dir.join(&name);
        let clabel = format!("{label}/{name}");
        feed(hasher, &clabel, if is_dir { b"d" } else { b"f" });
        feed_path_stat(hasher, &clabel, &child);
    }
}

fn ancestor_config_files(names: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dir = std::env::current_dir().ok();
    while let Some(d) = dir {
        for name in names {
            let p = d.join(name);
            if p.is_file() {
                out.push(p);
            }
        }
        dir = d.parent().map(|p| p.to_path_buf());
    }
    out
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
/// covers the installs plugin/version map (names + dir mtimes), every config
/// file mise could read, MISE_* env, and the data dir itself.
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
        feed_file_contents(&mut h, "global-mise-toml", &home.join(".mise.toml"));
    }
    for p in ancestor_config_files(&[
        "mise.toml",
        ".mise.toml",
        ".config/mise.toml",
        ".config/mise/config.toml",
    ]) {
        feed_file_contents(&mut h, &format!("cfg:{}", p.display()), &p);
    }
    feed_env_vars(&mut h, |k| k.starts_with("MISE_"), &["MISE_DATA_DIR"]);
    Some(hex(&h.finalize()))
}

/// rustup proxies are hardlinks to the rustup binary and resolve the active
/// toolchain at exec time. The fingerprint covers the proxy itself, every
/// installed toolchain's `bin/` entries, rustup settings, repo
/// `rust-toolchain*` files, and toolchain-selection env vars — any change
/// that could alter `cargo clippy --version` output invalidates identity.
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
    for p in ancestor_config_files(&["rust-toolchain.toml", "rust-toolchain"]) {
        feed_file_contents(&mut h, &format!("cfg:{}", p.display()), &p);
    }
    feed_env_vars(
        &mut h,
        |k| k.starts_with("RUSTUP_"),
        &["RUSTUP_HOME", "CARGO_HOME"],
    );
    Some(hex(&h.finalize()))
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

        unsafe {
            std::env::remove_var("MISE_DATA_DIR");
            std::env::remove_var("CARGO_HOME");
            std::env::remove_var("RUSTUP_HOME");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
