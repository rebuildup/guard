//! Bounded, machine-local records for real `guard check` executions.
//!
//! Records contain only the decision, rule identities, relative paths, and
//! build/catalog fingerprints. They never include source text, diagnostics,
//! environment dumps, or checker output.

use crate::report::Report;
use crate::rule::loader::LoadedRule;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RECORDS: usize = 512;
const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_PATHS: usize = 64;
const MAX_RULE_IDS: usize = 64;
const MAX_ID_CHARS: usize = 128;

#[derive(Debug, Serialize)]
struct Record {
    timestamp_unix_ms: u128,
    machine: String,
    repo_root: String,
    worktree_root: String,
    result: &'static str,
    exit_code: u8,
    invocation_source: &'static str,
    guard_version: String,
    binary_sha256: Option<String>,
    catalog_sha256: Option<String>,
    rule_ids: Vec<String>,
    paths: Vec<String>,
    truncated_rule_ids: bool,
    truncated_paths: bool,
    diagnostic_codes: Vec<String>,
    truncated_diagnostic_codes: bool,
}

/// Aggregates one check result and writes it after enforcement has completed.
pub struct InvocationLog {
    record: Record,
}

impl InvocationLog {
    pub fn new(root: &Path, version: &str) -> Self {
        let repo_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let timestamp_unix_ms = now_unix_ms();
        Self {
            record: Record {
                timestamp_unix_ms,
                machine: machine_name(),
                repo_root: repo_root.display().to_string(),
                worktree_root: repo_root.display().to_string(),
                result: "diagnostic",
                exit_code: 1,
                invocation_source: if std::env::var_os("GUARD_INVOCATION_SOURCE").as_deref()
                    == Some(std::ffi::OsStr::new("pre-commit-hook"))
                {
                    "pre-commit-hook"
                } else {
                    "cli"
                },
                guard_version: version.to_string(),
                binary_sha256: binary_sha256(),
                catalog_sha256: None,
                rule_ids: Vec::new(),
                paths: Vec::new(),
                truncated_rule_ids: false,
                truncated_paths: false,
                diagnostic_codes: Vec::new(),
                truncated_diagnostic_codes: false,
            },
        }
    }

    pub fn repo_root(&mut self, root: &Path) {
        let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        self.record.repo_root = root.display().to_string();
        self.record.worktree_root = root.display().to_string();
    }

    pub fn catalog(&mut self, rules: &[LoadedRule]) {
        let mut hash = Sha256::new();
        for rule in rules {
            hash.update(rule.id.as_bytes());
            hash.update(b"\0");
            hash.update(rule.content_hash.as_bytes());
            hash.update(b"\n");
        }
        self.record.catalog_sha256 = Some(hex_digest(hash.finalize().as_slice()));
    }

    pub fn diagnostic(&mut self, code: &str) {
        self.record
            .diagnostic_codes
            .insert_sorted_bounded(code.to_string(), MAX_RULE_IDS);
    }

    pub fn report(&mut self, report: &Report) {
        self.record.exit_code = report.exit_code();
        self.record.result = if report.violations.iter().any(|violation| violation.required) {
            "deny"
        } else if !report.diagnostics.is_empty() {
            "diagnostic"
        } else {
            "allow"
        };
        let mut rule_ids = BTreeSet::new();
        let mut paths = BTreeSet::new();
        for violation in &report.violations {
            rule_ids.insert(violation.rule_id.clone());
            paths.insert(violation.path.clone());
        }
        for diagnostic in &report.diagnostics {
            rule_ids.insert(diagnostic.rule_id.clone());
        }
        self.record.rule_ids = rule_ids
            .into_iter()
            .take(MAX_RULE_IDS)
            .map(|id| id.chars().take(MAX_ID_CHARS).collect())
            .collect();
        self.record.truncated_rule_ids = report_rule_count(report) > MAX_RULE_IDS;
        self.record.paths = paths
            .iter()
            .take(MAX_PATHS)
            .map(|path| path.chars().take(512).collect())
            .collect();
        self.record.truncated_paths = paths.len() > MAX_PATHS;
        let diagnostic_codes = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.rule_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        self.record.truncated_diagnostic_codes = diagnostic_codes.len() > MAX_RULE_IDS;
        self.record.diagnostic_codes = diagnostic_codes
            .into_iter()
            .take(MAX_RULE_IDS)
            .map(|id| id.chars().take(MAX_ID_CHARS).collect())
            .collect();
    }

    /// A log failure is reported to stderr by the caller and never changes the
    /// allow/deny decision made by the required checks.
    pub fn write(self) -> Result<PathBuf, String> {
        let directory =
            log_directory().ok_or_else(|| "state directory is unavailable".to_string())?;
        write_record(&directory, &self.record)
    }
}

trait BoundedInsert {
    fn insert_sorted_bounded(&mut self, value: String, limit: usize);
}

impl BoundedInsert for Vec<String> {
    fn insert_sorted_bounded(&mut self, value: String, limit: usize) {
        if self.len() < limit && !self.contains(&value) {
            self.push(value);
            self.sort();
        }
    }
}

fn report_rule_count(report: &Report) -> usize {
    report
        .violations
        .iter()
        .map(|violation| violation.rule_id.as_str())
        .chain(
            report
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.rule_id.as_str()),
        )
        .collect::<BTreeSet<_>>()
        .len()
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn machine_name() -> String {
    if let Some(name) = std::env::var_os("HOSTNAME").or_else(|| std::env::var_os("COMPUTERNAME"))
        && !name.is_empty()
    {
        return name.to_string_lossy().chars().take(256).collect();
    }
    Command::new("hostname")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|name| !name.is_empty())
        .map(|name| name.chars().take(256).collect())
        .unwrap_or_else(|| "unknown".to_string())
}

/// SHA-256 of the running executable. Hashing a multi-megabyte binary on
/// every check run dominated the fixed cost of a cache hit, so the digest is
/// cached on disk under the machine-local state directory. The cache key is
/// the binary's stat identity (canonical path, size, mtime, inode, and ctime
/// on Unix): a replaced or rebuilt binary gets a new key and is re-hashed,
/// while an unchanged binary reuses the identical digest it would have
/// computed.
fn binary_sha256() -> Option<String> {
    let path = std::env::current_exe().ok()?;
    let meta = fs::metadata(&path).ok()?;
    let key = binary_digest_key(&path, &meta);
    if let Some(dir) = binary_digest_directory()
        && let Some(digest) = read_cached_digest(&dir, &key)
    {
        return Some(digest);
    }
    let bytes = fs::read(&path).ok()?;
    let digest = hex_digest(Sha256::digest(&bytes).as_slice());
    if let Some(dir) = binary_digest_directory() {
        write_cached_digest(&dir, &key, &digest);
    }
    Some(digest)
}

/// Filesystem identity of the executable: any rewrite, replacement, or
/// rebuild changes at least one component, so a matching key guarantees the
/// cached digest describes this exact file content. ctime is included on
/// Unix because it cannot be restored by user space: a same-size overwrite
/// that resets mtime still bumps ctime.
fn binary_digest_key(path: &Path, meta: &fs::Metadata) -> String {
    let mut key = fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string();
    key.push('\0');
    key.push_str(&meta.len().to_string());
    key.push('\0');
    if let Ok(modified) = meta.modified()
        && let Ok(since) = modified.duration_since(UNIX_EPOCH)
    {
        key.push_str(&since.as_nanos().to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        key.push('\0');
        key.push_str(&meta.ino().to_string());
        // ctime cannot be set back by user space, so a same-size rewrite
        // that restores mtime still changes the key. Without it the cached
        // digest could describe replaced content.
        key.push('\0');
        key.push_str(&meta.ctime().to_string());
        key.push('\0');
        key.push_str(&meta.ctime_nsec().to_string());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        key.push('\0');
        key.push_str(&meta.creation_time().to_string());
    }
    hex_digest(Sha256::digest(key.as_bytes()).as_slice())
}

fn binary_digest_directory() -> Option<PathBuf> {
    log_directory().and_then(|dir| dir.parent().map(|p| p.join("binary-sha256")))
}

fn read_cached_digest(dir: &Path, key: &str) -> Option<String> {
    let text = fs::read_to_string(dir.join(format!("{key}.digest"))).ok()?;
    let digest = text.trim();
    (digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| digest.to_string())
}

fn write_cached_digest(dir: &Path, key: &str, digest: &str) {
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    let _ = fs::write(dir.join(format!("{key}.digest")), format!("{digest}\n"));
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn log_directory() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        return std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
            .map(|home| {
                home.join("Library")
                    .join("Logs")
                    .join("guard")
                    .join("invocations")
            });
    }
    #[cfg(target_os = "windows")]
    {
        return std::env::var_os("LOCALAPPDATA")
            .filter(|local| !local.is_empty())
            .map(PathBuf::from)
            .map(|local| local.join("guard").join("logs").join("invocations"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(state) = std::env::var_os("XDG_STATE_HOME")
            && !state.is_empty()
        {
            return Some(PathBuf::from(state).join("guard").join("invocations"));
        }
        return std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
            .map(|home| {
                home.join(".local")
                    .join("state")
                    .join("guard")
                    .join("invocations")
            });
    }
    #[allow(unreachable_code)]
    None
}

fn prune(directory: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let paths = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect::<Vec<_>>();
    if paths.len() <= keep {
        return;
    }
    let mut files = paths
        .into_iter()
        .filter_map(|path| {
            let modified = fs::metadata(&path).ok()?.modified().ok()?;
            Some((modified, path))
        })
        .collect::<Vec<_>>();
    files.sort_by_key(|entry| entry.0);
    let remove_count = files.len().saturating_sub(keep);
    for (_, path) in files.into_iter().take(remove_count) {
        let _ = fs::remove_file(path);
    }
}

fn write_record(directory: &Path, record: &Record) -> Result<PathBuf, String> {
    fs::create_dir_all(directory)
        .map_err(|error| format!("cannot create {}: {error}", directory.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("cannot secure log directory: {error}"))?;
    }
    prune(directory, MAX_RECORDS.saturating_sub(1));

    let mut bytes =
        serde_json::to_vec(record).map_err(|error| format!("cannot serialize record: {error}"))?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err("record exceeds size limit".to_string());
    }
    bytes.push(b'\n');
    let base = now_unix_nanos();
    let mut created = None;
    for attempt in 0..8 {
        let path = directory.join(format!("{base}-{}-{attempt}.json", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(&bytes) {
                    let _ = fs::remove_file(&path);
                    return Err(format!("cannot write record: {error}"));
                }
                created = Some(path);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("cannot create record: {error}")),
        }
    }
    let path = created.ok_or_else(|| "cannot allocate a unique record name".to_string())?;
    prune(directory, MAX_RECORDS);
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::{InvocationLog, write_record};
    use crate::checks::Violation;
    use crate::report::Report;
    use std::path::PathBuf;

    #[test]
    fn writes_a_bounded_privacy_safe_record_for_allow() {
        let root = PathBuf::from("/tmp/guard-logging-test-repo");
        let mut log = InvocationLog::new(&root, "0.1.0");
        log.record.catalog_sha256 = Some("catalog".to_string());
        log.report(&Report {
            violations: Vec::new(),
            diagnostics: Vec::new(),
            format: crate::report::Format::Text,
        });
        let directory = std::env::temp_dir().join(format!(
            "guard-invocation-log-test-{}-{}",
            std::process::id(),
            super::now_unix_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = write_record(&directory, &log.record).unwrap();
        let record = std::fs::read_to_string(&path).unwrap();
        assert!(record.contains("\"result\":\"allow\""));
        assert!(record.contains("\"binary_sha256\""));
        assert!(record.contains("\"invocation_source\":\"cli\""));
        assert!(!record.contains("source_content"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn records_denials_without_check_output_or_source_text() {
        let mut log = InvocationLog::new(PathBuf::from("/tmp/guard-proof").as_path(), "0.1.0");
        log.report(&Report {
            violations: vec![Violation {
                rule_id: "naming/temporary-names".to_string(),
                rule_title: "temporary names".to_string(),
                check: "path.token".to_string(),
                path: "src/tmp-handler.rs".to_string(),
                condition: "source must not appear in the log".to_string(),
                message: "secret source text".to_string(),
                suggestion: None,
                required: true,
                ..Default::default()
            }],
            diagnostics: Vec::new(),
            format: crate::report::Format::Text,
        });
        let directory = std::env::temp_dir().join(format!(
            "guard-invocation-log-deny-test-{}-{}",
            std::process::id(),
            super::now_unix_nanos()
        ));
        let path = write_record(&directory, &log.record).unwrap();
        let record = std::fs::read_to_string(path).unwrap();
        assert!(record.contains("\"result\":\"deny\""));
        assert!(record.contains("naming/temporary-names"));
        assert!(record.contains("src/tmp-handler.rs"));
        assert!(!record.contains("secret source text"));
        assert!(!record.contains("source must not appear"));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn binary_digest_cache_roundtrips_and_rejects_garbage() {
        let dir = std::env::temp_dir().join(format!(
            "guard-digest-test-{}-{}",
            std::process::id(),
            super::now_unix_nanos()
        ));
        let digest = "ab".repeat(32);
        super::write_cached_digest(&dir, "key1", &digest);
        assert_eq!(
            super::read_cached_digest(&dir, "key1"),
            Some(digest.clone())
        );
        assert_eq!(super::read_cached_digest(&dir, "missing"), None);
        std::fs::write(dir.join("key2.digest"), "not-a-digest\n").unwrap();
        assert_eq!(super::read_cached_digest(&dir, "key2"), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn binary_digest_key_tracks_ctime_when_mtime_is_restored() {
        let dir = std::env::temp_dir().join(format!(
            "guard-digest-key-test-{}-{}",
            std::process::id(),
            super::now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bin");
        std::fs::write(&path, b"aaaaaaaa").unwrap();
        let key1 = super::binary_digest_key(&path, &std::fs::metadata(&path).unwrap());
        // Same-size overwrite with mtime restored: path, size, mtime, and
        // inode are all identical; only ctime (not user-settable) differs.
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::write(&path, b"bbbbbbbb").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let key2 = super::binary_digest_key(&path, &meta);
        assert_ne!(key1, key2);
        // An unchanged file keeps reusing its key.
        assert_eq!(key2, super::binary_digest_key(&path, &meta));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn binary_sha256_is_stable_and_matches_the_exe() {
        use sha2::Digest as _;
        let first = super::binary_sha256();
        let second = super::binary_sha256();
        assert!(first.is_some());
        assert_eq!(first, second);
        let exe = std::env::current_exe().unwrap();
        let bytes = std::fs::read(&exe).unwrap();
        let expected = super::hex_digest(sha2::Sha256::digest(&bytes).as_slice());
        assert_eq!(first.unwrap(), expected);
    }

    #[test]
    fn retention_prunes_records_to_the_configured_limit() {
        let directory = std::env::temp_dir().join(format!(
            "guard-invocation-log-retention-test-{}-{}",
            std::process::id(),
            super::now_unix_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        for index in 0..super::MAX_RECORDS + 3 {
            std::fs::write(directory.join(format!("old-{index}.json")), b"{}\n").unwrap();
        }
        let log = InvocationLog::new(PathBuf::from("/tmp/guard-proof").as_path(), "0.1.0");
        let _ = write_record(&directory, &log.record).unwrap();
        let count = std::fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .count();
        assert_eq!(count, super::MAX_RECORDS);
        let _ = std::fs::remove_dir_all(directory);
    }
}
