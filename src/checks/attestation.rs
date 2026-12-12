//! Provenance-bound exception attestation (`exceptions[].attestation`).
//!
//! An exception with `attestation.kind = "sha256-manifest"` only suppresses a
//! violation when the violating path is registered in one of the manifest
//! files matched by `attestation.manifest` (a glob over index paths) AND the
//! recorded sha256 equals the sha256 of the file's index blob content.
//!
//! Manifest format (`version: 1`):
//!
//! ```json
//! { "version": 1, "files": { "<repo-relative-path>": "<sha256 hex>" } }
//! ```
//!
//! Fail-closed rules: a missing, malformed, or unreadable manifest attests
//! nothing; a path absent from every manifest, listed with a conflicting hash
//! across manifests, or whose content hash differs is not attested. Manifest
//! parsing problems surface as diagnostics on the owning rule.

use crate::index::{self, IndexSnapshot};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const MANIFEST_FORMAT_VERSION: u32 = 1;

#[derive(Deserialize)]
struct ManifestFile {
    version: u32,
    #[serde(default)]
    files: BTreeMap<String, String>,
}

/// Compiled but unresolved attestation spec from a rule file.
pub struct AttestationSpec {
    pub manifest_glob: globset::GlobSet,
    /// Filled by `resolve`: path -> expected sha256 union over manifests.
    pub expected: BTreeMap<String, String>,
    /// Paths listed with different hashes across manifests: never attested.
    pub conflicts: BTreeSet<String>,
    /// path -> actual sha256 of index content, shared across all specs.
    pub actual: std::sync::Arc<HashMap<String, String>>,
    /// Manifest blob oids, for cache-invalidation fingerprints.
    pub revision: String,
}

impl AttestationSpec {
    pub fn is_attested(&self, path: &str) -> bool {
        if self.conflicts.contains(path) {
            return false;
        }
        match (self.expected.get(path), self.actual.get(path)) {
            (Some(expected), Some(actual)) => expected == actual,
            _ => false,
        }
    }
}

/// Build the manifest glob for an attestation spec; validates `kind`.
pub fn compile(spec: &crate::rule::model::Attestation) -> Result<globset::GlobSet, String> {
    if spec.kind != "sha256-manifest" {
        return Err(format!("unsupported attestation kind `{}`", spec.kind));
    }
    let g = globset::GlobBuilder::new(&spec.manifest)
        .literal_separator(true)
        .build()
        .map_err(|e| format!("invalid attestation manifest glob `{}`: {e}", spec.manifest))?;
    let mut b = globset::GlobSetBuilder::new();
    b.add(g);
    b.build()
        .map_err(|e| format!("invalid attestation manifest glob set: {e}"))
}

/// Load every manifest matched by `glob` from the index and union their
/// `files` entries. Returns (expected, conflicts, manifest oids, diagnostics).
/// Diagnostics are human-readable problems; callers attach them to the rule.
pub fn resolve(
    glob: &globset::GlobSet,
    snapshot: &IndexSnapshot,
) -> (
    BTreeMap<String, String>,
    BTreeSet<String>,
    Vec<String>,
    Vec<String>,
) {
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    let mut conflicts: BTreeSet<String> = BTreeSet::new();
    let mut oids = Vec::new();
    let mut problems = Vec::new();

    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() || !glob.is_match(&entry.path) {
            continue;
        }
        oids.push(entry.oid.clone());
        let loaded = index::read_blob(Path::new(&snapshot.root), &entry.oid).and_then(|bytes| {
            let text =
                String::from_utf8(bytes).map_err(|_| "manifest is not valid UTF-8".to_string())?;
            serde_json::from_str::<ManifestFile>(&text).map_err(|e| format!("invalid JSON: {e}"))
        });
        let manifest = match loaded.and_then(|m| {
            if m.version != MANIFEST_FORMAT_VERSION {
                Err(format!(
                    "unsupported version {} (expected {MANIFEST_FORMAT_VERSION})",
                    m.version
                ))
            } else {
                Ok(m)
            }
        }) {
            Ok(m) => m,
            Err(e) => {
                problems.push(format!("{}: {e}", entry.path));
                continue;
            }
        };
        for (path, hash) in manifest.files {
            match expected.get(&path) {
                Some(existing) if *existing != hash => {
                    conflicts.insert(path);
                }
                Some(_) => {}
                None => {
                    expected.insert(path, hash);
                }
            }
        }
    }
    oids.sort();
    (expected, conflicts, oids, problems)
}

/// sha256 every blob needed by the union of all resolved specs, keyed by
/// repo-relative path. Only regular index files are hashed.
pub fn hash_registered(
    snapshot: &IndexSnapshot,
    specs: &[&AttestationSpec],
) -> Result<HashMap<String, String>, String> {
    let by_path: HashMap<&str, &crate::index::IndexEntry> = snapshot
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e))
        .collect();
    let mut wanted: BTreeMap<String, String> = BTreeMap::new(); // path -> oid
    for spec in specs {
        for path in spec.expected.keys() {
            if spec.conflicts.contains(path) {
                continue;
            }
            if let Some(entry) = by_path.get(path.as_str())
                && !entry.is_symlink()
                && !entry.is_gitlink()
            {
                wanted.insert(path.clone(), entry.oid.clone());
            }
        }
    }
    let oids: BTreeSet<String> = wanted.values().cloned().collect();
    let hashes = hash_blobs(&snapshot.root, &oids)?;
    let mut out = HashMap::new();
    for (path, oid) in wanted {
        if let Some(h) = hashes.get(&oid) {
            out.insert(path, h.clone());
        }
    }
    Ok(out)
}

/// sha256 of blob contents via a single `git cat-file --batch` process.
fn hash_blobs(root: &str, oids: &BTreeSet<String>) -> Result<HashMap<String, String>, String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run git cat-file --batch: {e}"))?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);

    let mut result = HashMap::new();
    for oid in oids {
        if writeln!(stdin, "{oid}").is_err() {
            break;
        }
        let _ = stdin.flush();
        let mut header = String::new();
        if reader.read_line(&mut header).is_err() || header.is_empty() {
            return Err("git cat-file --batch: no response header".into());
        }
        let mut parts = header.split_whitespace();
        let resp_oid = parts.next().unwrap_or("");
        let kind = parts.next().unwrap_or("");
        if kind == "missing" {
            continue;
        }
        let size: usize = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("git cat-file --batch: malformed header `{header}`"))?;
        let mut buf = vec![0u8; size];
        use std::io::Read;
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("git cat-file --batch: short read: {e}"))?;
        let mut lf = [0u8; 1];
        let _ = reader.read_exact(&mut lf);
        if resp_oid != oid {
            return Err(format!(
                "git cat-file --batch: oid mismatch `{resp_oid}` != `{oid}`"
            ));
        }
        result.insert(
            oid.clone(),
            Sha256::digest(&buf)
                .as_slice()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        );
    }
    drop(stdin);
    let status = child
        .wait()
        .map_err(|e| format!("git cat-file --batch: wait failed: {e}"))?;
    if !status.success() {
        let mut stderr = String::new();
        if let Some(mut err) = child.stderr.take() {
            use std::io::Read;
            let _ = err.read_to_string(&mut stderr);
        }
        return Err(format!("git cat-file --batch failed: {stderr}"));
    }
    Ok(result)
}
