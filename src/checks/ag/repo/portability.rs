//! Machine/user-specific absolute path leakage (AG-PORT-001,
//! `onboarding/SKILL.md` §1 / `sandbox-runtime/SKILL.md` "Portability",
//! `guard-rules.md` registry §8).
//!
//! Norm: repositories must stay portable across a developer's Apple Silicon
//! local machine, x86_64 CI, WSL2, and remote sandboxes; personal
//! environment state does not belong in the repository. Hardcoded
//! machine/user-specific absolute paths leak local environment state and
//! fail closed. The three exact path shapes live in the `guard-rules.md`
//! registry §8 and in `docs/rule-catalog.md` (this source file must not
//! spell them out contiguously: AG-PORT-001 scans guard's own sources).
//! Waiver: allowed (issue + expiry), explicitly "for fixture strings".
//!
//! Documented narrow readings of the registry wording:
//!
//! - **Target surfaces**: the registry targets "Tracked source, configs,
//!   workflows, tests". Markdown prose documentation (`.md`) is out of
//!   scope: rule descriptions legitimately need to name the pattern shapes
//!   themselves (this repository's `docs/rule-catalog.md` is the worked
//!   example), and prose is not executable environment state.
//! - **Path shapes**: the three registry shapes with a non-empty user
//!   segment and the registry's trailing separator. Bare home roots,
//!   `Users` prose, system directories, or tilde paths do not match. A
//!   match must also start at an absolute-path boundary: a shape embedded
//!   in a longer repo-relative or nested path (a source tree whose
//!   directory happens to be named `home`, a home directory nested under
//!   another root, or a `./`-prefixed relative path) is not an absolute
//!   path and does not match (guard#150). URL path segments after
//!   `scheme://host` can still false-positive (a web route under a
//!   home-like segment); that is the accepted residual noise, covered by
//!   the fixture-string waiver channel rather than by heuristic URL
//!   parsing.
//! - **Masking**: like AG-SEC-002, violations report the path, line, and
//!   shape kind only — the matched path text is never echoed into the
//!   report.
//! - Binary (non-UTF-8) content and symlinks/gitlinks are not scanned.
//! - **Committed artifact classes are out of scope**: the registry targets
//!   "source, configs, workflows, tests". Committed evidence captures,
//!   vendored upstream trees, and design documents legitimately embed the
//!   capturing machine's paths, and rewriting them would falsify the
//!   record or violate the vendoring policy. The following path classes
//!   are therefore exempt (guard#146): `vendor/**` (vendored upstream
//!   content, immutable by repository policy); any path with an
//!   `evidence` directory segment (`docs/design/evidence/**`,
//!   `harness/story/evidence/**`, ...) — captured review / runner /
//!   session logs whose fidelity is the point of the file; and `*.pen`
//!   files (Pen design documents embedding absolute asset paths).
//!   Repos whose committed artifact tree lives under a different root
//!   name (e.g. `docs/verification/**` issue-closure evidence) declare
//!   it in `.config/evidence-roots.json` — but a root is not a bare
//!   prefix: each entry names a directory boundary (`prefix` ending in
//!   `/`, never overlapping the execution surface) plus a `manifest`
//!   under `.config/` that registers every artifact path with its
//!   staged blob id and a non-empty `generator` provenance. Only
//!   registered files whose index oid matches the manifest are exempt;
//!   unregistered, modified, or self-made files under the prefix stay
//!   scanned (guard#160, aude-skills#322 T02/T03). Real source leaks
//!   under `src/`, `scripts/`, `server/`, `crates/` and friends are NOT
//!   exempt even when registered; residual fixture strings stay on the
//!   issue + expiry waiver channel named by the registry.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use regex::Regex;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

// The pattern literals are assembled from fragments so that this source
// file contains no contiguous machine-specific path shape (AG-PORT-001
// scans guard's own sources too; see the fixture-splitting convention in
// `repo/secrets.rs`). Regex-level escapes: the Windows shape needs `\\` in
// the regex itself, written as raw fragments.
const POSIX_HOME_PATTERN: &str = concat!(r"/ho", r"me/", r#"[^/\s"']+"#, r"/");
const MACOS_USERS_PATTERN: &str = concat!(r"/Us", r"ers/", r#"[^/\s"']+"#, r"/");
const WINDOWS_PROFILE_PATTERN: &str = concat!(r"C:", r"\\Us", r"ers", r"\\", r#"[^/\s"']+"#, r"\\");

/// A path shape regex and its reader-facing kind (never the matched value).
struct PathPattern {
    kind: &'static str,
    re: Regex,
}

static PATH_PATTERNS: LazyLock<Vec<PathPattern>> = LazyLock::new(|| {
    [
        ("POSIX home directory path", POSIX_HOME_PATTERN),
        ("macOS Users directory path", MACOS_USERS_PATTERN),
        ("Windows user profile path", WINDOWS_PROFILE_PATTERN),
    ]
    .into_iter()
    .map(|(kind, re)| PathPattern {
        kind,
        re: Regex::new(re).expect("portability pattern compiles"),
    })
    .collect()
});

/// Markdown prose documentation is out of scope (registry targets source,
/// configs, workflows, tests; see the module doc).
fn is_markdown_doc(path: &str) -> bool {
    let basename = path.rsplit('/').next().unwrap_or(path);
    basename
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("md"))
}

const EVIDENCE_ROOTS_PATH: &str = ".config/evidence-roots.json";

/// Top-level directory prefixes that are never exemptable evidence
/// roots: the execution surface the registry targets ("source, configs,
/// workflows, tests") stays scanned even when a manifest registers files
/// under it (guard#160, aude-skills#322 T02 — same-tree real source is
/// rejected).
const EXECUTION_SURFACE_PREFIXES: &[&str] = &[
    "src/",
    "scripts/",
    "server/",
    "crates/",
    "migrations/",
    "test/",
    "tests/",
    "e2e/",
    ".github/",
    ".config/",
    "tools/",
];

/// One repo-declared evidence/artifact root from
/// `.config/evidence-roots.json` (guard#160, aude-skills#322). A root is
/// not a bare prefix: it names a normalized directory boundary plus the
/// manifest that registers each committed artifact's blob identity.
struct EvidenceRoot {
    prefix: String,
    manifest: String,
}

/// A parsed evidence manifest: registered artifact path → staged blob id.
struct EvidenceManifest {
    files: HashMap<String, String>,
}

/// Normalize a path the way `media.rs` does: backslashes to `/`, leading
/// `./` stripped.
fn normalize_rel_path(p: &str) -> String {
    p.replace('\\', "/").trim_start_matches("./").to_string()
}

/// Whether `prefix` is a usable evidence-root boundary: a normalized
/// directory path ending in `/` that does not escape the repository or
/// overlap the execution surface.
fn valid_root_prefix(prefix: &str) -> bool {
    prefix.ends_with('/')
        && !prefix.starts_with('/')
        && !prefix.contains("..")
        && EXECUTION_SURFACE_PREFIXES
            .iter()
            .all(|surface| !prefix.starts_with(surface))
}

/// Load and validate `.config/evidence-roots.json` from the index.
/// `Err(message)` means the file exists but is malformed (fail closed: no
/// roots apply).
fn load_evidence_roots(snapshot: &IndexSnapshot, cwd: &Path) -> Result<Vec<EvidenceRoot>, String> {
    match read_index_text(snapshot, cwd, EVIDENCE_ROOTS_PATH) {
        // Absent from the index: the default policy (no declared roots).
        None => Ok(Vec::new()),
        Some(Err(e)) => Err(e),
        Some(Ok(text)) => parse_roots_text(&text),
    }
}

/// Parse and validate the evidence-roots config text. Each `roots[]`
/// entry requires a directory-boundary `prefix`, a non-empty `reason`,
/// and a `manifest` path under `.config/`.
fn parse_roots_text(text: &str) -> Result<Vec<EvidenceRoot>, String> {
    let value: Value = serde_json::from_str(text)
        .map_err(|e| format!("{EVIDENCE_ROOTS_PATH} is not valid JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| format!("{EVIDENCE_ROOTS_PATH} must be a JSON object"))?;

    let mut roots = Vec::new();
    let Some(list) = obj.get("roots") else {
        return Ok(roots);
    };
    let list = list
        .as_array()
        .ok_or_else(|| format!("{EVIDENCE_ROOTS_PATH}: roots must be an array"))?;
    for item in list {
        let item = item
            .as_object()
            .ok_or_else(|| format!("{EVIDENCE_ROOTS_PATH}: each root must be an object"))?;
        let prefix = item
            .get("prefix")
            .and_then(Value::as_str)
            .map(|s| normalize_rel_path(s.trim()))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{EVIDENCE_ROOTS_PATH}: root requires non-empty prefix"))?;
        if !valid_root_prefix(&prefix) {
            return Err(format!(
                "{EVIDENCE_ROOTS_PATH}: root prefix `{prefix}` must be a normalized directory path ending in `/` outside the execution surface"
            ));
        }
        let reason = item
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if reason.is_empty() {
            return Err(format!(
                "{EVIDENCE_ROOTS_PATH}: root requires non-empty reason"
            ));
        }
        let manifest = item
            .get("manifest")
            .and_then(Value::as_str)
            .map(|s| normalize_rel_path(s.trim()))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{EVIDENCE_ROOTS_PATH}: root requires non-empty manifest"))?;
        if !manifest.starts_with(".config/") {
            return Err(format!(
                "{EVIDENCE_ROOTS_PATH}: root manifest `{manifest}` must live under `.config/`"
            ));
        }
        if roots
            .iter()
            .any(|r: &EvidenceRoot| r.prefix.starts_with(&prefix) || prefix.starts_with(&r.prefix))
        {
            return Err(format!(
                "{EVIDENCE_ROOTS_PATH}: root prefixes must not overlap"
            ));
        }
        roots.push(EvidenceRoot { prefix, manifest });
    }
    Ok(roots)
}

/// Load and validate one root's manifest from the index. `Err` means the
/// manifest is absent or malformed (fail closed: the root exempts
/// nothing).
fn load_evidence_manifest(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    root: &EvidenceRoot,
) -> Result<EvidenceManifest, String> {
    let manifest_path = root.manifest.as_str();
    let text = read_index_text(snapshot, cwd, manifest_path)
        .ok_or_else(|| format!("{manifest_path} is not in the index"))?
        .map_err(|e| format!("{manifest_path}: {e}"))?;
    parse_manifest_text(&text, &root.prefix, manifest_path)
}

/// Parse and validate a manifest: `root` must equal the declared prefix,
/// `generator` must name the producing contract (non-empty provenance),
/// and every `files` key must be a path inside the prefix mapped to a
/// non-empty blob id.
fn parse_manifest_text(
    text: &str,
    expected_root: &str,
    manifest_path: &str,
) -> Result<EvidenceManifest, String> {
    let value: Value = serde_json::from_str(text)
        .map_err(|e| format!("{manifest_path} is not valid JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| format!("{manifest_path} must be a JSON object"))?;
    let root = obj
        .get("root")
        .and_then(Value::as_str)
        .map(normalize_rel_path)
        .unwrap_or_default();
    if root != expected_root {
        return Err(format!(
            "{manifest_path}: root `{root}` does not match declared prefix `{expected_root}`"
        ));
    }
    let generator = obj
        .get("generator")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if generator.is_empty() {
        return Err(format!(
            "{manifest_path}: manifest requires non-empty generator provenance"
        ));
    }
    let files = obj
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{manifest_path}: files must be an object"))?;
    let mut map = HashMap::new();
    for (path, oid) in files {
        let normalized = normalize_rel_path(path);
        if !normalized.starts_with(expected_root) {
            return Err(format!(
                "{manifest_path}: registered path `{normalized}` is outside root `{expected_root}`"
            ));
        }
        let oid = oid
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!("{manifest_path}: `{normalized}` requires a non-empty blob id")
            })?;
        map.insert(normalized, oid.to_string());
    }
    Ok(EvidenceManifest { files: map })
}

/// Committed artifact classes outside the registry's "source, configs,
/// workflows, tests" target surface (see the module doc): vendored trees,
/// captured evidence, and Pen design documents.
fn is_artifact_path(path: &str) -> bool {
    let mut segments = path.split('/');
    if segments.next() == Some("vendor") {
        return true;
    }
    if path
        .split('/')
        .any(|segment| segment.eq_ignore_ascii_case("evidence"))
    {
        return true;
    }
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("pen"))
}

/// AG-PORT-001: machine/user-specific absolute paths in tracked content.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    let roots = match load_evidence_roots(snapshot, cwd) {
        Ok(roots) => roots,
        Err(message) => {
            // Fail closed: the config exists but is malformed, so no
            // declared root applies and the defect itself is reported.
            violations.push(AgViolation::new(
                AgRuleId::AgPort001,
                EVIDENCE_ROOTS_PATH,
                message,
            ));
            Vec::new()
        }
    };
    // Load each root's artifact manifest. A malformed or missing manifest
    // fails closed: the root exempts nothing and the defect is reported
    // against the manifest path.
    let mut manifests: Vec<(&EvidenceRoot, EvidenceManifest)> = Vec::new();
    for root in &roots {
        match load_evidence_manifest(snapshot, cwd, root) {
            Ok(manifest) => manifests.push((root, manifest)),
            Err(message) => violations.push(AgViolation::new(
                AgRuleId::AgPort001,
                root.manifest.clone(),
                message,
            )),
        }
    }
    // Manifest registrations must name artifacts that exist in the index;
    // a stale entry means the manifest no longer describes the tree.
    let index_paths: HashSet<&str> = snapshot.entries.iter().map(|e| e.path.as_str()).collect();
    for (root, manifest) in &manifests {
        for path in manifest.files.keys() {
            if !index_paths.contains(path.as_str()) {
                violations.push(AgViolation::new(
                    AgRuleId::AgPort001,
                    root.manifest.clone(),
                    format!(
                        "registers `{path}` which is not present in the index; regenerate the manifest"
                    ),
                ));
            }
        }
    }
    for entry in &snapshot.entries {
        if entry.is_symlink()
            || entry.is_gitlink()
            || is_markdown_doc(&entry.path)
            || is_artifact_path(&entry.path)
        {
            continue;
        }
        let normalized = normalize_rel_path(&entry.path);
        let registered = manifests.iter().any(|(root, manifest)| {
            normalized.starts_with(&root.prefix)
                && manifest
                    .files
                    .get(&normalized)
                    .is_some_and(|oid| oid == &entry.oid)
        });
        if registered {
            continue;
        }
        let text = match read_index_text(snapshot, cwd, &entry.path) {
            None => continue,
            // Binary (non-UTF-8) content is not path-scannable.
            Some(Err(_)) => continue,
            Some(Ok(t)) => t,
        };
        for (line, kind) in path_hits(&text) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgPort001,
                    &entry.path,
                    format!(
                        "machine/user-specific absolute path detected ({kind}); personal environment state must not leak into tracked files — use repo-relative or environment-provided paths"
                    ),
                )
                .at_line(line),
            );
        }
    }
    violations
}

/// All `(1-based line, kind)` path hits in `text`, deduplicated per line and
/// kind, in document order. Never returns the matched path text.
fn path_hits(text: &str) -> Vec<(u32, &'static str)> {
    let mut hits: Vec<(u32, &'static str)> = Vec::new();
    for pattern in PATH_PATTERNS.iter() {
        for m in pattern.re.find_iter(text) {
            if has_path_prefix(text, m.start()) {
                continue;
            }
            let line = text[..m.start()].bytes().filter(|b| *b == b'\n').count() as u32 + 1;
            let key = (line, pattern.kind);
            if !hits.contains(&key) {
                hits.push(key);
            }
        }
    }
    hits.sort_unstable();
    hits
}

/// A shape match only counts at an absolute-path boundary: the character
/// before the match must not continue a repo-relative or nested path.
/// Without this, a source tree whose directory happens to be named `home`
/// (or a home directory nested under another root) false-positives even
/// though the registry targets absolute paths only (guard#150). Unicode
/// alphanumerics count as path characters so non-ASCII directory names
/// cannot smuggle a mid-path hit.
fn has_path_prefix(text: &str, start: usize) -> bool {
    text[..start]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '/' | '\\' | '-' | '~'))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture literals are assembled from fragments at runtime so that this
    // source file contains no contiguous machine-specific path shape
    // (AG-PORT-001 scans guard's own sources too, and the fixtures here are
    // exactly the strings the rule targets).
    const FIX_POSIX_HOME: &str = concat!("/ho", "me/");
    const FIX_MACOS_USERS: &str = concat!("/Us", "ers/");
    const FIX_WINDOWS_PROFILE: &str = concat!("C:", "\\Us", "ers", "\\");

    #[test]
    fn registry_path_shapes_match_with_user_segment() {
        let text = format!(
            "root = {FIX_POSIX_HOME}alice/dev\nmac = {FIX_MACOS_USERS}bob/work\nwin = {FIX_WINDOWS_PROFILE}carol\\\n"
        );
        assert_eq!(
            path_hits(&text),
            vec![
                (1, "POSIX home directory path"),
                (2, "macOS Users directory path"),
                (3, "Windows user profile path"),
            ]
        );
    }

    #[test]
    fn portable_and_system_paths_do_not_match() {
        let text = "bin = /usr/local/bin\nhome_alone = /home\nshrug = /homeless/shelter\n\
                    tilde = ~/notes\nopt = /opt/data\nanchor = /Users\n";
        assert!(path_hits(text).is_empty(), "{:?}", path_hits(text));
    }

    #[test]
    fn hits_dedupe_per_line_and_kind() {
        let text = format!("{FIX_POSIX_HOME}alice/a {FIX_POSIX_HOME}bob/b\n");
        assert_eq!(path_hits(&text), vec![(1, "POSIX home directory path")]);
    }

    #[test]
    fn mid_path_shapes_do_not_match() {
        // guard#150: a shape embedded in a repo-relative or nested path is
        // not an absolute path. Fixture literals stay fragmented so this
        // source contains no contiguous shape (AG-PORT-001 scans guard).
        let text = format!(
            concat!(
                "src{}feed/contract.ts\n",
                "quoted = \"src{}status/x.ts\"\n",
                "nested = /usr{}alice/x\n",
                "relative = .{}bob/y\n",
                "users_tree = src{}carol/z.rs\n",
            ),
            FIX_POSIX_HOME, FIX_POSIX_HOME, FIX_POSIX_HOME, FIX_POSIX_HOME, FIX_MACOS_USERS
        );
        assert!(path_hits(&text).is_empty(), "{:?}", path_hits(&text));
    }

    #[test]
    fn absolute_paths_after_delimiters_still_match() {
        let text = format!(
            "eq={FIX_POSIX_HOME}alice/x\nparen=({FIX_MACOS_USERS}bob/y)\nstart={}alice/z\nwin = {FIX_WINDOWS_PROFILE}carol\\\\docs\n",
            FIX_POSIX_HOME
        );
        assert_eq!(
            path_hits(&text),
            vec![
                (1, "POSIX home directory path"),
                (2, "macOS Users directory path"),
                (3, "POSIX home directory path"),
                (4, "Windows user profile path"),
            ]
        );
    }

    #[test]
    fn artifact_classes_are_exempt_but_source_is_not() {
        for p in [
            "vendor/cpui/src/lib.rs",
            "docs/design/evidence/review/run.log",
            "harness/story/evidence/web/ui/state.json",
            "docs/design/mockups/hoxay-shell.pen",
            "evidence/capture.txt",
            "deep/nested/evidence/out.json",
        ] {
            assert!(is_artifact_path(p), "{p} should be exempt");
        }
        for p in [
            "src/main.rs",
            "scripts/deploy.sh",
            "server/api.ts",
            "crates/ui/src/lib.rs",
            "docs/design/mockups/notes.txt",
            "docs/design/evidence-notes/run.log",
            "src/evidence_helper.rs",
            "perf-reports/frame.json",
        ] {
            assert!(!is_artifact_path(p), "{p} should still be scanned");
        }
    }

    fn roots_from(value: serde_json::Value) -> Result<Vec<EvidenceRoot>, String> {
        parse_roots_text(&serde_json::to_string(&value).unwrap())
    }

    #[test]
    fn valid_roots_config_parses() {
        let roots = roots_from(serde_json::json!({
            "roots": [
                { "prefix": "docs/verification/", "reason": "immutable issue-closure evidence", "manifest": ".config/evidence-manifests/verification.json" },
                { "prefix": "docs/migration/", "reason": "generated migration inventory", "manifest": ".config/evidence-manifests/migration.json" }
            ]
        }))
        .unwrap();
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].prefix, "docs/verification/");
        assert_eq!(
            roots[0].manifest,
            ".config/evidence-manifests/verification.json"
        );
        assert_eq!(roots[1].prefix, "docs/migration/");
    }

    #[test]
    fn roots_entries_require_prefix_reason_and_manifest() {
        assert!(
            roots_from(
                serde_json::json!({ "roots": [{ "prefix": "a/", "reason": "r", "manifest": ".config/m.json" }] })
            )
            .is_ok()
        );
        assert!(
            roots_from(
                serde_json::json!({ "roots": [{ "prefix": "a/", "manifest": ".config/m.json" }] })
            )
            .is_err()
        );
        assert!(
            roots_from(serde_json::json!({ "roots": [{ "prefix": "a/", "reason": "r" }] }))
                .is_err()
        );
        assert!(
            roots_from(serde_json::json!({ "roots": [{ "prefix": "", "reason": "r", "manifest": ".config/m.json" }] }))
                .is_err()
        );
        assert!(
            roots_from(serde_json::json!({ "roots": [{ "prefix": "a/", "reason": " ", "manifest": ".config/m.json" }] }))
                .is_err()
        );
        assert!(
            roots_from(serde_json::json!({ "roots": [{ "prefix": "a/", "reason": "r", "manifest": "docs/m.json" }] }))
                .is_err()
        );
        assert!(roots_from(serde_json::json!({ "roots": ["nope"] })).is_err());
        assert!(roots_from(serde_json::json!({ "roots": {} })).is_err());
        assert!(roots_from(serde_json::json!([])).is_err());
        assert!(roots_from(serde_json::json!({ "roots": [] })).is_ok());
        // `roots` absent entirely is the default policy (no declared roots).
        assert!(roots_from(serde_json::json!({})).is_ok());
    }

    #[test]
    fn root_prefixes_must_be_directory_boundaries_outside_execution_surface() {
        // Bare names without a trailing slash are not directory boundaries.
        for bad in [
            "docs/ver",
            "docs",
            "src/",
            "scripts/x/",
            ".github/",
            "a/../b/",
        ] {
            assert!(
                roots_from(serde_json::json!({
                    "roots": [{ "prefix": bad, "reason": "r", "manifest": ".config/m.json" }]
                }))
                .is_err(),
                "{bad} must be rejected"
            );
        }
        assert!(
            roots_from(serde_json::json!({
                "roots": [{ "prefix": "docs/verification/", "reason": "r", "manifest": ".config/m.json" }]
            }))
            .is_ok()
        );
    }

    #[test]
    fn root_prefixes_are_normalized() {
        let roots = roots_from(
            serde_json::json!({ "roots": [{ "prefix": ".\\docs\\verification\\", "reason": "r", "manifest": ".config\\m.json" }] }),
        )
        .unwrap();
        assert_eq!(roots[0].prefix, "docs/verification/");
        assert_eq!(roots[0].manifest, ".config/m.json");
    }

    #[test]
    fn root_prefixes_must_not_overlap() {
        assert!(
            roots_from(serde_json::json!({
                "roots": [
                    { "prefix": "docs/", "reason": "r", "manifest": ".config/a.json" },
                    { "prefix": "docs/verification/", "reason": "r", "manifest": ".config/b.json" }
                ]
            }))
            .is_err()
        );
    }

    #[test]
    fn manifest_requires_matching_root_generator_and_registered_files() {
        let manifest = serde_json::json!({
            "root": "docs/verification/",
            "generator": "scripts/reports/data/verification-report.mjs",
            "files": { "docs/verification/a.json": "abc123" }
        });
        let parsed = parse_manifest_text(
            &manifest.to_string(),
            "docs/verification/",
            ".config/m.json",
        )
        .unwrap();
        assert_eq!(parsed.files["docs/verification/a.json"], "abc123");

        // Wrong root, missing generator, non-object files all fail closed.
        let wrong_root = serde_json::json!({
            "root": "docs/migration/",
            "generator": "g",
            "files": {}
        });
        assert!(
            parse_manifest_text(
                &wrong_root.to_string(),
                "docs/verification/",
                ".config/m.json"
            )
            .is_err()
        );
        let no_generator = serde_json::json!({
            "root": "docs/verification/",
            "files": {}
        });
        assert!(
            parse_manifest_text(
                &no_generator.to_string(),
                "docs/verification/",
                ".config/m.json"
            )
            .is_err()
        );
        let outside = serde_json::json!({
            "root": "docs/verification/",
            "generator": "g",
            "files": { "src/secret.ts": "abc" }
        });
        assert!(
            parse_manifest_text(&outside.to_string(), "docs/verification/", ".config/m.json")
                .is_err()
        );
        let empty_oid = serde_json::json!({
            "root": "docs/verification/",
            "generator": "g",
            "files": { "docs/verification/a.json": "" }
        });
        assert!(
            parse_manifest_text(
                &empty_oid.to_string(),
                "docs/verification/",
                ".config/m.json"
            )
            .is_err()
        );
    }
}
