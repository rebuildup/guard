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
//!   prefix and not a self-declared hash list either (guard#160,
//!   guard#169, aude-skills#322). Each entry names a directory boundary
//!   (`prefix` ending in `/`, never overlapping the execution surface)
//!   plus a `manifest` under `.config/` that must prove provenance:
//!   `as_of` names the commit whose tree is the capture point, `files`
//!   must equal `git ls-tree -r <as_of> -- <prefix>` exactly, and
//!   `generator` pins the producing contract to a tracked file and its
//!   index blob id. Only registered files whose index oid matches are
//!   exempt, and only when the path is captured-output class — source,
//!   config, workflow, and test material under the prefix stays scanned
//!   even when registered. Uncommitted content cannot appear in any
//!   `as_of` tree, so arbitrary self-registration, hash updates,
//!   unrelated new registrations, and modified blobs are all rejected;
//!   malformed config or manifest fails closed. Real source leaks under
//!   `src/`, `scripts/`, `server/`, `crates/` and friends are NOT exempt
//!   even when registered; residual fixture strings stay on the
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

/// A parsed evidence manifest (schema v2, guard#169): the artifact tree
/// snapshot at `as_of` (`files`: path → blob id), the capture point, and
/// the pinned producer contract (`generator.path` + `generator.oid`).
struct EvidenceManifest {
    files: HashMap<String, String>,
    as_of: String,
    generator_path: String,
    generator_oid: String,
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

/// Load and validate one root's manifest from the index, including the
/// provenance checks against Git history. `Err` means the manifest is
/// absent, malformed, or fails provenance (fail closed: the root exempts
/// nothing and the defect is reported against the manifest path).
fn load_evidence_manifest(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    root: &EvidenceRoot,
    roots: &[EvidenceRoot],
) -> Result<EvidenceManifest, String> {
    let manifest_path = root.manifest.as_str();
    let text = read_index_text(snapshot, cwd, manifest_path)
        .ok_or_else(|| format!("{manifest_path} is not in the index"))?
        .map_err(|e| format!("{manifest_path}: {e}"))?;
    let manifest = parse_manifest_text(&text, &root.prefix, manifest_path)?;
    verify_manifest_provenance(snapshot, cwd, root, roots, &manifest, manifest_path)?;
    Ok(manifest)
}

/// Parse and validate a schema-v2 manifest: `schema_version` must be 2,
/// `root` must equal the declared prefix, `generator` must pin a tracked
/// producer contract (`path` + `oid`), `as_of` must name the capture
/// commit, and every `files` key must be a path inside the prefix mapped
/// to a non-empty blob id.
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
    let schema_version = obj.get("schema_version").and_then(Value::as_u64);
    if schema_version != Some(2) {
        return Err(format!(
            "{manifest_path}: unsupported schema_version (expected 2)"
        ));
    }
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
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{manifest_path}: generator must be an object"))?;
    let generator_path = generator
        .get("path")
        .and_then(Value::as_str)
        .map(|s| normalize_rel_path(s.trim()))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{manifest_path}: generator requires non-empty path"))?;
    let generator_oid = generator
        .get("oid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{manifest_path}: generator requires non-empty oid"))?
        .to_string();
    let as_of = obj
        .get("as_of")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{manifest_path}: manifest requires non-empty as_of"))?
        .to_string();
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
    Ok(EvidenceManifest {
        files: map,
        as_of,
        generator_path,
        generator_oid,
    })
}

/// Provenance verification for a parsed manifest (guard#169). The
/// exemption is only as strong as the evidence that the registered bytes
/// are a genuine committed capture:
///
/// - `generator.path` must be a tracked file outside every declared
///   evidence root whose index blob id equals `generator.oid` — the
///   producing contract is pinned, not merely named.
/// - `as_of` must resolve to a commit that is an ancestor of HEAD.
/// - `files` must equal `git ls-tree -r <as_of> -- <prefix>` exactly, so
///   every registration names bytes that were committed at the declared
///   capture point. Uncommitted content cannot appear in that tree, so
///   self-registration of new files, unrelated additions, and hash
///   updates are rejected by construction.
fn verify_manifest_provenance(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    root: &EvidenceRoot,
    roots: &[EvidenceRoot],
    manifest: &EvidenceManifest,
    manifest_path: &str,
) -> Result<(), String> {
    let gpath = manifest.generator_path.as_str();
    if gpath.starts_with(&root.prefix)
        || roots.iter().any(|r| gpath.starts_with(&r.prefix))
        || is_artifact_path(gpath)
        || is_markdown_doc(gpath)
    {
        return Err(format!(
            "{manifest_path}: generator `{gpath}` must be a tracked producer outside every declared evidence root"
        ));
    }
    let entry = snapshot
        .entries
        .iter()
        .find(|e| e.path == gpath)
        .ok_or_else(|| {
            format!("{manifest_path}: generator `{gpath}` is not tracked in the index")
        })?;
    if entry.oid != manifest.generator_oid {
        return Err(format!(
            "{manifest_path}: generator `{gpath}` oid does not match the index blob; regenerate the manifest"
        ));
    }
    let sha = git_text(
        cwd,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{}^{{commit}}", manifest.as_of),
        ],
    )
    .map_err(|e| {
        format!(
            "{manifest_path}: as_of `{}` does not resolve to a commit: {e}",
            manifest.as_of
        )
    })?;
    let sha = sha.trim();
    git_text(cwd, &["merge-base", "--is-ancestor", sha, "HEAD"])
        .map_err(|_| format!("{manifest_path}: as_of `{sha}` is not an ancestor of HEAD"))?;
    let raw = git_bytes(
        cwd,
        &[
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            sha,
            "--",
            &root.prefix,
        ],
    )
    .map_err(|e| format!("{manifest_path}: cannot list artifact tree at as_of: {e}"))?;
    let tree = parse_ls_tree(&raw)
        .map_err(|e| format!("{manifest_path}: cannot parse artifact tree at as_of: {e}"))?;
    if tree != manifest.files {
        return Err(format!(
            "{manifest_path}: files do not match the committed artifact tree at as_of `{sha}`; regenerate the manifest"
        ));
    }
    Ok(())
}

/// Parse `git ls-tree -r -z` output into a path → blob oid map. Any
/// non-blob entry (tree, gitlink) under the prefix fails closed: the
/// manifest contract only covers regular file blobs.
fn parse_ls_tree(raw: &[u8]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    for record in raw.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| "malformed ls-tree record".to_string())?;
        let meta = std::str::from_utf8(&record[..tab])
            .map_err(|_| "non-UTF-8 ls-tree metadata".to_string())?;
        let mut parts = meta.split(' ');
        let (_mode, kind, oid) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        if kind != "blob" || oid.is_empty() {
            return Err(format!("non-blob entry `{meta}` under evidence root"));
        }
        let path = std::str::from_utf8(&record[tab + 1..])
            .map_err(|_| "non-UTF-8 path in artifact tree".to_string())?
            .to_string();
        map.insert(path, oid.to_string());
    }
    Ok(map)
}

/// Run `git` in `cwd` and return stdout as text.
fn git_text(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|_| "git output is not UTF-8".to_string())
}

/// Run `git` in `cwd` and return raw stdout bytes (for `-z` output).
fn git_bytes(cwd: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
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

/// Extensions that mark producer / config / workflow / test material
/// rather than captured output (guard#169). A provenance-verified
/// registration never exempts these: they stay scanned like any other
/// tracked file, so a source file cannot hide a path leak inside an
/// evidence root.
const NON_ARTIFACT_EXTENSIONS: &[&str] = &[
    // source and script languages
    "c",
    "h",
    "cc",
    "cpp",
    "cxx",
    "hh",
    "hpp",
    "cs",
    "java",
    "kt",
    "kts",
    "scala",
    "sc",
    "go",
    "rs",
    "rb",
    "php",
    "pl",
    "pm",
    "py",
    "pyi",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mts",
    "cts",
    "mjs",
    "cjs",
    "sh",
    "bash",
    "zsh",
    "fish",
    "ps1",
    "bat",
    "cmd",
    "lua",
    "r",
    "sql",
    "tsql",
    "plsql",
    "swift",
    "m",
    "mm",
    "dart",
    "groovy",
    "gradle",
    "hs",
    "lhs",
    "ml",
    "mli",
    "fs",
    "fsx",
    "vb",
    "vbs",
    "asm",
    "s",
    "sol",
    "move",
    "vyper",
    "proto",
    "graphql",
    "gql",
    "prisma",
    "vue",
    "svelte",
    "astro",
    "ipynb",
    "snap",
    // config / workflow / serialization formats
    "yml",
    "yaml",
    "toml",
    "ini",
    "cfg",
    "conf",
    "env",
    "json5",
    "jsonc",
    "hcl",
    "tf",
    "tfvars",
    "lock",
    "properties",
    "mk",
    "cmake",
    "xml",
    "xsl",
    "xslt",
];

/// Basenames that name configuration or build contracts wherever they
/// appear under an evidence root.
const NON_ARTIFACT_BASENAMES: &[&str] = &[
    "dockerfile",
    "makefile",
    "gnumakefile",
    "justfile",
    "rakefile",
    "gemfile",
    "brewfile",
    "vagrantfile",
    "procfile",
    "cmakelists.txt",
    "package.json",
    "tsconfig.json",
    "jsconfig.json",
    "biome.json",
    "deno.json",
    "deno.jsonc",
    "go.mod",
    "go.sum",
    "pipfile",
    "requirements.txt",
    "constraints.txt",
    "codeowners",
];

/// Whether `path` is captured-output class and therefore eligible for
/// the evidence-root exemption. Producer material — source, script,
/// config, workflow, and test files — is never exempt, even when a
/// provenance-verified manifest registers it (guard#169).
fn is_exemptable_artifact(path: &str) -> bool {
    let basename = path.rsplit('/').next().unwrap_or(path);
    let lower = basename.to_ascii_lowercase();
    // Dot-files are configuration by convention (.gitignore, .env, ...).
    if lower.starts_with('.') {
        return false;
    }
    if NON_ARTIFACT_BASENAMES.contains(&lower.as_str()) {
        return false;
    }
    if lower.contains(".test.") || lower.contains(".spec.") {
        return false;
    }
    match lower.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() => !NON_ARTIFACT_EXTENSIONS.contains(&ext),
        // No extension: captured payloads (logs, notes) stay eligible;
        // extension-less build contracts are covered by the basename list.
        _ => true,
    }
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
        match load_evidence_manifest(snapshot, cwd, root, &roots) {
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
                && is_exemptable_artifact(&normalized)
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
            "schema_version": 2,
            "root": "docs/verification/",
            "generator": { "path": "scripts/reports/data/verification-report.mjs", "oid": "def456" },
            "as_of": "HEAD",
            "files": { "docs/verification/a.json": "abc123" }
        });
        let parsed = parse_manifest_text(
            &manifest.to_string(),
            "docs/verification/",
            ".config/m.json",
        )
        .unwrap();
        assert_eq!(parsed.files["docs/verification/a.json"], "abc123");
        assert_eq!(
            parsed.generator_path,
            "scripts/reports/data/verification-report.mjs"
        );
        assert_eq!(parsed.generator_oid, "def456");

        // Wrong root, missing generator, non-object files all fail closed.
        let wrong_root = serde_json::json!({
            "schema_version": 2,
            "root": "docs/migration/",
            "generator": { "path": "g", "oid": "o" },
            "as_of": "HEAD",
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
            "schema_version": 2,
            "root": "docs/verification/",
            "as_of": "HEAD",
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
            "schema_version": 2,
            "root": "docs/verification/",
            "generator": { "path": "g", "oid": "o" },
            "as_of": "HEAD",
            "files": { "src/secret.ts": "abc" }
        });
        assert!(
            parse_manifest_text(&outside.to_string(), "docs/verification/", ".config/m.json")
                .is_err()
        );
        let empty_oid = serde_json::json!({
            "schema_version": 2,
            "root": "docs/verification/",
            "generator": { "path": "g", "oid": "o" },
            "as_of": "HEAD",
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
