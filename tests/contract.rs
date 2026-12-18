//! Contract tests for the rule loader and built-in checkers (issue #9).
//!
//! Each test builds a real temporary Git repository, stages files into the
//! index, writes rule files, and asserts on loader diagnostics and violations.

use guard::adapters::ExternalRunner;
use guard::checks;
use guard::commands;
use guard::index;
use guard::rule::loader;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Tests that mutate process-wide version-manager env vars must not run
/// concurrently; the guard is held for the whole test body.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

struct Fixture {
    root: PathBuf,
    rules: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("guard-contract-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        git(&root, &["init", "-q"]);
        fs::create_dir_all(root.join(".test-hooks")).unwrap();
        git(&root, &["config", "core.hooksPath", ".test-hooks"]);
        git(&root, &["config", "user.email", "test@example.com"]);
        git(&root, &["config", "user.name", "test"]);
        let rules = root.join("rules-src");
        fs::create_dir_all(&rules).unwrap();
        Self { root, rules }
    }

    fn stage(&self, path: &str, content: &str) {
        let p = self.root.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        git(&self.root, &["add", "--", path]);
    }

    fn unstage(&self, path: &str) {
        git(&self.root, &["rm", "-q", "--cached", "--", path]);
    }

    fn rename_index(&self, from: &str, to: &str) {
        git(&self.root, &["mv", "--", from, to]);
    }

    /// Stage a symlink entry without touching the worktree: the blob payload is
    /// the link target text, exactly what `git add` stores for mode 120000.
    fn stage_symlink(&self, path: &str, target: &str) {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let blob =
            std::env::temp_dir().join(format!("guard-link-blob-{}-{id}", std::process::id()));
        fs::write(&blob, target).unwrap();
        let blob_arg = blob.to_string_lossy().into_owned();
        let oid = git_out(&self.root, &["hash-object", "-w", "--", blob_arg.as_str()]);
        let _ = fs::remove_file(&blob);
        git(
            &self.root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{oid},{path}"),
            ],
        );
    }

    fn write_rule(&self, name: &str, json: &str) {
        let p = self.rules.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, json).unwrap();
    }

    /// Run the full pipeline with an empty PATH for tool resolution, so
    /// external checks deterministically report "tool not installed".
    fn check(&self) -> (Vec<checks::Violation>, Vec<checks::CheckDiagnostic>) {
        self.check_with_path(Some(OsString::new()))
    }

    /// Run with the real process PATH (external tools may execute).
    fn check_real(&self) -> (Vec<checks::Violation>, Vec<checks::CheckDiagnostic>) {
        self.check_with_path(None)
    }

    /// Run with a caller-controlled PATH (e.g. stub tool directory).
    fn check_with_path(
        &self,
        path: Option<OsString>,
    ) -> (Vec<checks::Violation>, Vec<checks::CheckDiagnostic>) {
        self.run(path, false)
    }

    /// Run with the conformance cache enabled, as `guard check` does.
    fn check_cached(&self) -> (Vec<checks::Violation>, Vec<checks::CheckDiagnostic>) {
        self.run(None, true)
    }

    /// Run with a caller-controlled PATH and the conformance cache enabled.
    #[cfg(unix)]
    fn check_cached_with_path(
        &self,
        path: OsString,
    ) -> (Vec<checks::Violation>, Vec<checks::CheckDiagnostic>) {
        self.run(Some(path), true)
    }

    fn run(
        &self,
        path: Option<OsString>,
        use_cache: bool,
    ) -> (Vec<checks::Violation>, Vec<checks::CheckDiagnostic>) {
        let (v, d, _) = self.run_inner(path, use_cache, None);
        (v, d)
    }

    #[allow(clippy::type_complexity)]
    fn run_inner(
        &self,
        path: Option<OsString>,
        use_cache: bool,
        scratch_root: Option<PathBuf>,
    ) -> (
        Vec<checks::Violation>,
        Vec<checks::CheckDiagnostic>,
        std::collections::BTreeSet<guard::checks::baseline::BaselineEntry>,
    ) {
        let snapshot = index::load_snapshot(&self.root).unwrap();
        let repo_root = snapshot.root.clone();
        let registry = commands::load_registry(&snapshot, Path::new(&repo_root))
            .unwrap()
            .unwrap_or_default();
        let catalog =
            loader::load_catalog_with_registry(std::slice::from_ref(&self.rules), Some(&registry))
                .unwrap_or_else(|e| panic!("catalog load failed: {e}"));
        let mut runner = ExternalRunner::new(&snapshot, Some(registry));
        if let Some(p) = path {
            runner = runner.with_path_env(p);
        }
        if let Some(r) = scratch_root {
            runner = runner.with_scratch_root(r);
        }
        if use_cache {
            let git_dir = index::git_dir(&self.root).unwrap();
            let mut cache = guard::cache::ConformanceCache::load(&git_dir);
            let out = checks::run_catalog(&catalog.rules, &snapshot, &mut runner, Some(&mut cache));
            cache.save().unwrap();
            out
        } else {
            checks::run_catalog(&catalog.rules, &snapshot, &mut runner, None)
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed in {}", dir.display());
}

fn token_rule(map: &str) -> String {
    format!(
        r#"{{
  "schema_version": 1,
  "title": "t",
  "summary": "s",
  "scope": {{"include": ["**"]}},
  "checks": [{{"engine": "builtin", "checker": "path.token", "granularity": "file-local", "config": {{"map": {map}, "match": "any-segment"}}}}],
  "examples": {{"valid": [], "invalid": []}},
  "message": "{{path}}: denied token"
}}"#
    )
}

#[test]
fn token_rule_flags_denied_token_with_suggestion() {
    let f = Fixture::new();
    f.stage("src/configuration.ts", "x");
    f.stage("src/config.ts", "x");
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    f.write_rule(
        "naming/abbreviation.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );

    let (violations, diagnostics) = f.check();
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(violations.len(), 1);
    let v = &violations[0];
    assert_eq!(v.rule_id, "naming/abbreviation");
    assert_eq!(v.path, "src/configuration.ts");
    assert!(v.condition.contains("configuration"));
    assert!(v.suggestion.as_deref().unwrap_or("").contains("config"));
}

#[test]
fn adding_a_rule_file_changes_the_next_result() {
    let f = Fixture::new();
    f.stage("src/configuration.ts", "x");
    // no rules yet: clean
    let (v, _) = f.check();
    assert!(v.is_empty());
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    f.write_rule(
        "naming/abbreviation.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
}

#[test]
fn changing_and_deleting_rules_changes_results() {
    let f = Fixture::new();
    f.stage("src/configuration.ts", "x");
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    let rule_path = f.rules.join("naming/abbreviation.json");
    fs::write(&rule_path, token_rule(r#"{"configuration":"config"}"#)).unwrap();
    assert_eq!(f.check().0.len(), 1);

    // change the map: the path no longer violates
    fs::write(&rule_path, token_rule(r#"{"somethingelse":"other"}"#)).unwrap();
    assert!(f.check().0.is_empty());

    // restore a violating map, then delete the rule: clean again
    fs::write(&rule_path, token_rule(r#"{"configuration":"config"}"#)).unwrap();
    assert_eq!(f.check().0.len(), 1);
    fs::remove_file(&rule_path).unwrap();
    assert!(f.check().0.is_empty());
}

#[test]
fn invalid_schema_and_unknown_fields_fail_loading() {
    let f = Fixture::new();
    f.write_rule(
        "bad/unknown.json",
        r#"{"schema_version":1,"title":"t","summary":"s","bogus":true,"scope":{"include":["**"]},"checks":[],"examples":{"valid":[],"invalid":[]},"message":"m"}"#,
    );
    let err = loader::load_catalog(std::slice::from_ref(&f.rules)).unwrap_err();
    assert!(err.to_string().contains("unknown.json"));
}

#[test]
fn unsupported_schema_version_fails() {
    let f = Fixture::new();
    f.write_rule(
        "bad/version.json",
        r#"{"schema_version":99,"title":"t","summary":"s","scope":{"include":["**"]},"checks":[{"engine":"builtin","checker":"path.token","granularity":"file-local","config":{"map":{}}}],"examples":{"valid":[],"invalid":[]},"message":"m"}"#,
    );
    assert!(loader::load_catalog(std::slice::from_ref(&f.rules)).is_err());
}

#[test]
fn duplicate_rule_ids_across_roots_conflict() {
    let f = Fixture::new();
    let other = f.root.join("rules-other");
    fs::create_dir_all(&other).unwrap();
    for dir in [&f.rules, &other] {
        fs::create_dir_all(dir.join("naming")).unwrap();
        fs::write(
            dir.join("naming/abbreviation.json"),
            token_rule(r#"{"configuration":"config"}"#),
        )
        .unwrap();
    }
    let err = loader::load_catalog(&[f.rules.clone(), other]).unwrap_err();
    assert!(err.to_string().contains("duplicate rule id"));
}

#[test]
fn unknown_checker_config_key_fails() {
    let f = Fixture::new();
    f.write_rule(
        "bad/config.json",
        r#"{"schema_version":1,"title":"t","summary":"s","scope":{"include":["**"]},"checks":[{"engine":"builtin","checker":"path.token","granularity":"file-local","config":{"map":{},"surprise":1}}],"examples":{"valid":[],"invalid":[]},"message":"m"}"#,
    );
    assert!(loader::load_catalog(std::slice::from_ref(&f.rules)).is_err());
}

#[test]
fn exceptions_suppress_violations() {
    let f = Fixture::new();
    f.stage("src/configuration.ts", "x");
    f.stage("vendor/configuration.ts", "x");
    let rule = token_rule(r#"{"configuration":"config"}"#).replacen(
        "\"message\": \"{path}: denied token\"",
        "\"message\": \"{path}: denied token\", \"exceptions\": [{\"path\": \"vendor/**\", \"reason\": \"vendored\", \"contract\": \"vendor contract\"}]",
        1,
    );
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    fs::write(f.rules.join("naming/abbreviation.json"), rule).unwrap();
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "src/configuration.ts");
}

fn sha256_hex(content: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(content.as_bytes())
        .as_slice()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn attested_token_rule(manifest_glob: &str) -> String {
    token_rule(r#"{"configuration":"config"}"#).replacen(
        "\"message\": \"{path}: denied token\"",
        &format!(
            "\"message\": \"{{path}}: denied token\", \"exceptions\": [{{\"path\": \"docs/evidence/**\", \"reason\": \"frozen run artifacts\", \"attestation\": {{\"kind\": \"sha256-manifest\", \"manifest\": \"{manifest_glob}\"}}}}]"
        ),
        1,
    )
}

fn write_attested_rule(f: &Fixture, rule: &str) {
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    fs::write(f.rules.join("naming/abbreviation.json"), rule).unwrap();
}

fn stage_manifest(f: &Fixture, path: &str, entries: &[(&str, &str)]) {
    let files: serde_json::Map<String, serde_json::Value> = entries
        .iter()
        .map(|(p, h)| (p.to_string(), serde_json::Value::String(h.to_string())))
        .collect();
    let body = serde_json::json!({"version": 1, "files": files}).to_string();
    f.stage(path, &body);
}

#[test]
fn attestation_suppresses_only_registered_matching_files() {
    let f = Fixture::new();
    f.stage("src/configuration.ts", "x");
    f.stage("docs/evidence/run1/staging/configuration.ts", "frozen");
    stage_manifest(
        &f,
        "docs/evidence/run1/attestation.json",
        &[(
            "docs/evidence/run1/staging/configuration.ts",
            &sha256_hex("frozen"),
        )],
    );
    write_attested_rule(
        &f,
        &attested_token_rule("docs/evidence/**/attestation.json"),
    );
    let (v, d) = f.check();
    assert!(d.is_empty(), "unexpected diagnostics: {d:?}");
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "src/configuration.ts");
}

#[test]
fn attestation_unregistered_file_still_violates() {
    let f = Fixture::new();
    f.stage("docs/evidence/run1/staging/configuration.ts", "frozen");
    // Manifest exists but does not register the violating file.
    stage_manifest(&f, "docs/evidence/run1/attestation.json", &[]);
    write_attested_rule(
        &f,
        &attested_token_rule("docs/evidence/**/attestation.json"),
    );
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "docs/evidence/run1/staging/configuration.ts");
}

#[test]
fn attestation_hash_mismatch_still_violates() {
    let f = Fixture::new();
    f.stage("docs/evidence/run1/staging/configuration.ts", "modified");
    stage_manifest(
        &f,
        "docs/evidence/run1/attestation.json",
        &[(
            "docs/evidence/run1/staging/configuration.ts",
            &sha256_hex("original"),
        )],
    );
    write_attested_rule(
        &f,
        &attested_token_rule("docs/evidence/**/attestation.json"),
    );
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
}

#[test]
fn attestation_missing_manifest_fails_closed() {
    let f = Fixture::new();
    f.stage("docs/evidence/run1/staging/configuration.ts", "frozen");
    write_attested_rule(
        &f,
        &attested_token_rule("docs/evidence/**/attestation.json"),
    );
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
}

#[test]
fn attestation_malformed_manifest_reports_diagnostic() {
    let f = Fixture::new();
    f.stage("docs/evidence/run1/staging/configuration.ts", "frozen");
    f.stage("docs/evidence/run1/attestation.json", "{not json");
    write_attested_rule(
        &f,
        &attested_token_rule("docs/evidence/**/attestation.json"),
    );
    let (v, d) = f.check();
    assert_eq!(v.len(), 1);
    assert!(
        d.iter()
            .any(|diag| diag.message.contains("attestation manifest"))
    );
}

#[test]
fn attestation_conflicting_hashes_never_suppress() {
    let f = Fixture::new();
    f.stage("docs/evidence/run1/staging/configuration.ts", "frozen");
    stage_manifest(
        &f,
        "docs/evidence/run1/a/attestation.json",
        &[(
            "docs/evidence/run1/staging/configuration.ts",
            &sha256_hex("frozen"),
        )],
    );
    stage_manifest(
        &f,
        "docs/evidence/run1/b/attestation.json",
        &[(
            "docs/evidence/run1/staging/configuration.ts",
            &sha256_hex("other"),
        )],
    );
    write_attested_rule(
        &f,
        &attested_token_rule("docs/evidence/**/attestation.json"),
    );
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
}

/// The conformance cache must not pin an attested suppression: manifest
/// edits, manifest deletion, and target-blob modification each change an
/// observable input (`__attestation__` revision or the index signature)
/// and force re-evaluation, so the violation reappears on the next run.
#[test]
fn attestation_cache_reinvalidates_on_manifest_and_blob_changes() {
    let f = Fixture::new();
    let target = "docs/evidence/run1/staging/configuration.ts";
    let manifest = "docs/evidence/run1/attestation.json";
    let rule = attested_token_rule("docs/evidence/**/attestation.json");
    write_attested_rule(&f, &rule);

    // Clean run: the manifest registers the target with its real hash, so
    // the attested exception suppresses the only violation and the rule is
    // cached clean.
    f.stage(target, "frozen");
    stage_manifest(&f, manifest, &[(target, &sha256_hex("frozen"))]);
    let (v, d) = f.check_cached();
    assert!(v.is_empty(), "unexpected violations: {v:?}");
    assert!(d.is_empty(), "unexpected diagnostics: {d:?}");
    let (v, _) = f.check_cached();
    assert!(v.is_empty(), "cached run diverged: {v:?}");

    // Manifest edit that drops the registration must re-detect the
    // violation even though the target blob is untouched.
    stage_manifest(&f, manifest, &[]);
    let (v, _) = f.check_cached();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, target);

    // Restore suppression, then modify the target blob so its content no
    // longer matches the manifest hash.
    f.stage(target, "frozen");
    stage_manifest(&f, manifest, &[(target, &sha256_hex("frozen"))]);
    let (v, _) = f.check_cached();
    assert!(v.is_empty(), "suppression did not recover: {v:?}");
    f.stage(target, "tampered");
    let (v, _) = f.check_cached();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, target);

    // Deleting the manifest entirely must also fail closed through the
    // cache: no manifest attests nothing.
    f.unstage(manifest);
    let (v, _) = f.check_cached();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, target);
}

#[test]
fn attestation_unknown_kind_fails_rule_setup() {
    let f = Fixture::new();
    f.stage("docs/evidence/run1/staging/configuration.ts", "frozen");
    let rule = token_rule(r#"{"configuration":"config"}"#).replacen(
        "\"message\": \"{path}: denied token\"",
        "\"message\": \"{path}: denied token\", \"exceptions\": [{\"path\": \"docs/evidence/**\", \"reason\": \"r\", \"attestation\": {\"kind\": \"bogus\", \"manifest\": \"m/**\"}}]",
        1,
    );
    write_attested_rule(&f, &rule);
    let (v, d) = f.check();
    assert!(v.is_empty());
    assert!(
        d.iter()
            .any(|diag| diag.message.contains("rule setup failed"))
    );
}

#[test]
fn untracked_and_unstaged_files_are_not_inspected() {
    let f = Fixture::new();
    // violating path exists on disk but was never added to the index
    let p = f.root.join("src/configuration.ts");
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, "x").unwrap();
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    f.write_rule(
        "naming/abbreviation.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    assert!(f.check().0.is_empty());
}

#[test]
fn deletion_can_create_a_single_child_violation() {
    let f = Fixture::new();
    f.stage("src/parser/a.txt", "x");
    f.stage("src/parser/b.txt", "x");
    f.stage("src/sibling.txt", "x");
    let rule = r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "builtin", "checker": "tree.child-count", "granularity": "directory-local", "config": {"child_count": 1}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: single child"
}"#;
    fs::create_dir_all(f.rules.join("structure")).unwrap();
    fs::write(f.rules.join("structure/single.json"), rule).unwrap();
    // two children: clean
    assert!(f.check().0.is_empty());
    // remove one from the index: parser/ now has a single child
    f.unstage("src/parser/b.txt");
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "src/parser/");
}

#[test]
fn rename_is_evaluated_as_the_new_path() {
    let f = Fixture::new();
    f.stage("src/config.ts", "x");
    f.rename_index("src/config.ts", "src/configuration.ts");
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    f.write_rule(
        "naming/abbreviation.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "src/configuration.ts");
}

#[test]
fn hierarchy_rule_flags_parent_child_token_repeat() {
    let f = Fixture::new();
    f.stage("src/workspace/workspace-state.ts", "x");
    f.stage("src/workspace/state.ts", "x");
    let rule = r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "builtin", "checker": "path.hierarchy", "granularity": "directory-local", "config": {"relation": "parent-child-shared-token"}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: repeated token"
}"#;
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    fs::write(f.rules.join("naming/hierarchy.json"), rule).unwrap();
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "src/workspace/workspace-state.ts");
}

#[test]
fn placement_rule_forbids_tracked_tmp() {
    let f = Fixture::new();
    f.stage(".tmp/scratch.txt", "x");
    f.stage("src/ok.txt", "x");
    let rule = r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "builtin", "checker": "path.placement", "granularity": "file-local", "config": {"rules": [{"paths": [".tmp/**"], "forbid_tracked": true}]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: bad placement"
}"#;
    fs::create_dir_all(f.rules.join("placement")).unwrap();
    fs::write(f.rules.join("placement/tmp.json"), rule).unwrap();
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, ".tmp/scratch.txt");
}

#[test]
fn sibling_rule_flags_alias_collision() {
    let f = Fixture::new();
    f.stage("src/config.ts", "x");
    f.stage("src/configuration.ts", "x");
    f.stage("src/other.ts", "x");
    let rule = r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "builtin", "checker": "path.sibling", "granularity": "directory-local", "config": {"aliases": {"configuration": "config"}}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: collision"
}"#;
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    fs::write(f.rules.join("naming/sibling.json"), rule).unwrap();
    let (v, _) = f.check();
    assert_eq!(v.len(), 2);
    assert!(v.iter().all(|x| x.path.starts_with("src/config")));
}

#[test]
fn sibling_rule_checks_directories_without_conflating_files() {
    let f = Fixture::new();
    for path in [
        "scripts/capture/a.ts",
        "scripts/capture2/b.ts",
        "scripts/capture22/c.ts",
        "scripts/check/a.ts",
        "scripts/check2/b.ts",
        "src/config/a.ts",
        "src/configuration/b.ts",
        "src/config.ts",
        "src/v1/a.ts",
        "src/v2/b.ts",
        "excluded/check/a.ts",
        "excluded/check2/b.ts",
        "exempt/check/a.ts",
        "exempt/check2/b.ts",
    ] {
        f.stage(path, "x");
    }
    let rule = r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"], "exclude": ["excluded/**"]},
  "checks": [{"engine": "builtin", "checker": "path.sibling", "granularity": "directory-local", "config": {"aliases": {"configuration": "config"}, "numbered_directories": true}}],
  "exceptions": [{"path": "exempt/check2/", "reason": "fixture contract"}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: collision"
}"#;
    f.write_rule("naming/sibling.json", rule);
    let (v, d) = f.check();
    assert!(d.is_empty());
    let mut paths: Vec<_> = v.iter().map(|x| x.path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            "scripts/capture2/",
            "scripts/capture22/",
            "scripts/check2/",
            "src/config/",
            "src/configuration/",
        ]
    );
}

#[test]
fn sibling_rule_exceptions_do_not_hide_non_exempt_siblings() {
    // Exceptions suppress violations on their own paths only. An excepted
    // directory must stay in the collision comparison, or its non-exempt
    // siblings silently lose violations (release-0-1-2 review finding).
    let f = Fixture::new();
    for path in [
        "src/config/a.ts",
        "src/configuration/b.ts",
        "scripts/check/a.ts",
        "scripts/check2/b.ts",
    ] {
        f.stage(path, "x");
    }
    let rule = r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "builtin", "checker": "path.sibling", "granularity": "directory-local", "config": {"aliases": {"configuration": "config"}, "numbered_directories": true}}],
  "exceptions": [
    {"path": "src/config/", "reason": "exempt base"},
    {"path": "scripts/check/", "reason": "exempt base"}
  ],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: collision"
}"#;
    f.write_rule("naming/sibling.json", rule);
    let (v, d) = f.check();
    assert!(d.is_empty(), "{d:?}");
    let mut paths: Vec<_> = v.iter().map(|x| x.path.as_str()).collect();
    paths.sort_unstable();
    // src/config/ and scripts/check/ are excepted and suppressed; their
    // non-exempt siblings must still be flagged.
    assert_eq!(paths, ["scripts/check2/", "src/configuration/"]);
}

#[test]
fn sibling_rule_numbered_directories_are_opt_in() {
    let f = Fixture::new();
    f.stage("scripts/check/a.ts", "x");
    f.stage("scripts/check2/b.ts", "x");
    f.write_rule("sibling.json", r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "builtin", "checker": "path.sibling", "granularity": "directory-local", "config": {}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: collision"
}"#);
    let (v, d) = f.check();
    assert!(d.is_empty());
    assert!(v.is_empty());
}

#[test]
fn pattern_rule_flags_hyphenated_basename() {
    let f = Fixture::new();
    f.stage("src/git-status.ts", "x");
    f.stage("src/git-repository-status.ts", "x");
    let rule = r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "builtin", "checker": "path.pattern", "granularity": "file-local", "config": {"pattern": "^[^./\\-][^/\\\\]*-[^/\\\\]*-[^/\\\\]*$", "target": "basename"}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: too many hyphens"
}"#;
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    fs::write(f.rules.join("naming/hyphen.json"), rule).unwrap();
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "src/git-repository-status.ts");
}

#[test]
fn evidence_rule_requires_sibling_status_file() {
    let f = Fixture::new();
    f.stage("patches/fix.patch", "x");
    f.stage("src/ok.txt", "x");
    let rule = r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**/*.patch"]},
  "checks": [{"engine": "builtin", "checker": "tree.evidence", "granularity": "project-global", "config": {"evidence": "*.status.json"}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: missing evidence"
}"#;
    fs::create_dir_all(f.rules.join("hygiene")).unwrap();
    fs::write(f.rules.join("hygiene/evidence.json"), rule).unwrap();
    let (v, _) = f.check();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "patches/fix.patch");
}

#[test]
fn external_checks_report_diagnostics_not_silent_pass() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let rule = r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "external", "adapter": "knip", "granularity": "project-global", "config": {"issue_types": ["files"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: x"
}"#;
    fs::create_dir_all(f.rules.join("hygiene")).unwrap();
    fs::write(f.rules.join("hygiene/knip.json"), rule).unwrap();
    let (v, d) = f.check();
    assert!(v.is_empty());
    assert_eq!(d.len(), 1);
    assert!(d[0].message.contains("knip"));
}

// ---------- Issue #10: external checker adapters ----------

/// Write an executable stub tool into `<fixture>/stub-bin/<name>` and return
/// the directory. The stub is a POSIX shell script (unix-only tests).
#[cfg(unix)]
fn stub_tool(f: &Fixture, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = f.root.join("stub-bin");
    fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// PATH containing `dir` followed by the real PATH.
fn path_with(dir: &Path) -> OsString {
    let real = std::env::var_os("PATH").unwrap_or_default();
    std::env::join_paths(std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&real)))
        .unwrap()
}

fn external_rule(adapter: &str, config: &str) -> String {
    format!(
        r#"{{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {{"include": ["**/*.ts"]}},
  "checks": [{{"engine": "external", "adapter": "{adapter}", "granularity": "project-global", "config": {config}}}],
  "examples": {{"valid": [], "invalid": []}},
  "message": "{{path}}: violation"
}}"#
    )
}

fn write_ext_rule(f: &Fixture, sub: &str, name: &str, adapter: &str, config: &str) {
    fs::create_dir_all(f.rules.join(sub)).unwrap();
    fs::write(f.rules.join(sub).join(name), external_rule(adapter, config)).unwrap();
}

#[cfg(unix)]
const OXLINT_STUB: &str = r#"
COUNT=__COUNT__
mkdir -p "$(dirname "$COUNT")"
echo x >> "$COUNT"
if [ "$1" = "--version" ]; then echo "Version: 9.9.9"; exit 0; fi
cat <<'JSON'
{"diagnostics":[{"message":"no debugger","code":"eslint(no-debugger)","severity":"error","filename":"src/a.ts"}],"number_of_files":1,"number_of_rules":1,"threads_count":1,"start_time":0}
JSON
exit 0
"#;

#[test]
#[cfg(unix)]
fn identical_external_checks_share_one_process() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let count = f.root.join("count.txt").display().to_string();
    let body = OXLINT_STUB.replace("__COUNT__", &count);
    let bin = stub_tool(&f, "oxlint", &body);
    // Two different rule files with identical adapter+config must batch.
    write_ext_rule(
        &f,
        "lint",
        "one.json",
        "oxlint",
        r#"{"rules":["eslint/no-debugger"]}"#,
    );
    write_ext_rule(
        &f,
        "lint",
        "two.json",
        "oxlint",
        r#"{"rules":["eslint/no-debugger"]}"#,
    );
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(d.is_empty(), "{d:?}");
    assert_eq!(fs::read_to_string(&count).unwrap().lines().count(), 2); // 1 probe + 1 lint
    // Both rules see the finding.
    assert_eq!(v.len(), 2);
    assert!(v.iter().any(|x| x.rule_id == "lint/one"));
    assert!(v.iter().any(|x| x.rule_id == "lint/two"));
    assert!(v.iter().all(|x| x.path == "src/a.ts"));
}

#[test]
#[cfg(unix)]
fn different_configs_launch_separate_processes() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let count = f.root.join("count.txt").display().to_string();
    let body = OXLINT_STUB.replace("__COUNT__", &count);
    let bin = stub_tool(&f, "oxlint", &body);
    write_ext_rule(
        &f,
        "lint",
        "one.json",
        "oxlint",
        r#"{"rules":["eslint/no-debugger"]}"#,
    );
    write_ext_rule(
        &f,
        "lint",
        "two.json",
        "oxlint",
        r#"{"rules":["eslint/no-var"]}"#,
    );
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(d.is_empty(), "{d:?}");
    // 1 shared probe + 2 lint invocations = 3 process launches
    assert_eq!(fs::read_to_string(&count).unwrap().lines().count(), 3);
    // The stub only reports no-debugger, which matches rule `one` but not `two`.
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].rule_id, "lint/one");
}

#[test]
#[cfg(unix)]
fn inapplicable_scope_never_launches_the_tool() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let count = f.root.join("count.txt").display().to_string();
    let body = OXLINT_STUB.replace("__COUNT__", &count);
    let bin = stub_tool(&f, "oxlint", &body);
    // Scope matches nothing in the index.
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/docs-only.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["docs/**/*.ts"]},
  "checks": [{"engine": "external", "adapter": "oxlint", "granularity": "project-global", "config": {"rules": ["eslint/no-debugger"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(
        v.is_empty() && d.is_empty(),
        "violations={v:?} diagnostics={d:?}"
    );
    assert!(!Path::new(&count).exists(), "tool must not launch");
}

#[test]
#[cfg(unix)]
fn unparseable_tool_output_is_a_diagnostic() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let bin = stub_tool(
        &f,
        "oxlint",
        r#"
if [ "$1" = "--version" ]; then echo "Version: 9.9.9"; exit 0; fi
echo "this is not json"
exit 0
"#,
    );
    write_ext_rule(
        &f,
        "lint",
        "bad.json",
        "oxlint",
        r#"{"rules":["eslint/no-debugger"]}"#,
    );
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(v.is_empty());
    assert_eq!(d.len(), 1);
    assert!(d[0].message.contains("unparseable"), "{}", d[0].message);
}

#[test]
#[cfg(unix)]
fn version_mismatch_is_a_diagnostic() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let body = OXLINT_STUB.replace("__COUNT__", "/tmp/guard-vm-count");
    let bin = stub_tool(&f, "oxlint", &body);
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/pinned.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**/*.ts"]},
  "checks": [{"engine": "external", "adapter": "oxlint", "adapter_version": "1.0.0", "granularity": "project-global", "config": {"rules": ["eslint/no-debugger"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(v.is_empty());
    assert_eq!(d.len(), 1);
    assert!(d[0].message.contains("version"), "{}", d[0].message);
}

#[test]
#[cfg(unix)]
fn external_findings_respect_scope_and_exceptions() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    f.stage("src/b.ts", "x");
    f.stage("other/c.ts", "x");
    let count = f.root.join("count.txt").display().to_string();
    // stub reports findings on src/a.ts and other/c.ts
    let body = OXLINT_STUB.replace("__COUNT__", &count).replace(
        r#""filename":"src/a.ts""#,
        r#""filename":"src/a.ts"},{"message":"no debugger","code":"eslint(no-debugger)","severity":"error","filename":"other/c.ts""#,
    );
    let bin = stub_tool(&f, "oxlint", &body);
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/scoped.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["src/**"], "exclude": ["src/b.ts"]},
  "checks": [{"engine": "external", "adapter": "oxlint", "granularity": "project-global", "config": {"rules": ["eslint/no-debugger"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(d.is_empty(), "{d:?}");
    // Only src/a.ts is in scope; other/c.ts is outside, src/b.ts excluded.
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "src/a.ts");
    assert_eq!(v[0].rule_id, "lint/scoped");
}

// ---------- command adapter ----------

fn registry_json(commands: &str) -> String {
    format!(r#"{{"schema_version": 1, "commands": [{commands}]}}"#)
}

#[test]
fn command_contract_drift_is_a_violation() {
    let f = Fixture::new();
    f.stage("gen.txt", "expected\n");
    f.stage("src/a.ts", "x");
    // Registry: contract regenerates gen.txt; the stub rewrites it.
    let reg = registry_json(
        r#"{"id":"gen","argv":["sh","-c","printf 'drifted\\n' > gen.txt"],"outputs":["gen.txt"],"timeout_seconds":30}"#,
    );
    f.stage(".guard/commands.json", &reg);
    fs::create_dir_all(f.rules.join("hygiene")).unwrap();
    fs::write(
        f.rules.join("hygiene/generated.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "external", "adapter": "command", "granularity": "project-global", "config": {"contracts": ["gen"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: generated drift"
}"#,
    )
    .unwrap();
    let (v, d) = f.check_with_path(None);
    assert!(d.is_empty(), "{d:?}");
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "gen.txt");
    assert!(v[0].condition.contains("differs"));
}

#[test]
fn command_matching_output_is_clean() {
    let f = Fixture::new();
    f.stage("gen.txt", "same\n");
    let reg = registry_json(
        r#"{"id":"gen","argv":["sh","-c","printf 'same\\n' > gen.txt"],"outputs":["gen.txt"]}"#,
    );
    f.stage(".guard/commands.json", &reg);
    write_ext_rule(
        &f,
        "hygiene",
        "generated.json",
        "command",
        r#"{"contracts":["gen"]}"#,
    );
    // scope **/*.ts won't match gen.txt; use ** scope via custom rule
    fs::remove_file(f.rules.join("hygiene/generated.json")).unwrap();
    fs::write(
        f.rules.join("hygiene/generated.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "external", "adapter": "command", "granularity": "project-global", "config": {"contracts": ["gen"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: generated drift"
}"#,
    )
    .unwrap();
    let (v, d) = f.check_with_path(None);
    assert!(v.is_empty() && d.is_empty(), "v={v:?} d={d:?}");
}

#[test]
fn command_empty_contracts_needs_no_registry() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    // No `.guard/commands.json` in the index: a rule with an empty contract
    // list has no targets, so the missing registry must not be an error.
    write_ext_rule(
        &f,
        "hygiene",
        "generated.json",
        "command",
        r#"{"contracts":[]}"#,
    );
    let (v, d) = f.check_with_path(None);
    assert!(v.is_empty() && d.is_empty(), "v={v:?} d={d:?}");
}

#[test]
fn command_unregistered_contract_fails_catalog_load() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    write_ext_rule(
        &f,
        "hygiene",
        "generated.json",
        "command",
        r#"{"contracts":["missing"]}"#,
    );
    let snapshot = index::load_snapshot(&f.root).unwrap();
    let registry = commands::load_registry(&snapshot, Path::new(&snapshot.root))
        .unwrap()
        .unwrap_or_default();
    let err = loader::load_catalog_with_registry(std::slice::from_ref(&f.rules), Some(&registry))
        .unwrap_err();
    assert!(err.to_string().contains("missing"), "{err}");
}

#[test]
fn command_nonzero_exit_is_a_diagnostic() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let reg = registry_json(r#"{"id":"bad","argv":["sh","-c","exit 3"],"outputs":[]}"#);
    f.stage(".guard/commands.json", &reg);
    write_ext_rule(
        &f,
        "hygiene",
        "gen.json",
        "command",
        r#"{"contracts":["bad"]}"#,
    );
    // command rule scope **/*.ts matches src/a.ts so the batch runs
    let (v, d) = f.check_with_path(None);
    assert!(v.is_empty());
    assert_eq!(d.len(), 1);
    assert!(d[0].message.contains("exited"), "{}", d[0].message);
}

#[test]
#[cfg(unix)]
fn command_timeout_is_a_diagnostic() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let reg =
        registry_json(r#"{"id":"slow","argv":["sleep","30"],"outputs":[],"timeout_seconds":1}"#);
    f.stage(".guard/commands.json", &reg);
    write_ext_rule(
        &f,
        "hygiene",
        "gen.json",
        "command",
        r#"{"contracts":["slow"]}"#,
    );
    let (v, d) = f.check_with_path(None);
    assert!(v.is_empty());
    assert_eq!(d.len(), 1);
    assert!(d[0].message.contains("timed out"), "{}", d[0].message);
}

#[test]
fn command_contracts_empty_is_valid_without_registry() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    // contracts: [] needs no registry and runs nothing.
    write_ext_rule(&f, "hygiene", "gen.json", "command", r#"{"contracts":[]}"#);
    let (v, d) = f.check();
    assert!(v.is_empty() && d.is_empty(), "v={v:?} d={d:?}");
}

#[test]
fn external_check_fails_closed_when_scratch_ancestor_has_project_marker() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let reg = registry_json(r#"{"id":"noop","argv":["git","--version"],"outputs":[]}"#);
    f.stage(".guard/commands.json", &reg);
    write_ext_rule(
        &f,
        "hygiene",
        "gen.json",
        "command",
        r#"{"contracts":["noop"]}"#,
    );
    // A clean cached run establishes a conforming entry.
    let (v, d, _) = f.run_inner(None, true, None);
    assert!(v.is_empty() && d.is_empty(), "v={v:?} d={d:?}");

    // A project marker in a shared ancestor of the scratch dir would leak
    // into upward config discovery; execution must fail closed even though
    // the index and engine state are unchanged (cache must not mask it).
    let polluted = std::env::temp_dir().join(format!(
        "guard-polluted-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&polluted);
    fs::create_dir_all(&polluted).unwrap();
    fs::write(polluted.join("Cargo.toml"), "[workspace]\n").unwrap();
    let (v, d, _) = f.run_inner(None, true, Some(polluted.clone()));
    let _ = fs::remove_dir_all(&polluted);
    assert!(v.is_empty(), "{v:?}");
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].message.contains("not isolated"), "{}", d[0].message);
    assert!(d[0].message.contains("Cargo.toml"), "{}", d[0].message);
}

// ---------- real tool integration (skipped when the tool is absent) ----------

/// A tool counts as available only if it resolves on PATH *and* answers a
/// `--version` probe. Version-manager shims that exist but are not activated
/// (e.g. bare `mise` shims outside `mise run`) correctly count as absent.
fn tool_works(names: &[&str]) -> bool {
    names.iter().any(|name| {
        let Some(p) = commands::resolve_on_path(name, None) else {
            return false;
        };
        guard::adapters::run_process(
            &p,
            &["--version".to_string()],
            Path::new("/"),
            std::time::Duration::from_secs(15),
            None,
        )
        .map(|o| o.status.success())
        .unwrap_or(false)
    })
}

#[test]
fn oxlint_real_tool_flags_debugger_and_ignores_unstaged() {
    if !tool_works(&["oxlint"]) {
        eprintln!("skip: oxlint not usable");
        return;
    }
    let f = Fixture::new();
    f.stage("src/a.ts", "export const a = 1;\n");
    write_ext_rule(
        &f,
        "lint",
        "dbg.json",
        "oxlint",
        r#"{"rules":["eslint/no-debugger"]}"#,
    );
    // clean index content: no violation even though worktree has debugger
    let p = f.root.join("src/a.ts");
    fs::write(&p, "debugger;\nexport const a = 1;\n").unwrap();
    let (v, d) = f.check_real();
    assert!(d.is_empty(), "{d:?}");
    assert!(
        v.is_empty(),
        "unstaged content must not be inspected: {v:?}"
    );
    // stage the violation: now it must fire
    git(&f.root, &["add", "--", "src/a.ts"]);
    let (v, d) = f.check_real();
    assert!(d.is_empty(), "{d:?}");
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "src/a.ts");
    assert!(v[0].condition.contains("no-debugger"), "{}", v[0].condition);
}

#[test]
fn knip_real_tool_flags_unused_file() {
    if !tool_works(&["knip"]) {
        eprintln!("skip: knip not usable");
        return;
    }
    let f = Fixture::new();
    f.stage(
        "package.json",
        r#"{"name":"probe","type":"module","main":"src/index.ts"}"#,
    );
    f.stage("src/index.ts", "export const x = 1;\n");
    f.stage("src/orphan.ts", "export const y = 2;\n");
    write_ext_rule(
        &f,
        "hygiene",
        "unused.json",
        "knip",
        r#"{"issue_types":["files"]}"#,
    );
    let (v, d) = f.check_real();
    assert!(d.is_empty(), "{d:?}");
    assert!(v.iter().any(|x| x.path == "src/orphan.ts"), "{v:?}");
}

#[test]
fn ast_grep_real_tool_flags_transparent_reexport() {
    if !(tool_works(&["ast-grep", "sg"])) {
        eprintln!("skip: ast-grep not usable");
        return;
    }
    let f = Fixture::new();
    f.stage(
        "src/git/index.ts",
        "export { a } from './a';\nexport { b } from './b';\n",
    );
    f.stage("src/git/a.ts", "export const a = 1;\n");
    f.stage("src/git/b.ts", "export const b = 2;\n");
    write_ext_rule(
        &f,
        "structure",
        "barrel.json",
        "ast-grep",
        r#"{"rules":[{"id":"transparent","language":"TypeScript","rule":{"kind":"program","regex":"^(\\s*export\\s+(?:\\*\\s+as\\s+[A-Za-z_$][A-Za-z0-9_$]*|\\*|\\{[^}]*\\})\\s+from\\s+['\"][^'\"]+['\"]\\s*;?\\s*)+$"}}]}"#,
    );
    let (v, d) = f.check_real();
    assert!(d.is_empty(), "{d:?}");
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "src/git/index.ts");
    assert!(v[0].condition.contains("transparent"), "{}", v[0].condition);
}

// ---------- issue #89: ast-grep adapter contract & scratch lifecycle ----------
//
// Stub `ast-grep` binaries prove the adapter contract without depending on
// the real tool: rules must reach the tool as sgconfig/rule files (never
// `--inline-rules` argv), exit codes must be interpreted fail-closed, and
// the generated scratch project must be removed on every exit path.

const AST_GREP_RULE_CFG: &str =
    r#"{"rules":[{"id":"r1","language":"TypeScript","rule":{"kind":"program"}}]}"#;

/// Write an `ast-grep` stub into `<fixture>/stub-bin` (a `.cmd` batch file
/// on Windows so PATHEXT resolution exercises the real spawn path). The
/// stub answers `--version` itself, appends every other invocation's argv
/// to `<fixture>/argv.log`, then runs `scan_body` — the per-OS script body
/// that decides stdout/exit status.
fn stub_ast_grep(f: &Fixture, scan_body_unix: &str, scan_body_win: &str) -> PathBuf {
    let _ = (scan_body_unix, scan_body_win);
    let dir = f.root.join("stub-bin");
    fs::create_dir_all(&dir).unwrap();
    let log = f.root.join("argv.log");
    #[cfg(unix)]
    {
        let p = dir.join("ast-grep");
        fs::write(
            &p,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"ast-grep 9.9.9\"; exit 0; fi\necho \"$@\" >> \"{}\"\n{scan_body_unix}\n",
                log.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    {
        let p = dir.join("ast-grep.cmd");
        // Forward slashes keep the log path safe inside batch syntax.
        let log_fwd = log.to_string_lossy().replace('\\', "/");
        fs::write(
            &p,
            format!(
                "@echo off\r\nchcp 65001 >nul\r\nif \"%1\"==\"--version\" (echo ast-grep 9.9.9& exit /b 0)\r\necho %* >> \"{log_fwd}\"\r\n{scan_body_win}\r\n"
            ),
        )
        .unwrap();
    }
    dir
}

/// The JSON finding line each stub emits; the `file` value intentionally
/// uses the separator style the real tool produces on each OS so path
/// normalization is exercised end to end.
#[cfg(unix)]
const AST_GREP_FINDING_JSON: &str = r#"{"file":"src/a.ts","ruleId":"r1","text":"hit"}"#;
#[cfg(windows)]
const AST_GREP_FINDING_JSON: &str = r#"{"file":"src\\a.ts","ruleId":"r1","text":"hit"}"#;

fn ast_grep_fixture(scan_unix: &str, scan_win: &str) -> (Fixture, PathBuf) {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    write_ext_rule(&f, "lint", "sg.json", "ast-grep", AST_GREP_RULE_CFG);
    let bin = stub_ast_grep(&f, scan_unix, scan_win);
    (f, bin)
}

#[test]
fn ast_grep_stub_findings_become_violations_via_sgconfig_files() {
    #[cfg(unix)]
    let (scan_unix, scan_win) = (
        format!("printf '%s\\n' '{AST_GREP_FINDING_JSON}'; exit 1"),
        String::new(),
    );
    #[cfg(windows)]
    let (scan_unix, scan_win) = (
        String::new(),
        format!("echo {AST_GREP_FINDING_JSON}& exit /b 1"),
    );
    let (f, bin) = ast_grep_fixture(&scan_unix, &scan_win);
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(d.is_empty(), "{d:?}");
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].path, "src/a.ts");
    assert!(v[0].condition.contains("r1"), "{}", v[0].condition);

    // Rules must travel as sgconfig/rule files, never as --inline-rules.
    let log = fs::read_to_string(f.root.join("argv.log")).unwrap();
    assert!(log.contains("scan"), "{log}");
    assert!(log.contains("sgconfig.yml"), "{log}");
    assert!(log.contains("-c"), "{log}");
    assert!(!log.contains("--inline-rules"), "{log}");
}

#[test]
fn ast_grep_failure_exit_with_partial_stdout_is_diagnostic_not_findings() {
    // Exit 8 is a tool failure. Stdout carrying a findings-shaped line must
    // not be mistaken for a report: the run fails closed instead.
    #[cfg(unix)]
    let (scan_unix, scan_win) = (
        format!("printf '%s\\n' '{AST_GREP_FINDING_JSON}'; echo boom >&2; exit 8"),
        String::new(),
    );
    #[cfg(windows)]
    let (scan_unix, scan_win) = (
        String::new(),
        format!("echo {AST_GREP_FINDING_JSON}& echo boom 1>&2& exit /b 8"),
    );
    let (f, bin) = ast_grep_fixture(&scan_unix, &scan_win);
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(v.is_empty(), "{v:?}");
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].message.contains("ast-grep"), "{}", d[0].message);
}

#[test]
fn ast_grep_error_exit_without_stdout_is_diagnostic() {
    #[cfg(unix)]
    let (scan_unix, scan_win) = ("echo boom >&2; exit 8".to_string(), String::new());
    #[cfg(windows)]
    let (scan_unix, scan_win) = (String::new(), "echo boom 1>&2& exit /b 8".to_string());
    let (f, bin) = ast_grep_fixture(&scan_unix, &scan_win);
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(v.is_empty(), "{v:?}");
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].message.contains("ast-grep"), "{}", d[0].message);
}

#[test]
fn ast_grep_findings_exit_without_report_fails_closed() {
    // Exit 1 promises findings on stdout; an empty report is inconsistent
    // and must not pass silently.
    #[cfg(unix)]
    let (scan_unix, scan_win) = ("exit 1".to_string(), String::new());
    #[cfg(windows)]
    let (scan_unix, scan_win) = (String::new(), "exit /b 1".to_string());
    let (f, bin) = ast_grep_fixture(&scan_unix, &scan_win);
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(v.is_empty(), "{v:?}");
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].message.contains("ast-grep"), "{}", d[0].message);
}

#[test]
fn ast_grep_unparseable_stdout_is_diagnostic() {
    #[cfg(unix)]
    let (scan_unix, scan_win) = ("echo 'not json'; exit 0".to_string(), String::new());
    #[cfg(windows)]
    let (scan_unix, scan_win) = (String::new(), "echo not-json& exit /b 0".to_string());
    let (f, bin) = ast_grep_fixture(&scan_unix, &scan_win);
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(v.is_empty(), "{v:?}");
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].message.contains("unparseable"), "{}", d[0].message);
}

#[test]
#[cfg(unix)]
fn ast_grep_unix_backslash_filename_stays_literal() {
    // On Unix `\` is a legal filename character, not a separator: a finding
    // for `dir/weird\name.ts` must keep its literal path so it cannot merge
    // with a different index entry.
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    write_ext_rule(&f, "lint", "sg.json", "ast-grep", AST_GREP_RULE_CFG);
    let bin = stub_ast_grep(
        &f,
        "printf '%s\\n' '{\"file\":\"dir/weird\\\\name.ts\",\"ruleId\":\"r1\",\"text\":\"hit\"}'; exit 1",
        "",
    );
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(d.is_empty(), "{d:?}");
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].path, "dir/weird\\name.ts");
}

/// The generated `sgconfig.yml` must carry the index's `languageGlobs`
/// (custom extensions stay in the scan set) and the scan must disable
/// `unused-suppression`, which reports `ast-grep-ignore` comments that
/// name rules outside guard's partial rule set (release-0-1-2 review).
#[test]
fn ast_grep_generated_sgconfig_preserves_language_globs() {
    let f = Fixture::new();
    f.stage("src/a.customts", "x");
    f.stage("src/b.ts", "x");
    f.stage(
        "sgconfig.yml",
        "ruleDirs:\n  - rules\nlanguageGlobs:\n  TypeScript:\n    - \"*.customts\"\n",
    );
    write_ext_rule(&f, "lint", "sg.json", "ast-grep", AST_GREP_RULE_CFG);
    let dump = f.root.join("sgconfig.dump");
    #[cfg(unix)]
    let (scan_unix, scan_win) = (
        format!("cat \"$3\" > \"{}\"; exit 0", dump.display()),
        String::new(),
    );
    #[cfg(windows)]
    let (scan_unix, scan_win) = {
        let dump_fwd = dump.to_string_lossy().replace('\\', "/");
        (
            String::new(),
            format!("type \"%~3\" > \"{dump_fwd}\"& exit /b 0"),
        )
    };
    let bin = stub_ast_grep(&f, &scan_unix, &scan_win);
    let (_v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(d.is_empty(), "{d:?}");

    let log = fs::read_to_string(f.root.join("argv.log")).unwrap();
    assert!(log.contains("--off=unused-suppression"), "{log}");
    let generated = fs::read_to_string(&dump).unwrap();
    assert!(generated.contains("ruleDirs"), "{generated}");
    assert!(generated.contains("languageGlobs"), "{generated}");
    assert!(generated.contains("*.customts"), "{generated}");
}

/// The generated `sgconfig.yml` must carry the index's `utilDirs`
/// resolved against the materialized index: rules referencing utility
/// rules via `matches:` fail to parse without them (issue #98).
#[test]
fn ast_grep_generated_sgconfig_resolves_util_dirs() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    f.stage(
        "sgconfig.yml",
        "ruleDirs:\n  - rules\nutilDirs:\n  - utils\n  - shared/utils\n",
    );
    f.stage("utils/no-foo.yml", "id: no-foo\n");
    write_ext_rule(&f, "lint", "sg.json", "ast-grep", AST_GREP_RULE_CFG);
    let dump = f.root.join("sgconfig.dump");
    #[cfg(unix)]
    let (scan_unix, scan_win) = (
        format!("cat \"$3\" > \"{}\"; exit 0", dump.display()),
        String::new(),
    );
    #[cfg(windows)]
    let (scan_unix, scan_win) = {
        let dump_fwd = dump.to_string_lossy().replace('\\', "/");
        (
            String::new(),
            format!("type \"%~3\" > \"{dump_fwd}\"& exit /b 0"),
        )
    };
    let bin = stub_ast_grep(&f, &scan_unix, &scan_win);
    let (_v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(d.is_empty(), "{d:?}");

    let generated = fs::read_to_string(&dump).unwrap();
    assert!(generated.contains("utilDirs"), "{generated}");
    // Entries must be absolute paths under the materialized index, not
    // the project-relative `utils`/`shared/utils` strings.
    assert!(!generated.contains("- utils"), "{generated}");
    assert!(generated.contains("utils"), "{generated}");
}

#[test]
fn ast_grep_real_tool_scans_custom_extension_via_index_language_globs() {
    if !(tool_works(&["ast-grep", "sg"])) {
        eprintln!("skip: ast-grep not usable");
        return;
    }
    let f = Fixture::new();
    // The index's project sgconfig declares a custom TypeScript extension;
    // guard's generated config must carry it or the file leaves the scan.
    f.stage(
        "sgconfig.yml",
        "languageGlobs:\n  TypeScript:\n    - \"*.customts\"\n",
    );
    f.stage("src/a.customts", "foo();\n");
    f.stage("src/b.ts", "bar();\n");
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/sg.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "external", "adapter": "ast-grep", "granularity": "project-global", "config": {"rules": [
    {"id": "no-foo", "language": "TypeScript", "rule": {"pattern": "foo()"}},
    {"id": "no-bar", "language": "TypeScript", "rule": {"pattern": "bar()"}}
  ]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    let (v, d) = f.check_real();
    assert!(d.is_empty(), "{d:?}");
    let mut paths: Vec<_> = v.iter().map(|x| x.path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(paths, ["src/a.customts", "src/b.ts"]);
}

#[test]
fn ast_grep_real_tool_ignores_foreign_suppression_comments() {
    if !(tool_works(&["ast-grep", "sg"])) {
        eprintln!("skip: ast-grep not usable");
        return;
    }
    let f = Fixture::new();
    // `r2` is not part of guard's rule set; the suppression may belong to
    // the repository's own ast-grep project and must not surface as a
    // guard finding.
    f.stage("src/a.ts", "// ast-grep-ignore: r2\nfoo();\nbar();\n");
    write_ext_rule(
        &f,
        "lint",
        "sg.json",
        "ast-grep",
        r#"{"rules":[{"id":"r1","language":"TypeScript","rule":{"pattern":"bar()"}}]}"#,
    );
    let (v, d) = f.check_real();
    assert!(d.is_empty(), "{d:?}");
    // Exactly one real finding (bar()); the unused-suppression hint must
    // not add a second violation.
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].path, "src/a.ts");
}

#[test]
fn ast_grep_real_tool_resolves_index_util_dirs() {
    if !(tool_works(&["ast-grep", "sg"])) {
        eprintln!("skip: ast-grep not usable");
        return;
    }
    let f = Fixture::new();
    // The guard rule references a utility rule through `matches:`; the
    // utility rule lives in the index's `utilDirs`, which the generated
    // sgconfig must carry or the scan errors with exit 8 (issue #98).
    f.stage(
        "sgconfig.yml",
        "ruleDirs:\n  - rules\nutilDirs:\n  - utils\n",
    );
    f.stage(
        "utils/no-foo.yml",
        "id: no-foo\nlanguage: TypeScript\nrule:\n  pattern: foo()\n",
    );
    f.stage("src/a.ts", "foo();\nbar();\n");
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/sg.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "external", "adapter": "ast-grep", "granularity": "project-global", "config": {"rules": [
    {"id": "no-foo-use", "language": "TypeScript", "rule": {"matches": "no-foo"}},
    {"id": "no-bar", "language": "TypeScript", "rule": {"pattern": "bar()"}}
  ]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    let (v, d) = f.check_real();
    assert!(d.is_empty(), "{d:?}");
    // Both `foo()` (via the utility rule) and `bar()` must be found.
    assert_eq!(v.len(), 2, "{v:?}");
}

// ---------- issue #89: spawn argv fidelity & batch-shim contract ----------

/// Arguments chosen to stress every transport hazard: whitespace, cmd
/// metacharacters, env-var syntax, quotes, trailing backslash, unicode.
const SPAWN_ARGS: &[&str] = &[
    "hello world",
    "a&b",
    "100%",
    "%PATH%",
    "q\"q",
    "unicodé 漢字",
    "trail\\",
    "x|y",
    "^caret",
    ";semi",
    ",comma",
    " & echo PWNED>pwned.txt",
];

#[cfg(unix)]
#[test]
fn process_spawn_preserves_argv_env_and_cwd() {
    let _env = env_lock();
    let f = Fixture::new();
    let work = f.root.join("workdir");
    fs::create_dir_all(&work).unwrap();
    let stub = f.root.join("argvtool");
    fs::write(
        &stub,
        "#!/bin/sh\nprintf 'ARG<%s>\\n' \"$@\"\npwd -P\necho \"ENV=$GUARD_SENTINEL\"\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    }
    unsafe {
        std::env::set_var("GUARD_SENTINEL", "sentinel-値");
    }
    let args: Vec<String> = SPAWN_ARGS.iter().map(|s| s.to_string()).collect();
    let out = guard::adapters::run_process(
        &stub,
        &args,
        &work,
        std::time::Duration::from_secs(10),
        None,
    )
    .unwrap();
    unsafe {
        std::env::remove_var("GUARD_SENTINEL");
    }
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for a in SPAWN_ARGS {
        assert!(
            stdout.contains(&format!("ARG<{a}>")),
            "missing arg {a:?} in:\n{stdout}"
        );
    }
    // Empty argv element survives too.
    let out = guard::adapters::run_process(
        &stub,
        &[String::new()],
        &work,
        std::time::Duration::from_secs(10),
        None,
    )
    .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("ARG<>"));
    let cwd_line = stdout.lines().find(|l| l.starts_with('/')).unwrap();
    assert_eq!(
        Path::new(cwd_line).canonicalize().unwrap(),
        work.canonicalize().unwrap()
    );
    assert!(stdout.contains("ENV=sentinel-値"), "{stdout}");
    // The metacharacter payload must arrive literally, never execute.
    assert!(!work.join("pwned.txt").exists());
}

#[cfg(windows)]
#[test]
fn process_spawn_preserves_argv_env_and_cwd_for_cmd_shim() {
    let _env = env_lock();
    let f = Fixture::new();
    let work = f.root.join("workdir");
    fs::create_dir_all(&work).unwrap();
    let stub = f.root.join("argvtool.cmd");
    fs::write(
        &stub,
        "@echo off\r\nchcp 65001 >nul\r\necho ARGS:%*\r\ncd\r\necho ENV:%GUARD_SENTINEL%\r\nexit /b 0\r\n",
    )
    .unwrap();
    unsafe {
        std::env::set_var("GUARD_SENTINEL", "sentinel-値");
    }
    let args: Vec<String> = SPAWN_ARGS.iter().map(|s| s.to_string()).collect();
    let out = guard::adapters::run_process(
        &stub,
        &args,
        &work,
        std::time::Duration::from_secs(10),
        None,
    )
    .unwrap();
    unsafe {
        std::env::remove_var("GUARD_SENTINEL");
    }
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let args_line = stdout.lines().find(|l| l.starts_with("ARGS:")).unwrap();
    // cmd quotes args containing spaces/metacharacters; the payload text
    // itself must survive verbatim inside those quotes.
    for needle in [
        "\"hello world\"",
        "\"a&b\"",
        "\"100%\"",
        "\"%PATH%\"",
        "\"q\"\"q\"",
        "\"x|y\"",
        "\"^caret\"",
        "PWNED",
        "unicodé",
    ] {
        assert!(
            args_line.contains(needle),
            "missing {needle} in: {args_line}"
        );
    }
    // The `&`/`>` payload must never have executed.
    assert!(!work.join("pwned.txt").exists(), "{stdout}");
    let cwd_line = stdout.lines().find(|l| l.contains(":\\")).unwrap();
    assert_eq!(
        Path::new(cwd_line).canonicalize().unwrap(),
        work.canonicalize().unwrap()
    );
    assert!(stdout.contains("ENV:sentinel"), "{stdout}");
}

#[cfg(windows)]
#[test]
fn process_spawn_rejects_unrepresentable_batch_args() {
    let f = Fixture::new();
    let stub = f.root.join("argvtool.cmd");
    fs::write(&stub, "@echo off\r\nexit /b 0\r\n").unwrap();
    // Embedded newlines cannot be represented in a cmd command line; the
    // runtime refuses the spawn instead of re-parsing the argument.
    let err = guard::adapters::run_process(
        &stub,
        &["line1\nline2".to_string()],
        &f.root,
        std::time::Duration::from_secs(10),
        None,
    )
    .unwrap_err();
    assert!(err.contains("batch file arguments are invalid"), "{err}");
}

// ---------- issue #89: command adapter on Windows batch shims ----------

#[cfg(windows)]
fn stub_cmd_tool(f: &Fixture, name: &str, body: &str) -> PathBuf {
    let dir = f.root.join("stub-bin");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(format!("{name}.cmd")),
        format!("@echo off\r\n{body}\r\n"),
    )
    .unwrap();
    dir
}

#[cfg(windows)]
fn command_fixture_with_shim(shim_body: &str) -> (Fixture, PathBuf) {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let reg = registry_json(
        r#"{"id":"shim","argv":["shimtool","a&b","100%","q\"q"],"outputs":[],"timeout_seconds":30}"#,
    );
    f.stage(".guard/commands.json", &reg);
    write_ext_rule(
        &f,
        "hygiene",
        "gen.json",
        "command",
        r#"{"contracts":["shim"]}"#,
    );
    // The rule's default scope is **/*.ts; widen it so the contract runs.
    fs::write(
        f.rules.join("hygiene/gen.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "external", "adapter": "command", "granularity": "project-global", "config": {"contracts": ["shim"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: generated drift"
}"#,
    )
    .unwrap();
    let bin = stub_cmd_tool(&f, "shimtool", shim_body);
    (f, bin)
}

#[test]
#[cfg(windows)]
fn command_contract_runs_cmd_shim_with_metachar_args() {
    // exit /b 0 plus a marker file proving the shim actually ran with cwd
    // set to the materialized index.
    let (f, bin) = command_fixture_with_shim("cd > ran.txt& exit /b 0");
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(v.is_empty(), "{v:?}");
    assert!(d.is_empty(), "{d:?}");
}

#[test]
#[cfg(windows)]
fn command_contract_cmd_shim_exit_status_propagates() {
    let (f, bin) = command_fixture_with_shim("exit /b 7");
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(v.is_empty(), "{v:?}");
    assert_eq!(d.len(), 1, "{d:?}");
    assert!(d[0].message.contains("exited"), "{}", d[0].message);
}

// ---------- conformance cache (issue #11) ----------

fn sorted_results(
    v: &[checks::Violation],
    d: &[checks::CheckDiagnostic],
) -> (Vec<String>, Vec<String>) {
    let mut vs: Vec<String> = v
        .iter()
        .map(|x| format!("{}|{}|{}", x.rule_id, x.path, x.condition))
        .collect();
    vs.sort();
    let mut ds: Vec<String> = d
        .iter()
        .map(|x| format!("{}:{}", x.rule_id, x.message))
        .collect();
    ds.sort();
    (vs, ds)
}

fn assert_same_results(
    a: &(Vec<checks::Violation>, Vec<checks::CheckDiagnostic>),
    b: &(Vec<checks::Violation>, Vec<checks::CheckDiagnostic>),
) {
    assert_eq!(
        sorted_results(&a.0, &a.1),
        sorted_results(&b.0, &b.1),
        "cached and full results diverged"
    );
}

#[cfg(unix)]
fn count_lines(p: &Path) -> usize {
    fs::read_to_string(p)
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

fn git_out(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn cache_repeat_run_is_identical() {
    let f = Fixture::new();
    f.stage("src/ok.ts", "x");
    f.write_rule(
        "naming/clean.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    let first = f.check_cached();
    let second = f.check_cached();
    assert!(first.0.is_empty() && first.1.is_empty(), "{first:?}");
    assert_same_results(&first, &second);
}

#[test]
fn cache_matches_full_after_add_delete_rename() {
    let f = Fixture::new();
    f.write_rule(
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    f.stage("src/ok.ts", "x");
    assert_same_results(&f.check_cached(), &f.check());

    f.stage("src/configuration-a.ts", "x");
    assert_same_results(&f.check_cached(), &f.check());
    assert!(!f.check_cached().0.is_empty());

    f.unstage("src/configuration-a.ts");
    fs::remove_file(f.root.join("src/configuration-a.ts")).unwrap();
    assert_same_results(&f.check_cached(), &f.check());

    f.rename_index("src/ok.ts", "src/configuration-b.ts");
    assert_same_results(&f.check_cached(), &f.check());
    assert!(!f.check_cached().0.is_empty());
}

#[test]
fn cache_rule_change_forces_recheck() {
    let f = Fixture::new();
    f.write_rule("naming/x.json", &token_rule(r#"{"zzz":"yyy"}"#));
    let rule_path = f.rules.join("naming/x.json");
    f.stage("src/ok.ts", "x");
    assert!(f.check_cached().0.is_empty());

    // Editing the rule file must invalidate the cached verdict.
    fs::write(&rule_path, token_rule(r#"{"ok":"fine"}"#)).unwrap();
    let (v, _) = f.check_cached();
    assert!(!v.is_empty());
    assert_same_results(&(v, f.check_cached().1.clone()), &f.check());
}

#[test]
fn cache_unstaged_worktree_content_is_invisible() {
    let f = Fixture::new();
    f.write_rule(
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    f.stage("src/ok.ts", "x");
    let clean = f.check_cached();
    assert!(clean.0.is_empty());

    // Worktree edits that never reach the index change nothing.
    fs::write(f.root.join("src/ok.ts"), "configuration\n").unwrap();
    assert_same_results(&f.check_cached(), &clean);

    // Staging the change alters the index and is detected.
    git(&f.root, &["add", "--", "src/ok.ts"]);
    assert_same_results(&f.check_cached(), &f.check());
}

#[test]
fn cache_corrupt_file_degrades_to_full_check() {
    let f = Fixture::new();
    f.stage("src/configuration.ts", "x");
    f.write_rule(
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    assert_same_results(&f.check_cached(), &f.check());

    let cache_path = index::git_dir(&f.root)
        .unwrap()
        .join("guard")
        .join("conformance-v1.json");
    fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
    fs::write(&cache_path, "this is not json {{{").unwrap();
    assert_same_results(&f.check_cached(), &f.check());

    // A missing cache file is equally safe.
    fs::remove_file(&cache_path).unwrap();
    assert_same_results(&f.check_cached(), &f.check());
}

#[test]
fn cache_branch_switch_matches_full() {
    let f = Fixture::new();
    f.write_rule(
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    f.stage("src/ok.ts", "x");
    git(&f.root, &["add", "-A"]);
    git(&f.root, &["commit", "-qm", "base"]);
    let base = git_out(&f.root, &["branch", "--show-current"]);

    git(&f.root, &["checkout", "-qb", "alt"]);
    f.stage("src/configuration.ts", "x");
    git(&f.root, &["commit", "-qam", "violation"]);
    assert_same_results(&f.check_cached(), &f.check());
    assert!(!f.check_cached().0.is_empty());

    git(&f.root, &["checkout", "-q", &base]);
    assert_same_results(&f.check_cached(), &f.check());
    assert!(f.check_cached().0.is_empty());
}

#[test]
fn cache_parallel_runs_agree_with_full() {
    let f = Fixture::new();
    f.stage("src/ok.ts", "x");
    f.stage("src/configuration.ts", "x");
    f.write_rule(
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    let expected = f.check();
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| f.check_cached());
        let b = s.spawn(|| f.check_cached());
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_same_results(&a, &expected);
    assert_same_results(&b, &expected);
}

#[test]
fn cache_writeback_tolerates_index_rewrite_with_identical_entries() {
    let f = Fixture::new();
    f.write_rule(
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    f.stage("src/ok.ts", "x");
    f.stage("src/also-ok.ts", "y");
    git(&f.root, &["add", "-A"]);
    git(&f.root, &["commit", "-qm", "base"]);
    assert!(f.check_cached().1.is_empty());

    // Replace the index file with an entry-identical one: the stat stamp
    // moves, so stability must be decided by the signature compare, which
    // tolerates rewrites that change no observable entry.
    let tree = git_out(&f.root, &["write-tree"]);
    git(&f.root, &["read-tree", &tree]);

    let (_v, d) = f.check_cached();
    assert!(
        !d.iter()
            .any(|diag| diag.message.contains("index changed while checks ran")),
        "{d:?}"
    );
}

#[test]
fn cache_writeback_reports_mid_run_index_change() {
    let f = Fixture::new();
    f.write_rule(
        "naming/x.json",
        &token_rule(r#"{"configuration":"config"}"#),
    );
    f.stage("src/ok.ts", "x");
    assert!(f.check_cached().1.is_empty());

    // Move the index between snapshot load and cache write-back: the stamp
    // check must fall back to the signature compare and report the change.
    let snapshot = index::load_snapshot(&f.root).unwrap();
    f.stage("src/late.ts", "x");
    let repo_root = snapshot.root.clone();
    let registry = commands::load_registry(&snapshot, Path::new(&repo_root))
        .unwrap()
        .unwrap_or_default();
    let catalog =
        loader::load_catalog_with_registry(std::slice::from_ref(&f.rules), Some(&registry))
            .unwrap();
    let mut runner = ExternalRunner::new(&snapshot, Some(registry));
    let git_dir = index::git_dir(&f.root).unwrap();
    let mut cache = guard::cache::ConformanceCache::load(&git_dir);
    let (_v, d, _b) = checks::run_catalog(&catalog.rules, &snapshot, &mut runner, Some(&mut cache));
    cache.save().unwrap();
    assert!(
        d.iter()
            .any(|diag| diag.message.contains("index changed while checks ran")),
        "{d:?}"
    );
}

#[test]
fn cache_directory_local_rule_observes_root_level_sibling_removal() {
    let f = Fixture::new();
    f.write_rule(
        "naming/evidence.json",
        r#"{"schema_version":1,"title":"t","summary":"s","scope":{"include":["*.md"]},"checks":[{"engine":"builtin","checker":"tree.evidence","granularity":"directory-local","config":{"evidence":"*.json"}}],"examples":{"valid":[],"invalid":[]},"message":"m"}"#,
    );
    f.stage("README.md", "# hi");
    f.stage("proof.json", "{}");
    let clean = f.check_cached();
    assert!(clean.0.is_empty() && clean.1.is_empty(), "{clean:?}");

    // Removing a root-level non-scope file changes the root directory's
    // membership, which the directory-local rule observes: README.md loses
    // its `*.json` sibling evidence.
    f.unstage("proof.json");
    fs::remove_file(f.root.join("proof.json")).unwrap();
    let (v, _) = f.check_cached();
    assert!(
        v.iter().any(|x| x.path == "README.md"),
        "cached run missed root-level evidence removal: {v:?}"
    );
    assert_same_results(&(v, f.check_cached().1.clone()), &f.check());
}

#[test]
fn external_check_fallback_scratch_is_not_cached_under_predicted_ambient() {
    let f = Fixture::new();
    // The always-on AG audit requires a compliant root `.gitignore`: the
    // `.tmp/` line for AG-TMP-001 (issue #119) and the `.env` line for
    // AG-SEC-001 (issue #120). This test asserts run success, so stay
    // compliant with both.
    f.stage(".gitignore", ".tmp/\n.env\n");
    f.stage("src/a.ts", "x");
    let reg = registry_json(r#"{"id":"noop","argv":["git","--version"],"outputs":[]}"#);
    f.stage(".guard/commands.json", &reg);
    write_ext_rule(
        &f,
        "hygiene",
        "gen.json",
        "command",
        r#"{"contracts":["noop"]}"#,
    );

    // A project marker in a shared ancestor makes the stable scratch path's
    // ambient state dirty. Pointing GUARD_STATE_DIR at a plain file makes the
    // stable dir impossible to create, so the run falls back to a unique
    // temp scratch while `ambient_identity` still fingerprints the polluted
    // stable path. The scenario runs through the real binary so the env
    // mutation stays inside the child process and cannot race parallel tests.
    let ambient_parent = std::env::temp_dir().join(format!(
        "guard-ambient-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&ambient_parent).unwrap();
    fs::write(
        ambient_parent.join("Cargo.toml"),
        "[workspace]
",
    )
    .unwrap();
    let gsd_file = ambient_parent.join("gsd-file");
    fs::write(&gsd_file, "not a directory").unwrap();
    let state_dir = ambient_parent.join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // The fallback scratch lives under the system temp dir, whose ancestors
    // may themselves carry project markers on a dev machine. Find the
    // nearest ancestor (of the temp dir, then of GUARD_STATE_DIR) whose
    // ambient state is clean and that accepts a child dir, and point the
    // child's TMPDIR/TMP/TEMP at it so the fallback ambient is provably
    // clean. The dir is left behind: it is unique per run and tiny.
    let mut bases: Vec<PathBuf> = std::env::temp_dir()
        .ancestors()
        .map(Path::to_path_buf)
        .collect();
    if let Some(gsd) = std::env::var_os("GUARD_STATE_DIR") {
        bases.extend(Path::new(&gsd).ancestors().map(Path::to_path_buf));
    }
    let mut clean_tmp = None;
    'outer: for base in bases {
        if !guard::adapters::ambient_state(&base).is_clean() {
            continue;
        }
        let candidate = base.join(format!(
            "guard-clean-tmp-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        if fs::create_dir_all(&candidate).is_ok() {
            clean_tmp = Some(candidate);
            break 'outer;
        }
    }
    let Some(clean_tmp) = clean_tmp else {
        let _ = fs::remove_dir_all(&ambient_parent);
        return;
    };

    let config_dir = ambient_parent.join("config");
    let git_config = ambient_parent.join("gitconfig");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(&git_config, "").unwrap();
    let run = |gsd: &Path| {
        Command::new(env!("CARGO_BIN_EXE_guard"))
            .arg("check")
            .arg("--rules")
            .arg(&f.rules)
            .current_dir(&f.root)
            .env("GUARD_STATE_DIR", gsd)
            .env("GUARD_CONFIG_DIR", &config_dir)
            .env("GIT_CONFIG_GLOBAL", &git_config)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("TMPDIR", &clean_tmp)
            .env("TMP", &clean_tmp)
            .env("TEMP", &clean_tmp)
            .output()
            .unwrap()
    };

    // Contended run: the clean temp fallback succeeds and must not store a
    // clean entry under the predicted (polluted) ambient identity.
    let r1 = run(&gsd_file);
    assert!(
        r1.status.success(),
        "run1 failed: {} {}",
        String::from_utf8_lossy(&r1.stdout),
        String::from_utf8_lossy(&r1.stderr)
    );

    // Uncontended run: the stable scratch resolves and its dirty ambient
    // must surface as the `not isolated` diagnostic instead of being masked
    // by the cache entry run1 must not have written.
    let r2 = run(&state_dir);
    let _ = fs::remove_dir_all(&ambient_parent);
    let output = format!(
        "status={:?} stdout={} stderr={}",
        r2.status,
        String::from_utf8_lossy(&r2.stdout),
        String::from_utf8_lossy(&r2.stderr)
    );
    assert!(output.contains("not isolated"), "run2: {output}");
}

/// Stub that counts only real check invocations (`--version` probes excluded).
#[cfg(unix)]
const CLEAN_OXLINT_STUB: &str = r#"
if [ "$1" = "--version" ]; then echo "Version: 9.9.9"; exit 0; fi
COUNT=__COUNT__
mkdir -p "$(dirname "$COUNT")"
echo x >> "$COUNT"
cat <<'JSON'
{"diagnostics":[],"number_of_files":0,"number_of_rules":0,"threads_count":1,"start_time":0}
JSON
exit 0
"#;

#[cfg(unix)]
fn file_local_oxlint_rule() -> String {
    r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["src/**/*.ts"]},
  "checks": [{"engine": "external", "adapter": "oxlint", "granularity": "file-local", "config": {"rules": ["eslint/no-debugger"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#
    .to_string()
}

#[cfg(unix)]
fn setup_clean_oxlint(f: &Fixture) -> (PathBuf, OsString, PathBuf) {
    f.stage("src/a.ts", "x");
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(f.rules.join("lint/x.json"), file_local_oxlint_rule()).unwrap();
    let count = f.root.join("count.txt");
    let body = CLEAN_OXLINT_STUB.replace("__COUNT__", &count.display().to_string());
    let bin = stub_tool(f, "oxlint", &body);
    (count, path_with(&bin), bin)
}

#[test]
#[cfg(unix)]
fn cache_full_hit_launches_no_checker_runs() {
    let f = Fixture::new();
    let (count, path, _bin) = setup_clean_oxlint(&f);
    let first = f.check_cached_with_path(path.clone());
    assert!(first.0.is_empty() && first.1.is_empty(), "{first:?}");
    assert_eq!(
        count_lines(&count),
        1,
        "first run executes the checker once"
    );

    let second = f.check_cached_with_path(path);
    assert_same_results(&first, &second);
    assert_eq!(
        count_lines(&count),
        1,
        "full cache hit must not launch the checker"
    );
}

#[test]
#[cfg(unix)]
fn cache_file_local_external_skips_unrelated_changes() {
    let f = Fixture::new();
    let (count, path, _bin) = setup_clean_oxlint(&f);
    assert!(f.check_cached_with_path(path.clone()).1.is_empty());
    assert_eq!(count_lines(&count), 1);

    // Out-of-scope addition: rule is not re-evaluated at all.
    f.stage("docs/readme.md", "x");
    let (v, d) = f.check_cached_with_path(path.clone());
    assert!(v.is_empty() && d.is_empty(), "{v:?} {d:?}");
    assert_eq!(count_lines(&count), 1, "unrelated change must not relaunch");

    // In-scope addition: file-local rule re-evaluates.
    f.stage("src/b.ts", "x");
    f.check_cached_with_path(path.clone());
    assert_eq!(count_lines(&count), 2, "in-scope change must relaunch");

    // Tool config change: adapter dependency forces re-evaluation.
    f.stage(".oxlintrc.json", "{}");
    f.check_cached_with_path(path.clone());
    assert_eq!(
        count_lines(&count),
        3,
        "adapter config change must relaunch"
    );
}

#[test]
#[cfg(unix)]
fn cache_tool_replacement_forces_recheck() {
    let f = Fixture::new();
    let (count, path, bin) = setup_clean_oxlint(&f);
    assert!(f.check_cached_with_path(path.clone()).1.is_empty());
    assert_eq!(count_lines(&count), 1);
    // A second identical run is a cache hit: no relaunch.
    f.check_cached_with_path(path.clone());
    assert_eq!(count_lines(&count), 1);

    // Replace the tool binary in place: the filesystem fingerprint must
    // change even though PATH resolution and the version string do not.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let body = CLEAN_OXLINT_STUB.replace("__COUNT__", &count.display().to_string());
    fs::write(
        bin.join("oxlint"),
        format!("#!/bin/sh\n{body}\n// upgraded\n"),
    )
    .unwrap();
    f.check_cached_with_path(path);
    assert_eq!(
        count_lines(&count),
        2,
        "tool binary replacement must invalidate the cache"
    );
}
// ---------- check applicability (`requires`) ----------

#[test]
#[cfg(unix)]
fn requires_gates_external_check_until_manifest_appears() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    let count = f.root.join("count.txt");
    let body = CLEAN_OXLINT_STUB.replace("__COUNT__", &count.display().to_string());
    let bin = stub_tool(&f, "oxlint", &body);
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/req.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["src/**/*.ts"]},
  "checks": [{"engine": "external", "adapter": "oxlint", "granularity": "file-local", "requires": ["package.json"], "config": {"rules": ["eslint/no-debugger"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    let path = path_with(&bin);
    // No package.json in the index: the check does not apply — the tool is
    // never launched and no diagnostic is produced.
    let (v, d) = f.check_cached_with_path(path.clone());
    assert!(v.is_empty() && d.is_empty(), "v={v:?} d={d:?}");
    assert_eq!(count_lines(&count), 0, "inapplicable check must not launch");
    // Manifest appears: applicability flips and the checker runs.
    f.stage("package.json", "{}");
    let (v, d) = f.check_cached_with_path(path);
    assert!(v.is_empty() && d.is_empty(), "v={v:?} d={d:?}");
    assert_eq!(count_lines(&count), 1, "manifest addition must re-evaluate");
}

#[test]
fn requires_gates_builtin_check() {
    let f = Fixture::new();
    // path.token would flag the `tmp` segment in tmp/a.md, but requires keeps
    // the check inapplicable until a manifest exists.
    f.stage("tmp/a.md", "x");
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    fs::write(
        f.rules.join("naming/tok.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**"]},
  "checks": [{"engine": "builtin", "checker": "path.token", "granularity": "file-local", "requires": ["package.json"], "config": {"map": {"tmp": "temporary marker"}, "match": "any-segment"}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    let (v, d) = f.check_with_path(None);
    assert!(v.is_empty() && d.is_empty(), "v={v:?} d={d:?}");
    f.stage("package.json", "{}");
    let (v, _) = f.check_with_path(None);
    assert_eq!(v.len(), 1, "applicable check must flag the token");
}

#[test]
fn invalid_requires_glob_fails_catalog_load() {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/bad.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["**/*.ts"]},
  "checks": [{"engine": "external", "adapter": "oxlint", "granularity": "project-global", "requires": ["[unclosed"], "config": {"rules": []}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    let snapshot = index::load_snapshot(&f.root).unwrap();
    let registry = commands::load_registry(&snapshot, Path::new(&snapshot.root))
        .unwrap()
        .unwrap_or_default();
    let err = loader::load_catalog_with_registry(std::slice::from_ref(&f.rules), Some(&registry))
        .unwrap_err();
    assert!(err.to_string().contains("requires"), "{err}");
}

// ---------- clippy memberless workspace skip (#61) ----------

/// A `Cargo.toml` declaring a virtual workspace with zero members gives
/// clippy nothing to lint. `cargo metadata --no-deps` reports
/// `packages: []`; the adapter must skip instead of reporting cargo's
/// "contains no package" failure as a required diagnostic.
#[test]
#[cfg(unix)]
fn clippy_skips_memberless_workspace() {
    let f = Fixture::new();
    f.stage("Cargo.toml", "[workspace]\n# members = [\"crates/*\"]\n");
    f.stage("src/main.rs", "fn main() {}\n");

    // Stub cargo: `metadata` reports an empty workspace, `--version`
    // probes succeed, and any real clippy run is logged and fails.
    let log = f.root.join("cargo.log");
    let body = format!(
        r#"echo "$*" >> "{log}"
if [ "$1" = "metadata" ]; then
  echo '{{"packages":[],"workspace_members":[],"workspace_default_members":[],"resolve":null,"target_directory":"/tmp/t","build_directory":"/tmp/t","version":1,"workspace_root":"/x","metadata":null}}'
  exit 0
fi
if [ "$2" = "--version" ]; then echo "cargo 1.0.0"; exit 0; fi
exit 1"#,
        log = log.display()
    );
    let bin = stub_tool(&f, "cargo", &body);
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/rs.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["src/**/*.rs"]},
  "checks": [{"engine": "external", "adapter": "clippy", "granularity": "project-global", "requires": ["**/Cargo.toml"], "config": {"lints": ["clippy::all"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();

    let (v, d) = f.check_cached_with_path(path_with(&bin));
    assert!(v.is_empty(), "violations: {v:?}");
    assert!(d.is_empty(), "diagnostics: {d:?}");
    let log_text = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !log_text.lines().any(|l| l.starts_with("clippy --offline")),
        "clippy must not run on a memberless workspace: {log_text}"
    );
}

/// Repositories whose Cargo workspace lives below the index root
/// (`rust/`, `tools/` …) must still be linted: the adapter discovers
/// workspace roots via `cargo metadata` and re-anchors workspace-relative
/// finding paths to index-relative ones (issue #69).
#[test]
#[cfg(unix)]
fn clippy_lints_nested_workspace_and_anchors_paths() {
    let f = Fixture::new();
    f.stage("rust/Cargo.toml", "[workspace]\nmembers = [\"member\"]\n");
    f.stage(
        "rust/member/Cargo.toml",
        "[package]\nname = \"member\"\nversion = \"0.0.0\"\n",
    );
    f.stage("rust/member/src/lib.rs", "pub fn f() {}\n");

    let log = f.root.join("cargo.log");
    // `metadata` resolves the workspace root as the manifest dir's parent
    // when the dir is a member, else the dir itself; `clippy` reports one
    // lint on a workspace-relative path.
    let body = format!(
        r#"echo "$*" >> "{log}"
if [ "$1" = "metadata" ]; then
  case "$PWD" in
    */member) ROOT=$(dirname "$PWD") ;;
    *) ROOT="$PWD" ;;
  esac
  printf '{{"packages":[{{"name":"member"}}],"workspace_root":"%s"}}\n' "$ROOT"
  exit 0
fi
if [ "$1" = "clippy" ]; then
  printf '%s\n' '{{"reason":"compiler-message","message":{{"code":{{"code":"clippy::all"}},"level":"warning","message":"lint hit","spans":[{{"file_name":"member/src/lib.rs"}}]}}}}'
  exit 0
fi
if [ "$2" = "--version" ]; then echo "cargo 1.0.0"; exit 0; fi
exit 1"#,
        log = log.display()
    );
    let bin = stub_tool(&f, "cargo", &body);
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/rs.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["rust/**/*.rs"]},
  "checks": [{"engine": "external", "adapter": "clippy", "granularity": "project-global", "requires": ["**/Cargo.toml"], "config": {"lints": ["clippy::all"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();

    let (v, d) = f.check_cached_with_path(path_with(&bin));
    assert!(d.is_empty(), "diagnostics: {d:?}");
    assert_eq!(v.len(), 1, "violations: {v:?}");
    assert!(
        v[0].path.contains("rust/member/src/lib.rs")
            || v[0].message.contains("rust/member/src/lib.rs"),
        "finding must be re-anchored to the index-relative path: {v:?}"
    );
    let log_text = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        log_text
            .lines()
            .any(|l| l.starts_with("clippy --offline") && l.contains("--manifest-path")),
        "clippy must run per discovered workspace: {log_text}"
    );
}

// ---------- dispatcher-managed engine identity (#24) ----------

/// A full cache hit must launch zero external processes even when tools are
/// resolved through version-manager shims/proxies (mise, rustup). Identity
/// comes from a composite filesystem fingerprint of the manager state, so a
/// steady-state run performs no `--version` probes and no check executions.
#[test]
#[cfg(unix)]
fn cache_hit_with_dispatcher_shims_launches_nothing() {
    let _env = env_lock();
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    f.stage("src/main.rs", "fn main() {}");
    f.stage(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );

    // Fake mise installation: shims/oxlint + installs/<plugin>/<version>.
    let mise_data = f.root.join("mise-data");
    let shims = mise_data.join("shims");
    let version_dir = mise_data.join("installs").join("npm-oxlint").join("9.9.9");
    fs::create_dir_all(&shims).unwrap();
    fs::create_dir_all(&version_dir).unwrap();
    let count = f.root.join("launches.txt");
    let counter = count.display().to_string();
    let shim_body = format!(
        "COUNT={counter}\nmkdir -p \"$(dirname \"$COUNT\")\"\necho x >> \"$COUNT\"\nif [ \"$1\" = \"--version\" ]; then echo \"Version: 9.9.9\"; exit 0; fi\ncat <<'JSON'\n{{\"diagnostics\":[],\"number_of_files\":0,\"number_of_rules\":0,\"threads_count\":1,\"start_time\":0}}\nJSON\nexit 0\n"
    );
    let oxlint = shims.join("oxlint");
    fs::write(&oxlint, format!("#!/bin/sh\n{shim_body}")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&oxlint, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Fake rustup installation: cargo_home/bin/cargo proxy + toolchain bins.
    let cargo_home = f.root.join("cargo-home");
    let rustup_home = f.root.join("rustup-home");
    let proxy_bin = cargo_home.join("bin");
    let tc_bin = rustup_home.join("toolchains").join("test-tc").join("bin");
    fs::create_dir_all(&proxy_bin).unwrap();
    fs::create_dir_all(&tc_bin).unwrap();
    fs::write(
        rustup_home.join("settings.toml"),
        "default_toolchain = \"test-tc\"\n",
    )
    .unwrap();
    fs::write(tc_bin.join("cargo"), "fake-cargo").unwrap();
    fs::write(tc_bin.join("clippy-driver"), "fake-clippy").unwrap();
    let cargo_body = format!(
        "COUNT={counter}\nmkdir -p \"$(dirname \"$COUNT\")\"\necho x >> \"$COUNT\"\nif [ \"$1\" = \"metadata\" ]; then printf '{{\"packages\":[{{\"name\":\"t\"}}],\"workspace_root\":\"%s\"}}\\n' \"$PWD\"; exit 0; fi\nif [ \"$2\" = \"--version\" ] || [ \"$3\" = \"--version\" ]; then echo \"cargo 1.0.0\"; exit 0; fi\nexit 0\n"
    );
    let cargo = proxy_bin.join("cargo");
    fs::write(&cargo, format!("#!/bin/sh\n{cargo_body}")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Point the version managers at the fake installations. These variables
    // are read only by the engine-identity code, and the fake roots are
    // unique to this fixture, so parallel tests cannot observe a collision.
    unsafe {
        std::env::set_var("MISE_DATA_DIR", &mise_data);
        std::env::set_var("CARGO_HOME", &cargo_home);
        std::env::set_var("RUSTUP_HOME", &rustup_home);
    }

    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/js.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["src/**/*.ts"]},
  "checks": [{"engine": "external", "adapter": "oxlint", "granularity": "project-global", "config": {"rules": ["eslint/no-debugger"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    fs::write(
        f.rules.join("lint/rs.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["src/**/*.rs"]},
  "checks": [{"engine": "external", "adapter": "clippy", "granularity": "project-global", "config": {"lints": ["clippy::all"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();

    // PATH resolves oxlint through the mise shim dir and cargo through the
    // rustup proxy dir; real PATH remains as fallback.
    let path = std::env::join_paths([shims.clone(), proxy_bin.clone()].into_iter().chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .unwrap();

    // Cold run: both dispatcher checks execute once each.
    let (_v, d) = f.check_cached_with_path(path.clone());
    assert!(d.is_empty(), "diagnostics: {d:?}");
    let cold_launches = count_lines(&count);
    assert!(cold_launches > 0, "cold run should launch the tools");

    // Warm run: composite fingerprints identify the engines without any
    // process launch — no probes, no check executions.
    let (_v, d) = f.check_cached_with_path(path);
    assert!(d.is_empty(), "diagnostics: {d:?}");
    assert_eq!(
        count_lines(&count),
        cold_launches,
        "cache hit through mise/rustup dispatchers must launch zero processes"
    );

    unsafe {
        std::env::remove_var("MISE_DATA_DIR");
        std::env::remove_var("CARGO_HOME");
        std::env::remove_var("RUSTUP_HOME");
    }
}

// ---------- index-snapshot toolchain resolution (#41) ----------
//
// Tools execute inside the materialized index, so version managers must
// resolve toolchains from *index content* plus machine-global configuration.
// Working-tree, unstaged, and untracked config files are never inputs, and
// managers may not install or fetch at check time.

/// Stub `oxlint` shim that mimics mise resolution against `MISE_CD`: it
/// fails unless the sandbox env is present, proves the cwd is the
/// materialized index (no working-tree files visible), and echoes the
/// version pinned by the config it finds there.
#[cfg(unix)]
fn mise_shim_script(counter: &Path, version_key: &str) -> String {
    let count = counter.display().to_string();
    format!(
        r#"COUNT={count}
mkdir -p "$(dirname "$COUNT")"
echo x >> "$COUNT"
[ "${{MISE_AUTO_INSTALL:-}}" = "false" ] || {{ echo "MISE_AUTO_INSTALL not disabled" >&2; exit 97; }}
[ "${{MISE_EXEC_AUTO_INSTALL:-}}" = "false" ] || {{ echo "MISE_EXEC_AUTO_INSTALL not disabled" >&2; exit 97; }}
[ "${{RUSTUP_AUTO_INSTALL:-}}" = "0" ] || {{ echo "RUSTUP_AUTO_INSTALL not disabled" >&2; exit 97; }}
[ -n "${{MISE_CD:-}}" ] || {{ echo "MISE_CD unset" >&2; exit 98; }}
[ "$(cd "$MISE_CD" && pwd -P)" = "$(pwd -P)" ] || {{ echo "cwd $(pwd -P) != MISE_CD $MISE_CD" >&2; exit 95; }}
[ ! -e "$PWD/wt-only.txt" ] || {{ echo "cwd exposes working-tree file" >&2; exit 96; }}
# The materialized index is the sanctioned config root: guard must mark it
# trusted per-process so index tool entries that require trust resolve.
case ":${{MISE_TRUSTED_CONFIG_PATHS:-}}:" in *":$MISE_CD:"*) ;; *) echo "MISE_CD missing from MISE_TRUSTED_CONFIG_PATHS" >&2; exit 94;; esac
CFG="$MISE_CD/mise.toml"
[ -f "$CFG" ] || {{ echo "No version is set for shim" >&2; exit 1; }}
VER=$(sed -n 's/.*{version_key} = "\([^"]*\)".*/\1/p' "$CFG" | head -1)
[ -n "$VER" ] || {{ echo "no pin for {version_key}" >&2; exit 1; }}
if [ "$1" = "--version" ]; then echo "Version: $VER"; exit 0; fi
cat <<'JSON'
{{"diagnostics":[],"number_of_files":0,"number_of_rules":0,"threads_count":1,"start_time":0}}
JSON
exit 0
"#,
        count = count,
        version_key = version_key
    )
}

#[cfg(unix)]
fn oxlint_rule(adapter_version: &str) -> String {
    format!(
        r#"{{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {{"include": ["src/**/*.ts"]}},
  "checks": [{{"engine": "external", "adapter": "oxlint", "adapter_version": "{adapter_version}", "granularity": "project-global", "config": {{"rules": ["eslint/no-debugger"]}}}}],
  "examples": {{"valid": [], "invalid": []}},
  "message": "{{path}}: violation"
}}"#
    )
}

#[cfg(unix)]
fn shim_fixture(f: &Fixture, version_key: &str) -> (PathBuf, OsString) {
    let mise_data = f.root.join("mise-data");
    let shims = mise_data.join("shims");
    fs::create_dir_all(&shims).unwrap();
    let count = f.root.join("launches.txt");
    let oxlint = shims.join("oxlint");
    fs::write(
        &oxlint,
        format!("#!/bin/sh\n{}", mise_shim_script(&count, version_key)),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&oxlint, fs::Permissions::from_mode(0o755)).unwrap();
    }
    unsafe {
        std::env::set_var("MISE_DATA_DIR", &mise_data);
    }
    let path = std::env::join_paths([shims].into_iter().chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    (count, path)
}

#[cfg(unix)]
fn violation_keys(v: &[checks::Violation]) -> Vec<(String, String, String)> {
    v.iter()
        .map(|x| (x.rule_id.clone(), x.path.clone(), x.condition.clone()))
        .collect()
}

/// The staged `mise.toml` is the only project config the shim may see:
/// an unstaged edit and an untracked file must not change the resolved
/// tool, and the sandbox env must bar installs and pin the config root.
#[test]
#[cfg(unix)]
fn index_snapshot_config_drives_mise_resolution() {
    let _env = env_lock();
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    // Staged pin is 9.9.9; the working tree then diverges without staging.
    f.stage("mise.toml", "[tools]\noxlint = \"9.9.9\"\n");
    fs::write(f.root.join("mise.toml"), "[tools]\noxlint = \"8.8.8\"\n").unwrap();
    fs::write(f.root.join("wt-only.txt"), "untracked").unwrap();

    let (count, path) = shim_fixture(&f, "oxlint");
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(f.rules.join("lint/js.json"), oxlint_rule("9.9.9")).unwrap();

    // Full run: the staged pin resolves; the unstaged 8.8.8 is invisible.
    let (v1, d1) = f.check_with_path(Some(path.clone()));
    assert!(d1.is_empty(), "diagnostics: {d1:?}");
    assert!(count_lines(&count) > 0, "tool should have executed");

    // Incremental run on the same index: identical tool identity and
    // violation set as the full run.
    let (v2, d2) = f.check_cached_with_path(path);
    assert!(d2.is_empty(), "diagnostics: {d2:?}");
    assert_eq!(violation_keys(&v1), violation_keys(&v2));

    unsafe {
        std::env::remove_var("MISE_DATA_DIR");
    }
}

/// An untracked `mise.toml` is not part of the index and must not be
/// adopted; removing a staged config falls back the same way. Both fail
/// closed rather than silently using whatever the working tree contains.
#[test]
#[cfg(unix)]
fn untracked_and_unstaged_mise_config_fail_closed() {
    let _env = env_lock();
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    // mise.toml exists only in the working tree — never staged.
    fs::write(f.root.join("mise.toml"), "[tools]\noxlint = \"9.9.9\"\n").unwrap();

    let (_count, path) = shim_fixture(&f, "oxlint");
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(f.rules.join("lint/js.json"), oxlint_rule("9.9.9")).unwrap();

    let (_v, d) = f.check_with_path(Some(path));
    assert!(
        d.iter().any(|x| x.message.contains("external check")),
        "untracked mise.toml must not be adopted, expected fail-closed diagnostic: {d:?}"
    );

    // Now stage it, verify resolution works, then unstage: the working
    // tree file remains but the index no longer carries the pin.
    f.stage("mise.toml", "[tools]\noxlint = \"9.9.9\"\n");
    let (_count2, path2) = shim_fixture(&f, "oxlint");
    let (_v, d) = f.check_with_path(Some(path2.clone()));
    assert!(d.is_empty(), "staged pin should resolve: {d:?}");

    f.unstage("mise.toml");
    let (_v, d) = f.check_with_path(Some(path2));
    assert!(
        d.iter().any(|x| x.message.contains("external check")),
        "unstaged config must not be adopted after removal from index: {d:?}"
    );

    unsafe {
        std::env::remove_var("MISE_DATA_DIR");
    }
}

/// A nested `mise.toml` applies only below its own directory: tool
/// resolution at the repository root must keep using the root config.
#[test]
#[cfg(unix)]
fn nested_mise_config_does_not_leak_to_root() {
    let _env = env_lock();
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    f.stage("mise.toml", "[tools]\noxlint = \"9.9.9\"\n");
    f.stage("sub/mise.toml", "[tools]\noxlint = \"7.7.7\"\n");

    let (_count, path) = shim_fixture(&f, "oxlint");
    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(f.rules.join("lint/js.json"), oxlint_rule("9.9.9")).unwrap();

    let (_v, d) = f.check_with_path(Some(path));
    assert!(
        d.is_empty(),
        "nested pin must not override the root resolution: {d:?}"
    );

    unsafe {
        std::env::remove_var("MISE_DATA_DIR");
    }
}

/// rustup proxies resolve `rust-toolchain.toml` from the process cwd —
/// the materialized index — so the staged channel drives the probe and
/// the check, while `RUSTUP_AUTO_INSTALL=0` bars toolchain downloads.
#[test]
#[cfg(unix)]
fn index_snapshot_rust_toolchain_drives_clippy() {
    let _env = env_lock();
    let f = Fixture::new();
    f.stage("src/main.rs", "fn main() {}");
    f.stage(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    f.stage(
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"nightly-test\"\n",
    );
    // Working tree diverges without staging; an untracked marker proves
    // the cwd is the index, not the repository.
    fs::write(
        f.root.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"stable\"\n",
    )
    .unwrap();
    fs::write(f.root.join("wt-only.txt"), "untracked").unwrap();

    let cargo_home = f.root.join("cargo-home");
    let rustup_home = f.root.join("rustup-home");
    let proxy_bin = cargo_home.join("bin");
    fs::create_dir_all(&proxy_bin).unwrap();
    fs::create_dir_all(rustup_home.join("toolchains")).unwrap();
    fs::write(
        rustup_home.join("settings.toml"),
        "default_toolchain = \"test-tc\"\n",
    )
    .unwrap();
    let count = f.root.join("launches.txt");
    let counter = count.display().to_string();
    let cargo = proxy_bin.join("cargo");
    fs::write(
        &cargo,
        format!(
            "#!/bin/sh\nCOUNT={counter}\nmkdir -p \"$(dirname \"$COUNT\")\"\necho x >> \"$COUNT\"\n[ \"${{RUSTUP_AUTO_INSTALL:-}}\" = \"0\" ] || {{ echo \"RUSTUP_AUTO_INSTALL not disabled\" >&2; exit 97; }}\n[ ! -e \"$PWD/wt-only.txt\" ] || {{ echo \"cwd exposes working tree\" >&2; exit 96; }}\nif [ \"$1\" = \"metadata\" ]; then printf '{{\"packages\":[{{\"name\":\"t\"}}],\"workspace_root\":\"%s\"}}\\n' \"$PWD\"; exit 0; fi\n[ -f rust-toolchain.toml ] || {{ echo \"no toolchain file in cwd\" >&2; exit 1; }}\nCH=$(sed -n 's/.*channel = \"\\([^\"]*\\)\".*/\\1/p' rust-toolchain.toml | head -1)\nif [ \"$2\" = \"--version\" ]; then echo \"cargo 1.0.0 ($CH)\"; exit 0; fi\nexit 0\n"
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
    }
    unsafe {
        std::env::set_var("CARGO_HOME", &cargo_home);
        std::env::set_var("RUSTUP_HOME", &rustup_home);
    }

    fs::create_dir_all(f.rules.join("lint")).unwrap();
    fs::write(
        f.rules.join("lint/rs.json"),
        r#"{
  "schema_version": 1, "title": "t", "summary": "s",
  "scope": {"include": ["src/**/*.rs"]},
  "checks": [{"engine": "external", "adapter": "clippy", "adapter_version": "nightly-test", "granularity": "project-global", "config": {"lints": ["clippy::all"]}}],
  "examples": {"valid": [], "invalid": []},
  "message": "{path}: violation"
}"#,
    )
    .unwrap();
    let path = std::env::join_paths([proxy_bin].into_iter().chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();

    let (_v, d) = f.check_with_path(Some(path));
    assert!(
        d.is_empty(),
        "staged rust-toolchain channel must drive clippy resolution: {d:?}"
    );
    assert!(count_lines(&count) > 0, "tool should have executed");

    unsafe {
        std::env::remove_var("CARGO_HOME");
        std::env::remove_var("RUSTUP_HOME");
    }
}

#[test]
fn snapshot_from_subdirectory_contains_the_entire_index() {
    let f = Fixture::new();
    f.stage("top.txt", "top");
    f.stage("sub/a.txt", "nested");
    let root = index::load_snapshot(&f.root).unwrap();
    let sub = index::load_snapshot(&f.root.join("sub")).unwrap();
    assert_eq!(root.root, sub.root);
    assert_eq!(root.entries, sub.entries);
    assert_eq!(sub.paths(), vec!["sub/a.txt", "top.txt"]);
}

#[test]
fn snapshot_inside_git_metadata_is_rejected() {
    let f = Fixture::new();
    assert!(index::load_snapshot(&f.root.join(".git")).is_err());
}

#[test]
fn core_worktree_is_resolved_by_git_and_foreign_root_is_rejected() {
    let f = Fixture::new();
    let other = Fixture::new();
    f.stage("a.txt", "from original index");
    other.stage("b.txt", "from foreign index");
    git(
        &f.root,
        &["config", "core.worktree", other.root.to_str().unwrap()],
    );
    let (root, git_dir) = index::repo_layout(&f.root).unwrap();
    assert_eq!(
        Path::new(&root).canonicalize().unwrap(),
        other.root.canonicalize().unwrap()
    );
    assert_eq!(
        git_dir.canonicalize().unwrap(),
        f.root.join(".git").canonicalize().unwrap()
    );
    // Subsequent blob access from the reported root would otherwise read
    // the foreign repository. Reject rather than certify the wrong index.
    assert!(index::load_snapshot(&f.root).is_err());
}

#[test]
fn core_worktree_with_matching_gitdir_is_supported() {
    let f = Fixture::new();
    f.stage("a.txt", "indexed");
    let actual = f.root.join("actual");
    fs::create_dir_all(&actual).unwrap();
    fs::write(actual.join(".git"), "gitdir: ../.git\n").unwrap();
    git(
        &f.root,
        &["config", "core.worktree", actual.to_str().unwrap()],
    );
    let (snapshot, git_dir) = index::load_snapshot_and_git_dir(&f.root).unwrap();
    assert_eq!(
        Path::new(&snapshot.root).canonicalize().unwrap(),
        actual.canonicalize().unwrap()
    );
    assert_eq!(
        git_dir.canonicalize().unwrap(),
        f.root.join(".git").canonicalize().unwrap()
    );
    assert_eq!(snapshot.paths(), vec!["a.txt"]);
}

fn child_limit_rule(config: &str, include: &str) -> String {
    format!(
        r#"{{
  "schema_version": 1, "title": "Child limit", "summary": "Reject excess direct children",
  "scope": {{"include": [{include}]}},
  "checks": [{{"engine": "builtin", "checker": "tree.child-count", "granularity": "project-global", "config": {config}}}],
  "examples": {{"valid": [], "invalid": []}},
  "message": "{{path}}: too many files", "required": true
}}"#
    )
}

#[test]
fn child_limit_counts_only_immediate_staged_files() {
    let f = Fixture::new();
    f.write_rule(
        "structure/file-limit.json",
        &child_limit_rule(
            r#"{"max_children":2,"count_files":true,"count_directories":false}"#,
            r#""**""#,
        ),
    );
    f.stage("src/a.ts", "a");
    f.stage("src/b.ts", "b");
    f.stage("src/nested/a.ts", "a");
    f.stage("src/nested/b.ts", "b");
    fs::write(f.root.join("src/untracked.ts"), "untracked").unwrap();
    assert!(f.check_cached().0.is_empty());
    f.stage("src/c.ts", "c");
    let (violations, diagnostics) = f.check_cached();
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].path, "src/");
    assert_eq!(
        violations[0].condition,
        "directory has 3 direct files; maximum is 2"
    );
    let (full, _) = f.check();
    assert_eq!(full[0].condition, violations[0].condition);
    f.unstage("src/c.ts");
    assert!(f.check_cached().0.is_empty());
}

#[test]
fn child_limit_counts_symlinks_to_dirs_as_directories() {
    let f = Fixture::new();
    f.write_rule(
        "structure/file-limit.json",
        &child_limit_rule(
            r#"{"max_children":10,"count_files":true,"count_directories":false}"#,
            r#""**""#,
        ),
    );
    // skills/ holds 11 symlink leaves; each resolves into real/a, an index dir.
    f.stage("real/a/one.ts", "one");
    f.stage("real/a/two.ts", "two");
    for i in 0..11 {
        f.stage_symlink(&format!("skills/link-{i}"), "../real/a");
    }
    let (violations, diagnostics) = f.check_cached();
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert!(
        violations.is_empty(),
        "symlinks to directories must not count as files: {violations:?}"
    );
}

#[test]
fn child_limit_keeps_file_and_untracked_symlinks_as_files() {
    let f = Fixture::new();
    f.write_rule(
        "structure/file-limit.json",
        &child_limit_rule(
            r#"{"max_children":2,"count_files":true,"count_directories":false}"#,
            r#""**""#,
        ),
    );
    f.stage("shared/readme.md", "readme");
    f.stage("real/dir/inner.ts", "inner");
    // link-file -> tracked file leaf: still a file.
    f.stage_symlink("docs/link-file", "../shared/readme.md");
    // link-missing -> absent from the index: cannot prove a directory.
    f.stage_symlink("docs/link-missing", "../nowhere");
    // link-escape -> target leaves the repository.
    f.stage_symlink("docs/link-escape", "../../outside");
    // link-chain -> link-indirect -> real/dir: resolves through one hop.
    f.stage_symlink("docs/link-indirect", "../real/dir");
    f.stage_symlink("docs/link-chain", "link-indirect");
    let (violations, diagnostics) = f.check_cached();
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].path, "docs/");
    assert_eq!(
        violations[0].condition,
        "directory has 3 direct files; maximum is 2"
    );
}

#[test]
fn child_limit_root_is_opt_in_and_rule_edits_invalidate_cache() {
    let f = Fixture::new();
    f.stage("a.txt", "a");
    f.stage("b.txt", "b");
    let path = "structure/root-limit.json";
    f.write_rule(
        path,
        &child_limit_rule(
            r#"{"max_children":1,"count_files":true,"count_directories":false}"#,
            r#""**""#,
        ),
    );
    assert!(f.check_cached().0.is_empty());
    f.write_rule(
        path,
        &child_limit_rule(
            r#"{"max_children":1,"count_files":true,"count_directories":false,"include_root":true}"#,
            r#"".""#,
        ),
    );
    let (v, d) = f.check_cached();
    assert!(d.is_empty(), "{d:?}");
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].path, "./");
    f.write_rule(
        path,
        &child_limit_rule(
            r#"{"max_children":2,"count_files":true,"count_directories":false,"include_root":true}"#,
            r#"".""#,
        ),
    );
    assert!(f.check_cached().0.is_empty());
}

#[test]
fn child_limit_move_rechecks_both_directories() {
    let f = Fixture::new();
    f.write_rule(
        "structure/file-limit.json",
        &child_limit_rule(
            r#"{"max_children":2,"count_files":true,"count_directories":false}"#,
            r#""**""#,
        ),
    );
    f.stage("src/a.ts", "a");
    f.stage("src/b.ts", "b");
    f.stage("other/c.ts", "c");
    assert!(f.check_cached().0.is_empty());
    f.rename_index("other/c.ts", "src/c.ts");
    assert_eq!(f.check_cached().0.len(), 1);
    f.rename_index("src/c.ts", "other/c.ts");
    assert!(f.check_cached().0.is_empty());
}

#[test]
fn invalid_child_limit_config_fails_loading() {
    let f = Fixture::new();
    for config in [
        r#"{}"#,
        r#"{"child_count":1,"max_children":10}"#,
        r#"{"max_children":-1}"#,
        r#"{"max_children":null}"#,
        r#"{"max_children":10,"count_files":false,"count_directories":false}"#,
    ] {
        f.write_rule(
            "structure/invalid.json",
            &child_limit_rule(config, r#""**""#),
        );
        assert!(
            loader::load_catalog(std::slice::from_ref(&f.rules)).is_err(),
            "{config}"
        );
    }
}

// ---------- Issue #63: .guard/baseline.json accepted-findings baseline ----------

/// Stage a `.guard/baseline.json` suppressing the OXLINT_STUB finding
/// (`src/a.ts`, `eslint/no-debugger`, "no debugger") under `lint/one`.
#[cfg(unix)]
fn stage_stub_baseline(f: &Fixture) {
    f.stage(
        ".guard/baseline.json",
        r#"{"version":1,"findings":[{"rule":"lint/one","path":"src/a.ts","code":"eslint/no-debugger","message":"no debugger"}]}"#,
    );
}

#[cfg(unix)]
fn oxlint_fixture() -> (Fixture, PathBuf) {
    let f = Fixture::new();
    f.stage("src/a.ts", "x");
    write_ext_rule(
        &f,
        "lint",
        "one.json",
        "oxlint",
        r#"{"rules":["eslint/no-debugger"]}"#,
    );
    let bin = stub_tool(&f, "oxlint", OXLINT_STUB);
    (f, bin)
}

#[test]
#[cfg(unix)]
fn baseline_suppresses_matching_finding() {
    let (f, bin) = oxlint_fixture();
    let (v, _) = f.check_with_path(Some(path_with(&bin)));
    assert_eq!(v.len(), 1, "{v:?}");
    stage_stub_baseline(&f);
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert!(v.is_empty(), "{v:?}");
    assert!(d.is_empty(), "{d:?}");
}

#[test]
#[cfg(unix)]
fn baseline_does_not_suppress_different_finding() {
    let (f, bin) = oxlint_fixture();
    // Same path and code but a different message: not the accepted finding.
    f.stage(
        ".guard/baseline.json",
        r#"{"version":1,"findings":[{"rule":"lint/one","path":"src/a.ts","code":"eslint/no-debugger","message":"something else"}]}"#,
    );
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(d.is_empty(), "{d:?}");
}

#[test]
#[cfg(unix)]
fn baseline_is_per_rule() {
    let (f, bin) = oxlint_fixture();
    // A second rule with identical adapter+config shares the batch; the
    // baseline only names lint/one, so lint/two still violates.
    write_ext_rule(
        &f,
        "lint",
        "two.json",
        "oxlint",
        r#"{"rules":["eslint/no-debugger"]}"#,
    );
    stage_stub_baseline(&f);
    let (v, d) = f.check_with_path(Some(path_with(&bin)));
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].rule_id, "lint/two");
    assert!(d.is_empty(), "{d:?}");
}

#[test]
#[cfg(unix)]
fn malformed_baseline_fails_closed() {
    let (f, bin) = oxlint_fixture();
    f.stage(".guard/baseline.json", "{not json");
    let (v, d, _) = f.run_inner(Some(path_with(&bin)), false, None);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(
        d.iter()
            .any(|x| x.rule_id == "guard/baseline" && x.required),
        "{d:?}"
    );
}

#[test]
#[cfg(unix)]
fn baseline_candidates_include_suppressed_findings() {
    let (f, bin) = oxlint_fixture();
    stage_stub_baseline(&f);
    let (_, _, candidates) = f.run_inner(Some(path_with(&bin)), false, None);
    assert!(
        candidates.iter().any(|e| e.rule == "lint/one"
            && e.path.as_deref() == Some("src/a.ts")
            && e.code == "eslint/no-debugger"
            && e.message == "no debugger"),
        "{candidates:?}"
    );
}

#[test]
#[cfg(unix)]
fn shrinking_baseline_resurfaces_findings_through_cache() {
    let (f, bin) = oxlint_fixture();
    stage_stub_baseline(&f);
    let path = path_with(&bin);
    let (v, d) = f.check_cached_with_path(path.clone());
    assert!(v.is_empty(), "{v:?}");
    assert!(d.is_empty(), "{d:?}");
    // Remove the baseline entry: the still-present finding must violate
    // again, proving the baseline file invalidated the conformance cache.
    f.stage(".guard/baseline.json", r#"{"version":1,"findings":[]}"#);
    let (v, d) = f.check_cached_with_path(path);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(d.is_empty(), "{d:?}");
}
