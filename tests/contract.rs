//! Contract tests for the rule loader and built-in checkers (issue #9).
//!
//! Each test builds a real temporary Git repository, stages files into the
//! index, writes rule files, and asserts on loader diagnostics and violations.

use guard::checks;
use guard::index;
use guard::rule::loader;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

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

    fn write_rule(&self, name: &str, json: &str) {
        let p = self.rules.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, json).unwrap();
    }

    fn check(&self) -> (Vec<checks::Violation>, Vec<checks::CheckDiagnostic>) {
        let catalog = loader::load_catalog(std::slice::from_ref(&self.rules))
            .unwrap_or_else(|e| panic!("catalog load failed: {e}"));
        let snapshot = index::load_snapshot(&self.root).unwrap();
        checks::run_catalog(&catalog.rules, &snapshot)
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
    fs::write(
        f.rules.join("naming/abbreviation.json"),
        token_rule(r#"{"configuration":"config"}"#),
    )
    .unwrap();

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
    fs::write(
        f.rules.join("naming/abbreviation.json"),
        token_rule(r#"{"configuration":"config"}"#),
    )
    .unwrap();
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
    assert!(err.to_string().contains("bad/unknown.json"));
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

#[test]
fn untracked_and_unstaged_files_are_not_inspected() {
    let f = Fixture::new();
    // violating path exists on disk but was never added to the index
    let p = f.root.join("src/configuration.ts");
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, "x").unwrap();
    fs::create_dir_all(f.rules.join("naming")).unwrap();
    fs::write(
        f.rules.join("naming/abbreviation.json"),
        token_rule(r#"{"configuration":"config"}"#),
    )
    .unwrap();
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
    fs::write(
        f.rules.join("naming/abbreviation.json"),
        token_rule(r#"{"configuration":"config"}"#),
    )
    .unwrap();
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
