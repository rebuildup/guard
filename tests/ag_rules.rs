//! AG-* rule fixture tests (issue #117).
//!
//! Each test builds a real temporary Git repository, stages the fixture
//! files into the index, and runs the AG audit (`guard::checks::ag`) the
//! same way `guard check` does. The three `ci.yml` shapes from the issue —
//! full-inline, `base_ref` branching, and common-router delegation — are
//! covered for AG-CI-001, and every rule has Pass / Fail / valid-waiver /
//! expired-waiver cases where the waiver contract allows them.

use guard::checks::ag::{self, AgRuleId, AuditInput, waiver::IsoDate};
use guard::index;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Fixed "today": after 2026-12-17 (expired fixture) and before 2027-03-31
/// (valid fixture).
fn today() -> IsoDate {
    IsoDate::parse("2026-12-18").unwrap()
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("guard-ag-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        git(&root, &["init", "-q"]);
        git(&root, &["config", "user.email", "test@example.com"]);
        git(&root, &["config", "user.name", "test"]);
        // Same isolation for commit signing: inheritable `commit.gpgsign`
        // would fail fixture commits on machines without a usable signing
        // key, even before the audit runs.
        git(&root, &["config", "commit.gpgsign", "false"]);
        // Isolate the fixture from the developer machine's git environment:
        // a globally installed guard pre-commit hook would audit (and could
        // block) fixture commits.
        let hooks = root.join(".test-hooks");
        fs::create_dir_all(&hooks).unwrap();
        git(&root, &["config", "core.hooksPath", ".test-hooks"]);
        Self { root }
    }

    fn stage(&self, path: &str, content: &str) {
        let p = self.root.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        git(&self.root, &["add", "--", path]);
    }

    /// Stage raw (possibly non-UTF-8) content for a path without touching
    /// the worktree readback: the blob is written to a temp file and
    /// `git add --pathspec-from-file` stages it.
    fn stage_bytes(&self, path: &str, content: &[u8]) {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let blob = std::env::temp_dir().join(format!("guard-bytes-{}-{id}", std::process::id()));
        fs::write(&blob, content).unwrap();
        let blob_arg = blob.to_string_lossy().into_owned();
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(["hash-object", "-w", "--", blob_arg.as_str()])
            .output()
            .unwrap();
        assert!(out.status.success(), "hash-object failed");
        let _ = fs::remove_file(&blob);
        let oid = String::from_utf8(out.stdout).unwrap().trim().to_string();
        git(
            &self.root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{oid},{path}"),
            ],
        );
    }

    /// Stage a symlink entry without touching the worktree: the blob payload
    /// is the link target text, exactly what `git add` stores for mode
    /// 120000.
    fn stage_symlink(&self, path: &str, target: &str) {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let blob =
            std::env::temp_dir().join(format!("guard-link-blob-{}-{id}", std::process::id()));
        fs::write(&blob, target).unwrap();
        let blob_arg = blob.to_string_lossy().into_owned();
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.root)
            .args(["hash-object", "-w", "--", blob_arg.as_str()])
            .output()
            .unwrap();
        assert!(out.status.success(), "hash-object failed");
        let _ = fs::remove_file(&blob);
        let oid = String::from_utf8(out.stdout).unwrap().trim().to_string();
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

    fn snapshot(&self) -> index::IndexSnapshot {
        index::load_snapshot(&self.root).unwrap()
    }

    /// Run the AG audit over the staged index with an optional diff base.
    fn audit(&self, base: Option<&str>) -> ag::AuditOutcome {
        self.audit_with(base, true)
    }

    /// Run the AG audit with a caller-controlled strictness for the diff
    /// base (explicit `--base` is strict; `GITHUB_BASE_REF` is not).
    fn audit_with(&self, base: Option<&str>, base_strict: bool) -> ag::AuditOutcome {
        let snapshot = self.snapshot();
        let input = AuditInput {
            snapshot: &snapshot,
            base,
            base_strict,
            today: today(),
        };
        ag::run_audit(&input)
    }

    /// Audit outcome for a single rule ID.
    fn violations_for(&self, base: Option<&str>, rule: AgRuleId) -> Vec<String> {
        let out = self.audit(base);
        out.violations
            .iter()
            .filter(|v| v.rule_id == rule)
            .map(|v| v.message.clone())
            .collect()
    }

    /// Full structured violations for a single rule ID.
    fn violations_of(&self, rule: AgRuleId) -> Vec<ag::AgViolation> {
        let out = self.audit(None);
        out.violations
            .into_iter()
            .filter(|v| v.rule_id == rule)
            .collect()
    }

    /// Staged blob id for `path` in the index (`git ls-files --stage`).
    fn staged_oid(&self, path: &str) -> String {
        let out = Command::new("git")
            .args(["ls-files", "--stage", "--", path])
            .current_dir(&self.root)
            .output()
            .unwrap();
        assert!(out.status.success());
        let line = String::from_utf8_lossy(&out.stdout);
        line.split_whitespace()
            .nth(1)
            .unwrap_or_else(|| panic!("no staged oid for {path}: {line}"))
            .to_string()
    }

    /// Commit everything staged so far (for `base..HEAD` diff fixtures).
    /// `--allow-empty` so a bare "base" commit works in fixtures that only
    /// stage files later.
    fn commit_all(&self, message: &str) {
        git(&self.root, &["add", "-A"]);
        git(
            &self.root,
            &["commit", "-q", "--allow-empty", "-m", message],
        );
    }

    /// Current HEAD commit SHA (for use as a diff base).
    fn head_sha(&self) -> String {
        let out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&self.root)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn git(root: &Path, args: &[&str]) {
    assert!(
        Command::new("git")
            .args(args)
            .current_dir(root)
            .status()
            .unwrap()
            .success(),
        "git {args:?} failed"
    );
}

// ---- ci.yml fixture shapes (issue #117 acceptance criteria) ----

/// Full-inline: the PR workflow hand-writes the whole validation and runs
/// the integration lane unconditionally.
const FULL_INLINE_CI: &str = "\
name: validate
on:
  pull_request:
jobs:
  rust:
    runs-on: ubuntu-latest
    steps:
      - run: mise run validate:integration
";

/// base_ref branching: the ticket-branch PR runs the fast/changed lane.
const BASE_REF_CI: &str = "\
name: validate
on:
  pull_request:
concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  lane:
    runs-on: ubuntu-latest
    steps:
      - run: |
          if [ \"${{ github.event.pull_request.base.ref }}\" = \"main\" ]; then
            mise run validate:integration
          else
            mise run validate:fast --changed
          fi
";

/// Common-router delegation: routing lives in the shared reusable workflow.
const ROUTER_CI: &str = "\
name: validate
on:
  pull_request:
concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  router:
    uses: ./.github/workflows/ci-router.yml
";

fn profile(lanes: &str, waivers: &str) -> String {
    let mut s = String::from("schema_version: 1\n");
    if !lanes.is_empty() {
        s.push_str("lanes:\n");
        s.push_str(lanes);
    }
    if !waivers.is_empty() {
        s.push_str("waivers:\n");
        s.push_str(waivers);
    }
    s
}

const LANES_OK: &str =
    "  fast: \"mise run validate:fast\"\n  integration: \"mise run validate:integration\"\n";
const MISE_TOML: &str = "[tools]\nrust = \"1.100.1\"\n\n[tasks.\"validate:fast\"]\nrun = \"cargo test\"\n\n[tasks.\"validate:integration\"]\nrun = \"cargo test --all-targets\"\n";

/// A root `.gitignore` that satisfies AG-TMP-001 (FR-3) and AG-SEC-001
/// (`.env` ignore contract).
const GITIGNORE_OK: &str = ".tmp/\ntarget/\n.env\n";

const VALID_WAIVER_CI001: &str = "  - rule_id: \"AG-CI-001\"\n    reason: single crate with full suite under 15s\n    issue: \"rebuildup/guard#117\"\n    expires: \"2027-03-31\"\n";
const EXPIRED_WAIVER_CI001: &str = "  - rule_id: \"AG-CI-001\"\n    reason: single crate with full suite under 15s\n    issue: \"rebuildup/guard#117\"\n    expires: \"2026-12-17\"\n";
const VALID_WAIVER_CI003: &str = "  - rule_id: \"AG-CI-003\"\n    reason: single short-lived validation job\n    issue: \"rebuildup/guard#117\"\n    expires: \"2027-03-31\"\n";
const EXPIRED_WAIVER_CI003: &str = "  - rule_id: \"AG-CI-003\"\n    reason: single short-lived validation job\n    issue: \"rebuildup/guard#117\"\n    expires: \"2026-12-17\"\n";

// ---- AG-CI-001 ----

#[test]
fn ci001_full_inline_integration_run_fails() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    let v = f.violations_for(None, AgRuleId::AgCi001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("integration/E2E"));
}

#[test]
fn ci001_base_ref_branching_passes() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", BASE_REF_CI);
    assert!(f.violations_for(None, AgRuleId::AgCi001).is_empty());
}

#[test]
fn ci001_common_router_delegation_passes() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", ROUTER_CI);
    f.stage(".github/workflows/ci-router.yml", "name: router\non: [workflow_call]\njobs:\n  fast: {runs-on: ubuntu-latest, steps: [{run: mise run validate:fast}]}\n");
    assert!(f.violations_for(None, AgRuleId::AgCi001).is_empty());
}

#[test]
fn ci001_pull_request_paths_filter_counts_as_diff_scope() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: validate\non:\n  pull_request:\n    paths:\n      - \"src/**\"\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - run: mise run validate:integration\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgCi001).is_empty());
}

#[test]
fn ci001_push_only_workflow_is_not_targeted() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/release.yml",
        "name: release\non:\n  push:\n    branches: [main]\njobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n      - run: mise run validate:release\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgCi001).is_empty());
}

#[test]
fn ci001_valid_waiver_suppresses() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, VALID_WAIVER_CI001),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgCi001),
        "{:?}",
        out.violations
    );
}

#[test]
fn ci001_expired_waiver_does_not_suppress_and_violates() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, EXPIRED_WAIVER_CI001),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgCi001)
    );
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001)
    );
}

// ---- AG-CI-003 ----

const CONCURRENCY_OK: &str = "\
name: validate
on:
  pull_request:
concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  rust:
    runs-on: ubuntu-latest
    steps:
      - run: mise run validate:fast
";

#[test]
fn ci003_missing_concurrency_fails() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    let v = f.violations_for(None, AgRuleId::AgCi003);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("cancel-in-progress"));
}

#[test]
fn ci003_declared_concurrency_passes() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", CONCURRENCY_OK);
    assert!(f.violations_for(None, AgRuleId::AgCi003).is_empty());
}

#[test]
fn ci003_cancel_in_progress_false_fails() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        &CONCURRENCY_OK.replace("cancel-in-progress: true", "cancel-in-progress: false"),
    );
    assert_eq!(f.violations_for(None, AgRuleId::AgCi003).len(), 1);
}

#[test]
fn ci003_valid_waiver_suppresses_and_expired_does_not() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, VALID_WAIVER_CI003),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgCi003)
    );

    let f2 = Fixture::new();
    f2.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    f2.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, EXPIRED_WAIVER_CI003),
    );
    f2.stage("mise.toml", MISE_TOML);
    let out2 = f2.audit(None);
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgCi003)
    );
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001)
    );
}

// ---- AG-CI-002 ----

#[test]
fn ci002_missing_lanes_fail() {
    let f = Fixture::new();
    f.stage(
        "quality-profile.yaml",
        "schema_version: 1\nlanes:\n  docs: \"mise run validate:docs\"\n",
    );
    f.stage("mise.toml", MISE_TOML);
    let v = f.violations_for(None, AgRuleId::AgCi002);
    // `fast`/`integration` are missing, and the declared `docs` lane's
    // referenced task is not in `mise.toml` (extra lanes are validated too).
    assert_eq!(v.len(), 3, "{v:?}");
    assert!(v.iter().any(|m| m.contains("`fast`")));
    assert!(v.iter().any(|m| m.contains("`integration`")));
    assert!(v.iter().any(|m| m.contains("validate:docs")));
}

#[test]
fn ci002_extra_lane_commands_are_validated() {
    let f = Fixture::new();
    f.stage(
        "quality-profile.yaml",
        "schema_version: 1\nlanes:\n  fast: \"mise run validate:fast\"\n  integration: \"mise run validate:integration\"\n  release: \"mise run missing\"\n",
    );
    f.stage("mise.toml", MISE_TOML);
    let v = f.violations_for(None, AgRuleId::AgCi002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("missing"), "{v:?}");
}

#[test]
fn ci002_mise_tasks_short_form_is_recognized() {
    let f = Fixture::new();
    f.stage(
        "quality-profile.yaml",
        "schema_version: 1\nlanes:\n  fast: \"mise run fast\"\n  integration: \"mise run validate:integration\"\n",
    );
    f.stage(
        "mise.toml",
        "[tasks]\nfast = \"cargo test\"\n\"validate:integration\" = \"cargo test --all-targets\"\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgCi002).is_empty());
}

#[test]
fn ci002_bare_root_mise_keys_are_not_tasks() {
    let f = Fixture::new();
    f.stage(
        "quality-profile.yaml",
        "schema_version: 1\nlanes:\n  fast: \"mise run min_version\"\n  integration: \"mise run validate:integration\"\n",
    );
    f.stage(
        "mise.toml",
        "min_version = \"2.1.0\"\n\n[tasks.\"validate:integration\"]\nrun = \"cargo test\"\n",
    );
    let v = f.violations_for(None, AgRuleId::AgCi002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("min_version"), "{v:?}");
}

#[test]
fn ci002_missing_lanes_mapping_fails() {
    let f = Fixture::new();
    f.stage(
        "quality-profile.yaml",
        "schema_version: 1\nstack:\n  language: Rust\n",
    );
    let v = f.violations_for(None, AgRuleId::AgCi002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("no `lanes` mapping"));
}

#[test]
fn ci002_declared_lanes_with_existing_tasks_pass() {
    let f = Fixture::new();
    f.stage("quality-profile.yaml", &profile(LANES_OK, ""));
    f.stage("mise.toml", MISE_TOML);
    assert!(f.violations_for(None, AgRuleId::AgCi002).is_empty());
}

#[test]
fn ci002_missing_mise_task_fails() {
    let f = Fixture::new();
    f.stage("quality-profile.yaml", &profile(LANES_OK, ""));
    f.stage(
        "mise.toml",
        "[tasks.\"validate:fast\"]\nrun = \"cargo test\"\n",
    );
    let v = f.violations_for(None, AgRuleId::AgCi002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("validate:integration"));
}

#[test]
fn ci002_missing_mise_toml_fails() {
    let f = Fixture::new();
    f.stage("quality-profile.yaml", &profile(LANES_OK, ""));
    let v = f.violations_for(None, AgRuleId::AgCi002);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().all(|m| m.contains("mise.toml is not tracked")));
}

#[test]
fn ci002_package_json_script_resolution() {
    let f = Fixture::new();
    f.stage(
        "quality-profile.yaml",
        &profile(
            "  fast: \"bun run validate:fast\"\n  integration: \"mise run validate:integration\"\n",
            "",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    f.stage(
        "package.json",
        "{\"scripts\": {\"validate:fast\": \"oxlint\"}}",
    );
    assert!(f.violations_for(None, AgRuleId::AgCi002).is_empty());

    let f2 = Fixture::new();
    f2.stage(
        "quality-profile.yaml",
        &profile(
            "  fast: \"bun run validate:fast\"\n  integration: \"mise run validate:integration\"\n",
            "",
        ),
    );
    f2.stage("mise.toml", MISE_TOML);
    f2.stage("package.json", "{\"scripts\": {}}");
    let v = f2.violations_for(None, AgRuleId::AgCi002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("validate:fast"));
}

#[test]
fn ci002_untracked_script_path_fails() {
    let f = Fixture::new();
    f.stage(
        "quality-profile.yaml",
        &profile(
            "  fast: \"bash scripts/check.sh\"\n  integration: \"mise run validate:integration\"\n",
            "",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let v = f.violations_for(None, AgRuleId::AgCi002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("scripts/check.sh"));
}

#[test]
fn ci002_waiver_is_not_allowed() {
    let f = Fixture::new();
    f.stage("quality-profile.yaml", &profile("  integration: \"mise run validate:integration\"\n", "  - rule_id: \"AG-CI-002\"\n    reason: legacy\n    issue: \"rebuildup/guard#1\"\n    expires: \"2027-01-01\"\n"));
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgCi002 && v.message.contains("`fast`"))
    );
    // The waiver declaration itself is a violation: AG-CI-002 is not
    // waiver-eligible.
    assert!(out.violations.iter().any(
        |v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("does not allow waivers")
    ));
}

#[test]
fn ci002_unparseable_profile_fails_closed() {
    let f = Fixture::new();
    f.stage("quality-profile.yaml", "lanes: [unclosed\n");
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgCi002)
    );
}

#[test]
fn ci002_untracked_profile_is_reported_not_run() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    let out = f.audit(None);
    assert!(out.violations.is_empty(), "{:?}", out.violations);
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.rule_id == "AG-CI-002" && !d.required)
    );
}

// ---- AG-WAIVER-001 (declaration-level, beyond the unit tests) ----

#[test]
fn waiver001_missing_fields_fail_with_line_numbers() {
    let f = Fixture::new();
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, "  - reason: no rule id\n"),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    let v: Vec<_> = out
        .violations
        .iter()
        .filter(|v| v.rule_id == AgRuleId::AgWaiver001)
        .collect();
    assert_eq!(v.len(), 3, "{v:?}"); // rule_id / issue / expires
    assert_eq!(v[0].line, Some(6));
}

// ---- AG-GATE-001 (integration through the audit entry point) ----

#[test]
fn gate001_unresolvable_base_fails_closed() {
    let f = Fixture::new();
    let out = f.audit(Some("no-such-ref"));
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.rule_id == "AG-GATE-001" && d.required)
    );
}

#[test]
fn gate001_env_base_that_is_not_fetched_reports_not_run() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    let out = f.audit_with(Some("no-such-ref"), false);
    assert!(out.violations.is_empty());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.rule_id == "AG-GATE-001" && !d.required)
    );
}

#[test]
fn gate001_without_base_reports_not_run_as_warning() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    let out = f.audit(None);
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.rule_id == "AG-GATE-001" && !d.required)
    );
    assert!(out.violations.is_empty());
}

// ---- structured output through the real binary ----

#[test]
fn binary_check_reports_violation_with_rule_id_and_nonzero_exit() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--rules", "nonexistent-rules-dir"])
        .current_dir(&f.root)
        .env_remove("GUARD_CONFIG_DIR")
        .output()
        .unwrap();
    // Explicit --rules pointing at a missing directory fails the catalog
    // load; use the default config resolution instead.
    let _ = out;

    // Seed an empty config dir so no external rule roots interfere.
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-CI-001"
            && v["severity"] == "error"
            && v["file"] == ".github/workflows/ci.yml"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("verification-stage-placement")),
        "{parsed}"
    );
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-CI-003"),
        "{parsed}"
    );
}

// ---- AG-PY-001 (issue #118) ----

impl Fixture {
    fn commit(&self, message: &str) {
        git(&self.root, &["add", "-A"]);
        git(&self.root, &["commit", "-q", "--no-verify", "-m", message]);
    }
}

const ACCEPTED_ADR: &str = "# ADR-9001: allow scripts/bootstrap.py\n\nStatus: Accepted\n";
const DRAFT_ADR: &str = "# ADR-9002: allow scripts/bootstrap.py\n\nStatus: Draft\n";

fn exception_manifest(paths: &str, adr: &str) -> String {
    format!(
        "{{\"exceptions\":[{{\"paths\":[{paths}],\"adr\":\"{adr}\",\"reason\":\"OS bootstrap \
         before Bun is available\",\"alternatives\":\"shell rewrite considered, rejected: \
         parsing requirements\",\"sunsetCondition\":\"when Bun ships in the base image\"}}]}}"
    )
}

#[test]
fn py001_new_py_file_fails() {
    let f = Fixture::new();
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("ADR-0001"), "{v:?}");
}

#[test]
fn py001_new_pyw_and_pyi_fail() {
    let f = Fixture::new();
    f.stage("scripts/gui.pyw", "import tkinter\n");
    f.stage("types/stubs.pyi", "def f() -> None: ...\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert_eq!(v.len(), 2, "{v:?}");
}

#[test]
fn py001_new_shebang_script_fails() {
    let f = Fixture::new();
    f.stage("tool", "#!/usr/bin/env -S python3 -tt\nprint('x')\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("shebang"), "{v:?}");
}

#[test]
fn py001_non_python_to_python_rename_fails() {
    let f = Fixture::new();
    f.stage("notes.txt", "rename me\n");
    f.commit("base");
    git(&f.root, &["mv", "notes.txt", "notes.py"]);
    let v = f.violations_for(Some("HEAD"), AgRuleId::AgPy001);
    assert_eq!(v.len(), 1, "{v:?}");
}

#[test]
fn py001_modified_existing_python_passes() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage("existing.py", "print('old')\n");
    f.commit("base");
    f.stage("existing.py", "print('new')\n");
    let out = f.audit(Some("HEAD"));
    assert!(out.violations.is_empty(), "{:?}", out.violations);
}

#[test]
fn py001_python_to_python_rename_passes() {
    let f = Fixture::new();
    f.stage("old.py", "print('x')\n");
    f.commit("base");
    git(&f.root, &["mv", "old.py", "new.py"]);
    let out = f.audit(Some("HEAD"));
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgPy001),
        "{:?}",
        out.violations
    );
}

#[test]
fn py001_markdown_named_python_passes() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage("docs/python-policy.md", "Python scripts are prohibited.\n");
    let out = f.audit(None);
    assert!(out.violations.is_empty(), "{:?}", out.violations);
}

#[test]
fn py001_committed_new_python_on_base_diff_fails() {
    let f = Fixture::new();
    f.stage("README.md", "base\n");
    f.commit("base");
    f.stage("scripts/tool.py", "print('x')\n");
    f.commit("introduce");
    let v = f.violations_for(Some("HEAD~1"), AgRuleId::AgPy001);
    assert_eq!(v.len(), 1, "{v:?}");
}

#[test]
fn py001_file_only_on_base_side_is_not_flagged() {
    let f = Fixture::new();
    // `main` adds the Python file; the audited branch only edits a
    // Markdown file. With merge-base (three-dot) semantics the base-side
    // file is not a new introduction.
    f.stage("README.md", "base\n");
    f.stage("on-base.py", "print('x')\n");
    f.commit("base");
    f.stage("docs/note.md", "note\n");
    f.commit("branch change");
    let out = f.audit(Some("main"));
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgPy001),
        "{:?}",
        out.violations
    );
}

#[test]
fn py001_non_ascii_path_is_handled() {
    let f = Fixture::new();
    f.stage("スクリプト/起動.py", "print('起動')\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(
        f.audit(None)
            .violations
            .iter()
            .find(|v| v.rule_id == AgRuleId::AgPy001)
            .map(|v| v.file.as_str()),
        Some("スクリプト/起動.py")
    );
}

#[test]
fn py001_valid_exception_manifest_and_accepted_adr_pass() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage("docs/adr/ADR-9001.md", ACCEPTED_ADR);
    f.stage(
        ".config/python-exceptions.json",
        &exception_manifest("\"scripts/bootstrap.py\"", "docs/adr/ADR-9001.md"),
    );
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    let out = f.audit(None);
    assert!(out.violations.is_empty(), "{:?}", out.violations);
}

#[test]
fn py001_exception_covers_only_declared_paths() {
    let f = Fixture::new();
    f.stage("docs/adr/ADR-9001.md", ACCEPTED_ADR);
    f.stage(
        ".config/python-exceptions.json",
        &exception_manifest("\"scripts/bootstrap.py\"", "docs/adr/ADR-9001.md"),
    );
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    f.stage("scripts/other.py", "print('other')\n");
    let out = f.audit(None);
    let py: Vec<_> = out
        .violations
        .iter()
        .filter(|v| v.rule_id == AgRuleId::AgPy001)
        .collect();
    assert_eq!(py.len(), 1, "{:?}", out.violations);
    assert_eq!(py[0].file, "scripts/other.py");
}

#[test]
fn py001_draft_adr_fails() {
    let f = Fixture::new();
    f.stage("docs/adr/ADR-9002.md", DRAFT_ADR);
    f.stage(
        ".config/python-exceptions.json",
        &exception_manifest("\"scripts/bootstrap.py\"", "docs/adr/ADR-9002.md"),
    );
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert!(!v.is_empty(), "{v:?}");
    assert!(v.iter().any(|m| m.contains("Accepted")), "{v:?}");
}

#[test]
fn py001_traversal_in_exception_path_fails() {
    let f = Fixture::new();
    f.stage("docs/adr/ADR-9001.md", ACCEPTED_ADR);
    f.stage(
        ".config/python-exceptions.json",
        &exception_manifest("\"../scripts/bootstrap.py\"", "docs/adr/ADR-9001.md"),
    );
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert_eq!(v.len(), 2, "{v:?}"); // invalid entry + unsuppressed file
}

#[test]
fn py001_missing_manifest_field_fails() {
    let f = Fixture::new();
    f.stage("docs/adr/ADR-9001.md", ACCEPTED_ADR);
    f.stage(
        ".config/python-exceptions.json",
        r#"{"exceptions":[{"paths":["scripts/bootstrap.py"],"adr":"docs/adr/ADR-9001.md","reason":"r","alternatives":"a"}]}"#,
    );
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert!(!v.is_empty(), "{v:?}");
    assert!(v.iter().any(|m| m.contains("sunsetCondition")), "{v:?}");
}

#[test]
fn py001_malformed_manifest_fails_closed() {
    let f = Fixture::new();
    f.stage(".config/python-exceptions.json", "{not json");
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert!(v.iter().any(|m| m.contains("malformed")), "{v:?}");
}

#[test]
fn py001_missing_adr_file_fails() {
    let f = Fixture::new();
    f.stage(
        ".config/python-exceptions.json",
        &exception_manifest("\"scripts/bootstrap.py\"", "docs/adr/ADR-9999.md"),
    );
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert!(v.iter().any(|m| m.contains("not found")), "{v:?}");
}

#[test]
fn py001_adr_outside_adr_directory_fails() {
    let f = Fixture::new();
    f.stage("docs/NOT-AN-ADR.md", ACCEPTED_ADR);
    f.stage(
        ".config/python-exceptions.json",
        &exception_manifest("\"scripts/bootstrap.py\"", "docs/NOT-AN-ADR.md"),
    );
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    let v = f.violations_for(None, AgRuleId::AgPy001);
    assert!(
        v.iter()
            .any(|m| m.contains("sunsetCondition") || m.contains("valid repo-relative")),
        "{v:?}"
    );
}

#[test]
fn py001_waiver_is_not_allowed() {
    let f = Fixture::new();
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-PY-001\"\n    reason: legacy\n    issue: \"rebuildup/guard#118\"\n    expires: \"2027-01-01\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    // The Python violation is not suppressed.
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgPy001),
        "{:?}",
        out.violations
    );
    // Declaring the waiver is itself a violation.
    assert!(out.violations.iter().any(
        |v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("does not allow waivers")
    ));
}

#[test]
fn py001_binary_reports_structured_violation_and_nonzero_exit() {
    let f = Fixture::new();
    f.stage("scripts/bootstrap.py", "print('boot')\n");
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-PY-001"
            && v["severity"] == "error"
            && v["file"] == "scripts/bootstrap.py"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("python-guard")),
        "{parsed}"
    );
}

// ---- AG-MEDIA-001 (issue #119) ----

/// `.webp` / `.svg` / `.avif` / `.mp4` / `.webm` are durable formats and
/// never violate, whatever the exception config.
#[test]
fn media001_default_durable_formats_pass() {
    let f = Fixture::new();
    for name in [
        "docs/img.webp",
        "assets/icon.svg",
        "demo.avif",
        "ui.mp4",
        "ui.webm",
    ] {
        f.stage(name, "stub media bytes");
    }
    f.stage(".gitignore", GITIGNORE_OK);
    assert!(f.violations_for(None, AgRuleId::AgMedia001).is_empty());
}

#[test]
fn media001_unregistered_png_and_gif_fail() {
    let f = Fixture::new();
    f.stage("docs/shot.png", "stub");
    f.stage("assets/anim.gif", "stub");
    let v = f.violations_for(None, AgRuleId::AgMedia001);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(
        v.iter()
            .all(|m| m.contains(".config/media-exceptions.json"))
    );
}

#[test]
fn media001_bmp_and_tiff_and_case_insensitive_extensions_fail() {
    let f = Fixture::new();
    f.stage("a.bmp", "stub");
    f.stage("b.tiff", "stub");
    f.stage("c.tif", "stub");
    f.stage("d.PNG", "stub");
    let v = f.violations_for(None, AgRuleId::AgMedia001);
    assert_eq!(v.len(), 4, "{v:?}");
}

#[test]
fn media001_registered_png_passes_via_prefix_and_path() {
    let config = "\
{\n  \"exceptions\": [\n    {\"prefix\": \"tests/fixtures/golden/\", \"reason\": \"Lossless pixel-exact golden test fixtures require PNG\"},\n    {\"path\": \"docs/logo.png\", \"reason\": \"Tracked logo kept bit-exact for print\"}\n  ]\n}\n";
    let f = Fixture::new();
    f.stage("tests/fixtures/golden/base.png", "stub");
    f.stage("docs/logo.png", "stub");
    f.stage(".config/media-exceptions.json", config);
    f.stage(".gitignore", GITIGNORE_OK);
    assert!(f.violations_for(None, AgRuleId::AgMedia001).is_empty());

    // An unregistered file outside the exception paths still fails.
    f.stage("docs/other.png", "stub");
    let out = f.audit(None);
    let media: Vec<_> = out
        .violations
        .iter()
        .filter(|v| v.rule_id == AgRuleId::AgMedia001)
        .collect();
    assert_eq!(media.len(), 1, "{media:?}");
    assert_eq!(media[0].file, "docs/other.png");
}

#[test]
fn media001_malformed_exception_config_fails_closed() {
    // Entries without a reason or without path/prefix grant nothing, and
    // the malformed file is reported as a required diagnostic.
    let config = "{\n  \"exceptions\": [\n    {\"prefix\": \"docs/\"}\n  ]\n}\n";
    let f = Fixture::new();
    f.stage("docs/logo.png", "stub");
    f.stage(".config/media-exceptions.json", config);
    f.stage(".gitignore", GITIGNORE_OK);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgMedia001)
    );
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.rule_id == "AG-MEDIA-001" && d.required && d.message.contains("reason"))
    );

    // Non-JSON content fails closed the same way.
    let f2 = Fixture::new();
    f2.stage("docs/logo.png", "stub");
    f2.stage(".config/media-exceptions.json", "not json");
    f2.stage(".gitignore", GITIGNORE_OK);
    let out2 = f2.audit(None);
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgMedia001)
    );
    assert!(
        out2.diagnostics
            .iter()
            .any(|d| d.rule_id == "AG-MEDIA-001" && d.required)
    );
}

#[test]
fn media001_waiver_is_not_allowed() {
    let f = Fixture::new();
    f.stage("docs/shot.png", "stub");
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-MEDIA-001\"\n    reason: legacy screenshots\n    issue: \"rebuildup/guard#119\"\n    expires: \"2027-01-01\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    // The AG-MEDIA-001 violation itself is never suppressed.
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgMedia001)
    );
    // Declaring the waiver is an AG-WAIVER-001 violation.
    assert!(out.violations.iter().any(
        |v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("does not allow waivers")
    ));
}

// ---- AG-TMP-001 (issue #119) ----

#[test]
fn tmp001_committed_tmp_files_fail() {
    let f = Fixture::new();
    f.stage(".tmp/runs/attempt-1/out.log", "stub");
    f.stage(".gitignore", GITIGNORE_OK);
    let v = f.violations_for(None, AgRuleId::AgTmp001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains(".tmp/"));
}

#[test]
fn tmp001_adhoc_root_temp_dirs_fail() {
    let f = Fixture::new();
    for dir in [
        "evidence",
        "verification",
        "logs",
        "smoke",
        "eval",
        "captures",
    ] {
        f.stage(&format!("{dir}/artifact.json"), "stub");
    }
    f.stage(".gitignore", GITIGNORE_OK);
    let v = f.violations_for(None, AgRuleId::AgTmp001);
    assert_eq!(v.len(), 6, "{v:?}");
    // Durable promotion into a canonical location is fine.
    f.stage("docs/research/evidence.json", "stub");
    f.stage("tests/evidence_fixture.json", "stub");
    let out = f.audit(None);
    assert_eq!(
        out.violations
            .iter()
            .filter(|v| v.rule_id == AgRuleId::AgTmp001)
            .count(),
        6
    );
}

#[test]
fn tmp001_dated_plan_sprint_memos_fail_but_undated_pass() {
    let f = Fixture::new();
    f.stage("plan-2026-01-05.md", "stub");
    f.stage("sprint-2026-w03.md", "stub");
    f.stage("docs/plans/plan-2026-01-05.md", "stub"); // durable promotion
    f.stage("plan.md", "stub"); // undated
    f.stage("roadmap.md", "stub");
    f.stage(".gitignore", GITIGNORE_OK);
    let v = f.violations_for(None, AgRuleId::AgTmp001);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().all(|m| m.contains("dated plan/sprint memo")));
}

#[test]
fn tmp001_gitignore_missing_tmp_entry_fails_and_absent_gitignore_fails() {
    let f = Fixture::new();
    f.stage(".gitignore", "target/\n");
    f.stage(".tmp/ignored.txt", "stub"); // also a violation, but count both
    let v = f.violations_for(None, AgRuleId::AgTmp001);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().any(|m| m.contains("does not ignore `.tmp/`")));

    let f2 = Fixture::new();
    let v2 = f2.violations_for(None, AgRuleId::AgTmp001);
    assert_eq!(v2.len(), 1, "{v2:?}");
    assert!(v2[0].contains("not tracked"));

    // A bare `.tmp` line also satisfies the contract.
    let f3 = Fixture::new();
    f3.stage(".gitignore", ".tmp\n");
    assert!(f3.violations_for(None, AgRuleId::AgTmp001).is_empty());
}

#[test]
fn tmp001_valid_waiver_suppresses_and_expired_does_not() {
    let waiver = |expires: &str| {
        format!(
            "  - rule_id: \"AG-TMP-001\"\n    reason: release-scoped verification evidence\n    issue: \"rebuildup/guard#119\"\n    expires: \"{expires}\"\n"
        )
    };
    let f = Fixture::new();
    f.stage("verification/intermediate.json", "stub");
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, &waiver("2027-03-31")),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        !out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgTmp001),
        "{:?}",
        out.violations
    );

    let f2 = Fixture::new();
    f2.stage("verification/intermediate.json", "stub");
    f2.stage(".gitignore", GITIGNORE_OK);
    f2.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, &waiver("2026-12-17")),
    );
    f2.stage("mise.toml", MISE_TOML);
    let out2 = f2.audit(None);
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgTmp001)
    );
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

#[test]
fn binary_check_reports_media_and_tmp_rule_ids_with_nonzero_exit() {
    let f = Fixture::new();
    f.stage("docs/demo.png", "stub png");
    f.stage(".tmp/runs/x.log", "stub");
    // No .gitignore: also an AG-TMP-001 violation.

    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-MEDIA-001"
            && v["severity"] == "error"
            && v["file"] == "docs/demo.png"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("evidence-and-media-lifecycle")),
        "{parsed}"
    );
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-TMP-001"
            && v["file"] == ".tmp/runs/x.log"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("temporary-artifacts")),
        "{parsed}"
    );
    // The missing root .gitignore is a third AG-TMP-001 violation.
    assert_eq!(
        violations
            .iter()
            .filter(|v| v["rule_id"] == "AG-TMP-001")
            .count(),
        2,
        "{parsed}"
    );
}

// ---- AG-SEC-001 / AG-SEC-002 (issue #120) ----

/// A root `.gitignore` that satisfies the AG-SEC-001 `.env` ignore contract.
const GITIGNORE_SEC_OK: &str = "/target/\n.env\n";

/// Secret-pattern fixtures are assembled from fragments at runtime so that
/// this source file contains no contiguous high-confidence token shape
/// (AG-SEC-002 also scans guard's own sources, and the AG-SEC rules are not
/// waiver-eligible, so no fixture exemption exists). At runtime each
/// constant equals exactly the literal it replaces.
const PAT_GITHUB_PAT: &str = concat!("gh", "p_", "0123456789abcdefghijklmnopqrstuvwxyz");
const PAT_AWS_KEY: &str = concat!("AKI", "AIOSFODNN7EXAMPLE");
const PAT_PEM_GENERIC: &str = concat!("-----BEGIN ", "PRIVATE KEY", "-----");
const PAT_PEM_OPENSSH: &str = concat!("-----BEGIN OPEN", "SSH PRIVATE KEY", "-----");

#[test]
fn sec001_env_example_schema_template_pass() {
    for name in [".env.example", ".env.schema", ".env.template"] {
        let f = Fixture::new();
        f.stage(name, "API_KEY=placeholder\n");
        f.stage(".gitignore", GITIGNORE_SEC_OK);
        assert!(
            f.violations_for(None, AgRuleId::AgSec001).is_empty(),
            "{name} must pass"
        );
    }
}

#[test]
fn sec001_tracked_env_and_key_files_fail() {
    let f = Fixture::new();
    f.stage(".env", "API_KEY=real-value\n");
    f.stage("server.key", &format!("{}\n", PAT_PEM_GENERIC));
    f.stage(".gitignore", GITIGNORE_SEC_OK);
    let v = f.violations_for(None, AgRuleId::AgSec001);
    assert_eq!(v.len(), 2, "{v:?}");
}

#[test]
fn sec001_nested_and_local_env_shapes_fail() {
    let f = Fixture::new();
    f.stage("config/.env", "X=1\n");
    f.stage(".env.production.local", "X=1\n");
    f.stage("certs/leaf.pem", "cert\n");
    f.stage("serviceaccount/credentials.json", "{}\n");
    f.stage(".ssh/id_rsa", "key\n");
    f.stage(".gitignore", GITIGNORE_SEC_OK);
    let v = f.violations_for(None, AgRuleId::AgSec001);
    assert_eq!(v.len(), 5, "{v:?}");
}

#[test]
fn sec001_missing_env_ignore_rule_fails() {
    let f = Fixture::new();
    f.stage(".gitignore", "/target/\n*.log\n");
    assert_eq!(f.violations_for(None, AgRuleId::AgSec001).len(), 1);
}

#[test]
fn sec001_untracked_gitignore_fails() {
    let f = Fixture::new();
    // No .gitignore staged at all.
    assert_eq!(f.violations_for(None, AgRuleId::AgSec001).len(), 1);
}

#[test]
fn sec001_negation_alone_does_not_satisfy_gitignore_contract() {
    let f = Fixture::new();
    f.stage(".gitignore", "!.env\n.env.example\n");
    assert_eq!(f.violations_for(None, AgRuleId::AgSec001).len(), 1);
}

#[test]
fn sec001_waiver_declaration_is_rejected() {
    let f = Fixture::new();
    f.stage(".env", "API_KEY=real-value\n");
    f.stage(".gitignore", GITIGNORE_SEC_OK);
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-SEC-001\"\n    reason: legacy bootstrap\n    issue: \"rebuildup/guard#120\"\n    expires: \"2027-03-31\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    // The violation still fails the run: AG-SEC-001 is not waiver-eligible.
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgSec001 && v.file == ".env")
    );
    // Declaring the waiver is itself an AG-WAIVER-001 violation.
    assert!(out.violations.iter().any(
        |v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("does not allow waivers")
    ));
}

#[test]
fn sec002_private_key_header_and_dummy_tokens_fail_without_exposing_values() {
    let secret = PAT_GITHUB_PAT;
    let f = Fixture::new();
    f.stage("src/config.rs", &format!("const TOKEN = \"{secret}\";\n"));
    f.stage(
        "deploy/key.txt",
        &format!(
            "{}\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
            PAT_PEM_OPENSSH
        ),
    );
    f.stage(".gitignore", GITIGNORE_SEC_OK);
    let out = f.audit(None);
    let v: Vec<_> = out
        .violations
        .iter()
        .filter(|v| v.rule_id == AgRuleId::AgSec002)
        .collect();
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(
        v.iter()
            .any(|v| v.file == "src/config.rs" && v.line == Some(1))
    );
    assert!(
        v.iter()
            .any(|v| v.file == "deploy/key.txt" && v.line == Some(1))
    );
    // Masking: no violation message contains the secret value itself.
    for v in &out.violations {
        assert!(!v.message.contains("0123456789abcdef"), "{}", v.message);
    }
    for d in &out.diagnostics {
        assert!(!d.message.contains("0123456789abcdef"), "{}", d.message);
    }
}

#[test]
fn sec002_low_confidence_content_passes() {
    let f = Fixture::new();
    f.stage(
        "src/config.rs",
        "password: hunter2\napi_key = short\nAWS_ROLE_ARN=arn:aws:iam::123456789012:role/x\n",
    );
    f.stage(".gitignore", GITIGNORE_SEC_OK);
    assert!(f.violations_for(None, AgRuleId::AgSec002).is_empty());
}

#[test]
fn sec002_allowlist_contract_files_are_not_scanned() {
    let f = Fixture::new();
    // The AWS documentation example key inside `.env.example` must not fail:
    // the file is a placeholder contract by definition.
    f.stage(
        ".env.example",
        &format!("AWS_ACCESS_KEY_ID={PAT_AWS_KEY}\n"),
    );
    f.stage(".gitignore", GITIGNORE_SEC_OK);
    assert!(f.violations_for(None, AgRuleId::AgSec002).is_empty());
    assert!(f.violations_for(None, AgRuleId::AgSec001).is_empty());
}

#[test]
fn sec002_name_denied_files_fail_through_sec001_only() {
    let f = Fixture::new();
    // A tracked `.env` containing a real token shape reports AG-SEC-001 for
    // the file and does not duplicate an AG-SEC-002 content finding.
    f.stage(".env", &format!("TOKEN={PAT_GITHUB_PAT}\n"));
    f.stage(".gitignore", GITIGNORE_SEC_OK);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgSec001)
    );
    assert!(
        !out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgSec002),
        "{:?}",
        out.violations
    );
}

#[test]
fn sec002_waiver_declaration_is_rejected() {
    let f = Fixture::new();
    f.stage("src/config.rs", &format!("const K = \"{PAT_AWS_KEY}\";\n"));
    f.stage(".gitignore", GITIGNORE_SEC_OK);
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-SEC-002\"\n    reason: demo key\n    issue: \"rebuildup/guard#120\"\n    expires: \"2027-03-31\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgSec002)
    );
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("AG-SEC-002"))
    );
}

#[test]
fn sec001_and_sec002_fail_through_real_binary_json() {
    let f = Fixture::new();
    f.stage(".env", "API_KEY=real-value\n");
    f.stage("src/config.rs", &format!("const K = \"{PAT_AWS_KEY}\";\n"));
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let violations = parsed["violations"].as_array().unwrap();
    let rule_of = |file: &str| {
        violations
            .iter()
            .find(|v| v["file"] == file)
            .map(|v| v["rule_id"].clone())
            .unwrap_or_else(|| panic!("no violation for {file}: {parsed}"))
    };
    assert_eq!(rule_of(".env"), "AG-SEC-001");
    assert_eq!(rule_of("src/config.rs"), "AG-SEC-002");
    // Masking through the structured output: the never-shown value check.
    assert!(!stdout.contains("real-value"));
}

// ---- AG-SKILL-001 (issue #121) ----

/// Valid lock: schema the `skills` CLI / reference gate reads.
const LOCK_OK: &str = r#"{
  "version": 2,
  "skills": {
    "modern-web-guidance": {
      "computedHash": "abc123",
      "source": "GoogleChrome/modern-web-guidance"
    }
  }
}
"#;

#[test]
fn skill001_valid_lock_with_gitignored_install_passes() {
    let f = Fixture::new();
    f.stage("skills-lock.json", LOCK_OK);
    f.stage(".gitignore", ".agents/skills/\n.claude/skills/\n");
    assert!(f.violations_for(None, AgRuleId::AgSkill001).is_empty());
}

/// A staged ignore whose content cannot be read (non-UTF-8) must discard
/// the whole ignore-evidence set: Git would apply its rules byte-wise, so
/// the remaining ignores cannot prove coverage (fail closed).
#[test]
fn skill001_unreadable_staged_gitignore_discards_ignore_evidence() {
    let f = Fixture::new();
    f.stage("skills-lock.json", LOCK_OK);
    f.stage(".gitignore", ".agents/skills/\n.claude/skills/\n");
    // Re-including negation in a child ignore that is not valid UTF-8:
    // Git would apply it, so coverage cannot be proven from the rest.
    f.stage_bytes(".agents/.gitignore", b"!skills/\n# \xff\xfe\n");
    let v = f.violations_for(None, AgRuleId::AgSkill001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("modern-web-guidance"), "{v:?}");
}

/// T14: ignoring the skill contents (`*/SKILL.md`) rather than the
/// directory is a valid --gitignore placement.
#[test]
fn skill001_contents_only_gitignore_passes() {
    let f = Fixture::new();
    f.stage("skills-lock.json", LOCK_OK);
    f.stage(
        ".gitignore",
        ".agents/skills/*/SKILL.md\n.claude/skills/*/SKILL.md\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgSkill001).is_empty());
}

/// T15: an unstaged worktree-only `.gitignore` rule is not alignment
/// evidence — a fresh clone would not carry it.
#[test]
fn skill001_worktree_only_gitignore_rule_does_not_count() {
    let f = Fixture::new();
    f.stage("skills-lock.json", LOCK_OK);
    f.stage(".gitignore", "node_modules/\n");
    fs::write(
        f.root.join(".gitignore"),
        "node_modules/\n.agents/skills/\n.claude/skills/\n",
    )
    .unwrap();
    let v = f.violations_of(AgRuleId::AgSkill001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("modern-web-guidance"), "{v:?}");
}

/// T15: `core.excludesFile` global excludes are not alignment evidence.
#[test]
fn skill001_global_excludes_do_not_count() {
    let f = Fixture::new();
    f.stage("skills-lock.json", LOCK_OK);
    f.stage(".gitignore", "node_modules/\n");
    let excludes = f.root.join("global-excludes");
    fs::write(&excludes, ".agents/skills/\n.claude/skills/\n").unwrap();
    git(
        &f.root,
        &["config", "core.excludesFile", excludes.to_str().unwrap()],
    );
    let v = f.violations_of(AgRuleId::AgSkill001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("modern-web-guidance"), "{v:?}");
}

/// T16: thousands of recorded unplaced skills exceed the 64 KiB pipe
/// capacity of `git check-ignore --stdin`; stdout must be drained
/// concurrently (regression: deadlock).
#[test]
fn skill001_check_ignore_completes_with_many_recorded_skills() {
    let mut lock = String::from("{\"skills\": {");
    for i in 0..5000 {
        if i > 0 {
            lock.push(',');
        }
        lock.push_str(&format!("\"skill-{i}\": {{\"computedHash\": \"h{i}\"}}"));
    }
    lock.push_str("}}");
    let f = Fixture::new();
    f.stage("skills-lock.json", &lock);
    f.stage(".gitignore", ".agents/skills/\n.claude/skills/\n");
    assert!(f.violations_for(None, AgRuleId::AgSkill001).is_empty());
}

#[test]
fn skill001_no_lock_and_no_external_skills_passes() {
    let f = Fixture::new();
    f.stage("README.md", "# repo\n");
    assert!(f.violations_for(None, AgRuleId::AgSkill001).is_empty());
}

#[test]
fn skill001_malformed_json_fails_with_line() {
    let f = Fixture::new();
    f.stage("skills-lock.json", "{\n  \"skills\": oops\n");
    let v = f.violations_for(None, AgRuleId::AgSkill001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("not valid JSON"), "{v:?}");
}

#[test]
fn skill001_missing_skills_object_fails() {
    let f = Fixture::new();
    f.stage("skills-lock.json", "{\"version\": 1}\n");
    let v = f.violations_for(None, AgRuleId::AgSkill001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("`skills`"), "{v:?}");
}

#[test]
fn skill001_entry_without_computed_hash_fails() {
    let f = Fixture::new();
    f.stage(
        "skills-lock.json",
        r#"{"skills": {"a": {"source": "x"}, "b": {"computedHash": ""}}}"#,
    );
    let v = f.violations_for(None, AgRuleId::AgSkill001);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(
        v.iter()
            .any(|m| m.contains("`a`") && m.contains("computedHash"))
    );
    assert!(
        v.iter()
            .any(|m| m.contains("`b`") && m.contains("non-empty"))
    );
}

#[test]
fn skill001_non_numeric_version_fails() {
    let f = Fixture::new();
    f.stage("skills-lock.json", "{\"version\": \"2\", \"skills\": {}}");
    let v = f.violations_for(None, AgRuleId::AgSkill001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("`version`"), "{v:?}");
}

#[test]
fn skill001_unrecorded_vendoring_fails() {
    // No lock at all: every tracked file under an install location is an
    // unrecorded vendored copy.
    let f = Fixture::new();
    f.stage(
        ".agents/skills/ext-skill/SKILL.md",
        "---\nname: ext-skill\n---\n",
    );
    f.stage(
        ".agents/skills/ext-skill/scripts/tool.py",
        "print('external script')\n",
    );
    let v = f.violations_for(None, AgRuleId::AgSkill001);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().all(|m| m.contains("not recorded")));

    // A lock that omits the skill does not record it either.
    let f2 = Fixture::new();
    f2.stage("skills-lock.json", LOCK_OK);
    f2.stage(".gitignore", ".agents/skills/\n");
    f2.stage(
        ".claude/skills/ext-skill/SKILL.md",
        "---\nname: ext-skill\n---\n",
    );
    let v2 = f2.violations_for(None, AgRuleId::AgSkill001);
    assert_eq!(v2.len(), 1, "{v2:?}");
    assert!(v2[0].contains("ext-skill"), "{v2:?}");
}

#[test]
fn skill001_recorded_vendoring_passes() {
    let f = Fixture::new();
    f.stage(
        "skills-lock.json",
        r#"{"skills": {"ext-skill": {"computedHash": "abc123"}}}"#,
    );
    f.stage(
        ".agents/skills/ext-skill/SKILL.md",
        "---\nname: ext-skill\n---\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgSkill001).is_empty());
}

#[test]
fn skill001_gitignore_misalignment_fails() {
    let f = Fixture::new();
    f.stage("skills-lock.json", LOCK_OK);
    f.stage(".gitignore", "node_modules/\n");
    let v = f.violations_of(AgRuleId::AgSkill001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("modern-web-guidance"), "{v:?}");
    assert_eq!(v[0].file, "skills-lock.json");
}

#[test]
fn skill001_valid_waiver_suppresses_and_expired_does_not() {
    let f = Fixture::new();
    f.stage("skills-lock.json", LOCK_OK);
    f.stage(".gitignore", "node_modules/\n");
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-SKILL-001\"\n    reason: intentional broken-lock fixture\n    issue: \"rebuildup/guard#121\"\n    expires: \"2027-03-31\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgSkill001),
        "{:?}",
        out.violations
    );

    let f2 = Fixture::new();
    f2.stage("skills-lock.json", LOCK_OK);
    f2.stage(".gitignore", "node_modules/\n");
    f2.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-SKILL-001\"\n    reason: intentional broken-lock fixture\n    issue: \"rebuildup/guard#121\"\n    expires: \"2026-12-17\"\n",
        ),
    );
    f2.stage("mise.toml", MISE_TOML);
    let out2 = f2.audit(None);
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgSkill001)
    );
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

// ---- AG-SOT-001 (issue #121) ----

#[test]
fn sot001_orca_yaml_config_fails() {
    let f = Fixture::new();
    f.stage("orca.yaml", "editor: orca\n");
    let v = f.violations_of(AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("Orca"), "{v:?}");
    assert_eq!(v[0].file, "orca.yaml");
}

#[test]
fn sot001_retired_orca_token_in_config_fails() {
    let f = Fixture::new();
    f.stage(
        "config/tools.json",
        "{\"dependencies\": [\"stablyai/orca\"]}\n",
    );
    let v = f.violations_of(AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("stablyai/orca"), "{v:?}");
    assert_eq!(v[0].line, Some(1));
}

#[test]
fn sot001_retired_linear_token_in_config_fails() {
    let f = Fixture::new();
    f.stage(
        "mise.toml",
        "[tools]\nrust = \"1\"\n\n[env]\nLINEAR_API = \"https://linear.app/api\"\n",
    );
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("linear.app"), "{v:?}");
}

#[test]
fn sot001_brew_cask_namespace_is_not_a_retired_token() {
    // guard#162: `brew-cask:stablyai/orca/orca` is a Homebrew cask id — a
    // different identifier that contains the retired slug as a prefix,
    // not a reintroduction of the Orca integration.
    let f = Fixture::new();
    f.stage(
        "mise.global.toml",
        "[tools]\n\"brew-cask:stablyai/orca/orca\" = \"latest\"\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgSot001).is_empty());
}

#[test]
fn sot001_retired_ident_as_repo_slug_fails() {
    // `github.com/stablyai/orca` is the retired repo slug standing alone:
    // preceded by `/` (a path separator is not an identifier character)
    // and followed by a quote — a boundary match that must still flag.
    let f = Fixture::new();
    f.stage(
        "config/tools.json",
        "{\"repo\": \"github.com/stablyai/orca\"}\n",
    );
    let v = f.violations_of(AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("stablyai/orca"), "{v:?}");
}

#[test]
fn sot001_retired_subpath_and_owner_references_fail() {
    for reference in [
        "https://github.com/stablyai/orca/tree/main",
        "./orca-cli/bin/run",
        "owner:stablyai/orca",
    ] {
        let f = Fixture::new();
        f.stage(
            "config/tools.json",
            &format!("{{\"repo\": \"{reference}\"}}\n"),
        );
        let v = f.violations_of(AgRuleId::AgSot001);
        assert_eq!(v.len(), 1, "{reference}: {v:?}");
    }
}

#[test]
fn sot001_cask_does_not_hide_retired_reference_in_same_file() {
    let f = Fixture::new();
    f.stage(
        "config/tools.json",
        "{\"package\": \"brew-cask:stablyai/orca/orca\", \"repo\": \"https://github.com/stablyai/orca/tree/main\"}\n",
    );
    let v = f.violations_of(AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("stablyai/orca"));
}

#[test]
fn sot001_retired_ident_embedded_in_word_passes() {
    // `my-orca-cli-fork` is a different identifier; boundary matching must
    // not flag it.
    let f = Fixture::new();
    f.stage("config/tools.json", "{\"tool\": \"my-orca-cli-fork\"}\n");
    assert!(f.violations_for(None, AgRuleId::AgSot001).is_empty());
}

#[test]
fn sot001_adr_history_is_exempt() {
    let f = Fixture::new();
    f.stage(
        "docs/adr/ADR-0099.md",
        "# ADR\n\nWe removed `orca-frontend` and the `stablyai/orca` selection.\n",
    );
    f.stage(
        "docs/adr/migration-evidence.json",
        "{\"removed\": [\"orca-cli\", \"linear-release-control\"]}\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgSot001).is_empty());
}

#[test]
fn sot001_prose_mentions_are_not_config_violations() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "The retired `orca-cli` selection is gone.\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgSot001).is_empty());
}

#[test]
fn sot001_valid_links_pass() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "# Guide\n\nSee [intro](intro.md), [setup](#setup), [api](api.md#endpoints), [dir](sub/), [root readme](../README.md) and ![logo](img/logo.png).\n\n## Setup\n",
    );
    f.stage("docs/intro.md", "# Intro\n");
    f.stage("docs/api.md", "# API\n\n## Endpoints\n");
    f.stage("docs/sub/index.md", "# Sub\n");
    f.stage("README.md", "# repo\n");
    f.stage("docs/img/logo.png", "not really a png");
    assert!(f.violations_for(None, AgRuleId::AgSot001).is_empty());
}

#[test]
fn sot001_broken_relative_link_fails() {
    let f = Fixture::new();
    f.stage("docs/guide.md", "See [missing](missing.md).\n");
    let v = f.violations_of(AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("missing.md"), "{v:?}");
    assert_eq!(v[0].line, Some(1));
}

#[test]
fn sot001_vendored_markdown_links_are_out_of_scope() {
    // guard#146: vendored upstream docs are immutable; their own broken
    // relative links are upstream's problem, not this repository's.
    let f = Fixture::new();
    f.stage(
        "vendor/cpui/README.md",
        "See [crates](crates/cpui-icons) and [log](CHANGELOG.md) and [up](../missing.md).\n",
    );
    f.stage("docs/guide.md", "See [missing](missing.md).\n");
    let v = f.violations_of(AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].file, "docs/guide.md");
}

#[test]
fn sot001_broken_anchor_in_same_file_fails() {
    let f = Fixture::new();
    f.stage("docs/guide.md", "# Guide\n\nSee [setup](#setup).\n");
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("#setup"), "{v:?}");
}

#[test]
fn sot001_broken_anchor_in_existing_file_fails() {
    let f = Fixture::new();
    f.stage("docs/guide.md", "See [other](other.md#missing-anchor).\n");
    f.stage("docs/other.md", "# Other\n\n## Real Section\n");
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("missing-anchor"), "{v:?}");
}

#[test]
fn sot001_anchor_matches_github_slugs_and_duplicates() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "See [a](other.md#real-section), [b](other.md#api-reference), [c](other.md#api-reference-1) and [d](other.md#カスタム見出し).\n",
    );
    f.stage(
        "docs/other.md",
        "# other\n\n## Real **Section**!\n\n## API Reference\n\n## API Reference\n\n## カスタム見出し\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgSot001).is_empty());
}

#[test]
fn sot001_escaping_link_fails() {
    let f = Fixture::new();
    f.stage("docs/guide.md", "[up](../../outside.md)\n");
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("escapes"), "{v:?}");
}

#[test]
fn sot001_external_links_and_code_spans_are_ignored() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "[gh](https://github.com/rebuildup/guard) and `[fake](nope.md)` and mailto [m](mailto:a@b.c)\n\n```md\n[nope](nope.md)\n```\n\n[def]: ../README.md\n\nBut [def-ref][def] is a reference-style use without an inline target.\n",
    );
    f.stage("README.md", "# repo\n");
    assert!(f.violations_for(None, AgRuleId::AgSot001).is_empty());
}

#[test]
fn sot001_reference_definition_link_is_checked() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "[missing-ref]: missing.md\n\nSee [text][missing-ref].\n",
    );
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("missing.md"), "{v:?}");
}

#[test]
fn sot001_valid_waiver_suppresses_and_expired_does_not() {
    let f = Fixture::new();
    f.stage("docs/guide.md", "See [missing](missing.md).\n");
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-SOT-001\"\n    reason: intentional broken-link fixture\n    issue: \"rebuildup/guard#121\"\n    expires: \"2027-03-31\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgSot001),
        "{:?}",
        out.violations
    );

    let f2 = Fixture::new();
    f2.stage("docs/guide.md", "See [missing](missing.md).\n");
    f2.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-SOT-001\"\n    reason: intentional broken-link fixture\n    issue: \"rebuildup/guard#121\"\n    expires: \"2026-12-17\"\n",
        ),
    );
    f2.stage("mise.toml", MISE_TOML);
    let out2 = f2.audit(None);
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgSot001)
    );
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

// ---- structured output through the real binary (issue #121) ----

#[test]
fn binary_check_reports_skill_and_sot_violations_with_rule_ids() {
    let f = Fixture::new();
    f.stage("skills-lock.json", "{not json");
    f.stage("orca.yaml", "editor: orca\n");
    f.stage("docs/guide.md", "See [missing](missing.md).\n");

    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    let violations = parsed["violations"].as_array().unwrap();
    for rule in ["AG-SKILL-001", "AG-SOT-001"] {
        assert!(
            violations.iter().any(|v| v["rule_id"] == rule
                && v["severity"] == "error"
                && v["remediation_ref"]
                    .as_str()
                    .unwrap()
                    .contains("aude-skills/")),
            "{rule} missing from {parsed}"
        );
    }
    let sot = violations
        .iter()
        .find(|v| v["rule_id"] == "AG-SOT-001" && v["file"] == "docs/guide.md")
        .expect("broken link violation");
    assert_eq!(sot["line"], 1);
}

// ---- AG-CI-004 (issue #122) ----

/// PR workflow referencing GITHUB_HEAD_REF with an explicit checkout ref,
/// a timeout-minutes on the job, and no duplicate triggers: honest.
const HONEST_CI: &str = "\
name: validate
on:
  pull_request:
concurrency:
  group: ci
  cancel-in-progress: true
jobs:
  rust:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo \"${GITHUB_HEAD_REF}\"
";

const VALID_WAIVER_CI004: &str = "  - rule_id: \"AG-CI-004\"\n    reason: legacy workflow, migration tracked\n    issue: \"rebuildup/guard#122\"\n    expires: \"2027-03-31\"\n";
const EXPIRED_WAIVER_CI004: &str = "  - rule_id: \"AG-CI-004\"\n    reason: legacy workflow, migration tracked\n    issue: \"rebuildup/guard#122\"\n    expires: \"2026-12-17\"\n";

#[test]
fn ci004_honest_workflow_passes() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", HONEST_CI);
    assert!(f.violations_for(None, AgRuleId::AgCi004).is_empty());
}

#[test]
fn ci004_checkout_without_ref_while_referencing_head_ref_fails() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: validate\non:\n  pull_request:\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo \"branch ${GITHUB_HEAD_REF}\"\n",
    );
    let v = f.violations_for(None, AgRuleId::AgCi004);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("actions/checkout"), "{v:?}");
}

#[test]
fn ci004_checkout_with_explicit_ref_passes() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: validate\non:\n  pull_request:\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.head_ref }}\n      - run: echo \"${GITHUB_HEAD_REF}\"\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgCi004).is_empty());
}

#[test]
fn ci004_job_without_timeout_minutes_fails() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    let v = f.violations_for(None, AgRuleId::AgCi004);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("timeout-minutes"), "{v:?}");
}

#[test]
fn ci004_reusable_workflow_caller_job_is_exempt_from_timeout() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: validate\non:\n  pull_request:\nconcurrency:\n  group: ci\n  cancel-in-progress: true\njobs:\n  router:\n    uses: ./.github/workflows/ci-router.yml\n",
    );
    f.stage(
        ".github/workflows/ci-router.yml",
        "name: router\non: [workflow_call]\njobs:\n  fast:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: mise run validate:fast\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgCi004).is_empty());
}

#[test]
fn ci004_unscoped_push_and_pull_request_duplicates_fail() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: validate\non:\n  push:\n  pull_request:\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: mise run validate:fast\n",
    );
    let v = f.violations_for(None, AgRuleId::AgCi004);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("push"), "{v:?}");
}

#[test]
fn ci004_push_scoped_to_branches_passes() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: validate\non:\n  push:\n    branches: [main]\n  pull_request:\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: mise run validate:fast\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgCi004).is_empty());
}

#[test]
fn ci004_valid_waiver_suppresses_and_expired_does_not() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, VALID_WAIVER_CI004),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgCi004),
        "{:?}",
        out.violations
    );

    let f2 = Fixture::new();
    f2.stage(".github/workflows/ci.yml", FULL_INLINE_CI);
    f2.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, EXPIRED_WAIVER_CI004),
    );
    f2.stage("mise.toml", MISE_TOML);
    let out2 = f2.audit(None);
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgCi004)
    );
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

// ---- AG-GATE-002 (issue #122) ----

const VALID_WAIVER_GATE002: &str = "  - rule_id: \"AG-GATE-002\"\n    reason: approved gate change, tracked\n    issue: \"rebuildup/guard#122\"\n    expires: \"2027-03-31\"\n";
const EXPIRED_WAIVER_GATE002: &str = "  - rule_id: \"AG-GATE-002\"\n    reason: approved gate change, tracked\n    issue: \"rebuildup/guard#122\"\n    expires: \"2026-12-17\"\n";

#[test]
fn gate002_protected_surface_modification_fails() {
    let f = Fixture::new();
    f.stage("REVIEW.md", "# Review instructions\n");
    f.commit_all("base");
    let base = f.head_sha();
    f.stage("REVIEW.md", "# Review instructions, weakened\n");
    f.commit_all("weaken review criteria");
    let v = f.violations_for(Some(&base), AgRuleId::AgGate002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("gate-defining"), "{v:?}");
}

#[test]
fn gate002_unrelated_change_passes() {
    let f = Fixture::new();
    f.stage("REVIEW.md", "# Review instructions\n");
    f.commit_all("base");
    let base = f.head_sha();
    f.stage("src/main.rs", "fn main() {}\n");
    assert!(
        f.violations_for(Some(&base), AgRuleId::AgGate002)
            .is_empty()
    );
}

#[test]
fn gate002_protected_surface_deletion_and_addition_fail() {
    let f = Fixture::new();
    f.stage("quality-profile.yaml", &profile(LANES_OK, ""));
    f.stage("mise.toml", MISE_TOML);
    f.commit_all("base");
    let base = f.head_sha();
    f.stage(".github/workflows/ci.yml", "name: ci\non:\n  push:\n    branches: [main]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n");
    f.commit_all("add ci workflow");
    let v = f.violations_for(Some(&base), AgRuleId::AgGate002);
    assert_eq!(v.len(), 1, "{v:?}");
}

#[test]
fn gate002_all_protected_surface_kinds_fail() {
    let f = Fixture::new();
    f.commit_all("base");
    let base = f.head_sha();
    f.stage(".github/workflows/ci.yml", "name: ci\non:\n  push:\n    branches: [main]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo hi\n");
    f.stage("quality-profile.yaml", &profile(LANES_OK, ""));
    f.stage("REVIEW.md", "# Review instructions\n");
    f.stage(".claude/settings.json", "{}\n");
    // `.claude/settings.local.json` is in the machine's global gitignore on
    // developer setups; force-add keeps the fixture environment-independent.
    let p = f.root.join(".claude/settings.local.json");
    fs::write(&p, "{}\n").unwrap();
    git(&f.root, &["add", "-f", "--", ".claude/settings.local.json"]);
    f.stage("CODEOWNERS", "* @owner\n");
    f.commit_all("touch every gate surface");
    let v = f.violations_for(Some(&base), AgRuleId::AgGate002);
    assert_eq!(v.len(), 6, "{v:?}");
}

#[test]
fn gate002_codeowners_canonical_locations_all_fail() {
    // Git/GitHub recognize CODEOWNERS in the repo root, `.github/`, and
    // `docs/`; all three are protected, anything else is not.
    let f = Fixture::new();
    f.commit_all("base");
    let base = f.head_sha();
    f.stage("docs/CODEOWNERS", "* @owner\n");
    f.commit_all("add docs codeowners");
    assert_eq!(f.violations_for(Some(&base), AgRuleId::AgGate002).len(), 1);
    let f2 = Fixture::new();
    f2.commit_all("base");
    let base2 = f2.head_sha();
    f2.stage(".github/CODEOWNERS", "* @owner\n");
    f2.commit_all("add github codeowners");
    assert_eq!(
        f2.violations_for(Some(&base2), AgRuleId::AgGate002).len(),
        1
    );
    let f3 = Fixture::new();
    f3.commit_all("base");
    let base3 = f3.head_sha();
    f3.stage("src/CODEOWNERS", "* @owner\n");
    f3.commit_all("add src codeowners");
    assert!(
        f3.violations_for(Some(&base3), AgRuleId::AgGate002)
            .is_empty()
    );
}

#[test]
fn gate002_candidate_issued_waiver_never_suppresses() {
    // Guard#149 ①: a waiver the candidate diff itself introduces cannot
    // authorize the protected-surface change shipped alongside it, even
    // when every field is well-formed. This is the ty-plus self-approval
    // shape (#1051/#1053): candidate adds REVIEW.md change + waiver.
    let f = Fixture::new();
    f.commit_all("base");
    let base = f.head_sha();
    f.stage("REVIEW.md", "# Review instructions\n");
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, VALID_WAIVER_GATE002),
    );
    f.stage("mise.toml", MISE_TOML);
    f.commit_all("modify review criteria with self-issued waiver");
    let out = f.audit(Some(&base));
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgGate002 && v.file == "REVIEW.md"),
        "self-issued waiver must not suppress AG-GATE-002: {:?}",
        out.violations
    );
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgGate002 && v.file == "quality-profile.yaml"),
        "adding the waiver entry is itself a protected change: {:?}",
        out.violations
    );
    // The legacy rule-wide shape is also not a valid declaration.
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001
                && v.message.contains("AG-GATE-002 waiver must")),
        "{:?}",
        out.violations
    );

    // An expired self-issued waiver likewise does not suppress, and its
    // expiry is still reported.
    let f2 = Fixture::new();
    f2.commit_all("base");
    let base2 = f2.head_sha();
    f2.stage("REVIEW.md", "# Review instructions\n");
    f2.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, EXPIRED_WAIVER_GATE002),
    );
    f2.stage("mise.toml", MISE_TOML);
    f2.commit_all("modify review criteria with expired waiver");
    let out2 = f2.audit(Some(&base2));
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgGate002)
    );
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

#[test]
fn gate002_shrink_only_waiver_withdrawal_passes() {
    // Guard#149 ④: removing an (even expired / unapproved) waiver entry
    // without touching anything else in the profile is a legitimate
    // revocation route — the removal itself is not blocked by AG-GATE-002.
    for (name, waiver) in [
        ("valid", VALID_WAIVER_GATE002),
        ("expired", EXPIRED_WAIVER_GATE002),
    ] {
        let f = Fixture::new();
        f.stage("quality-profile.yaml", &profile(LANES_OK, waiver));
        f.stage("mise.toml", MISE_TOML);
        f.commit_all("base with legacy gate waiver");
        let base = f.head_sha();
        f.stage("quality-profile.yaml", &profile(LANES_OK, ""));
        f.commit_all(&format!("withdraw {name} gate waiver"));
        let v = f.violations_for(Some(&base), AgRuleId::AgGate002);
        assert!(v.is_empty(), "{name} waiver withdrawal must pass: {v:?}");
    }
}

#[test]
fn gate002_withdrawal_mixed_with_lane_change_still_fails() {
    // Guard#149 ⑤: a withdrawal bundled with a lane weakening is not a
    // shrink-only change; AG-GATE-002 remains on the profile.
    let f = Fixture::new();
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, VALID_WAIVER_GATE002),
    );
    f.stage("mise.toml", MISE_TOML);
    f.commit_all("base with legacy gate waiver");
    let base = f.head_sha();
    let weakened_lanes =
        LANES_OK.replace("mise run validate:fast", "mise run validate:fast --relaxed");
    f.stage("quality-profile.yaml", &profile(&weakened_lanes, ""));
    f.commit_all("withdraw waiver and weaken lane together");
    let out = f.audit(Some(&base));
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgGate002 && v.file == "quality-profile.yaml"),
        "mixed withdrawal must keep AG-GATE-002: {:?}",
        out.violations
    );
}

#[test]
fn gate002_without_base_reports_not_run_as_warning() {
    let f = Fixture::new();
    f.stage("REVIEW.md", "# Review instructions\n");
    let out = f.audit(None);
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.rule_id == "AG-GATE-002" && !d.required)
    );
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgGate002)
    );
}

// ---- AG-WT-001 (issue #122) ----

const VALID_WAIVER_WT001: &str = "  - rule_id: \"AG-WT-001\"\n    reason: sanctioned seed layout, tracked\n    issue: \"rebuildup/guard#122\"\n    expires: \"2027-03-31\"\n";
const EXPIRED_WAIVER_WT001: &str = "  - rule_id: \"AG-WT-001\"\n    reason: sanctioned seed layout, tracked\n    issue: \"rebuildup/guard#122\"\n    expires: \"2026-12-17\"\n";

#[test]
fn wt001_env_and_key_entries_fail() {
    let f = Fixture::new();
    f.stage(".worktreeinclude", "target/\n.env\nkeys/id_rsa\n");
    let v = f.violations_for(None, AgRuleId::AgWt001);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().any(|m| m.contains("`.env`")));
    assert!(v.iter().any(|m| m.contains("id_rsa")));
}

#[test]
fn wt001_broad_glob_entries_fail_but_target_seed_passes() {
    let f = Fixture::new();
    f.stage(
        ".worktreeinclude",
        "target/**\n**/.env.local\n*.pem\ndocs/*\n",
    );
    let v = f.violations_for(None, AgRuleId::AgWt001);
    assert_eq!(v.len(), 3, "{v:?}");
    assert!(v.iter().any(|m| m.contains("broad unsafe glob")));
}

#[test]
fn wt001_literal_target_seed_and_example_env_pass() {
    let f = Fixture::new();
    f.stage(
        ".worktreeinclude",
        "target/\n.env.example\nconfig/app.env.example\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgWt001).is_empty());
}

#[test]
fn wt001_rust_repo_with_tooling_but_no_entrypoints_fails() {
    let f = Fixture::new();
    f.stage("Cargo.toml", "[package]\nname = \"x\"\n");
    f.stage(".config/wt.toml", "[pre-start]\nsetup = \"echo\"\n");
    f.stage("mise.toml", MISE_TOML);
    let v = f.violations_for(None, AgRuleId::AgWt001);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().all(|m| m.contains("worktree:")));
}

#[test]
fn wt001_rust_repo_with_entrypoints_passes() {
    let f = Fixture::new();
    f.stage("Cargo.toml", "[package]\nname = \"x\"\n");
    f.stage(".worktreeinclude", "target/\n");
    f.stage(
        "mise.toml",
        &format!("{MISE_TOML}\n[tasks.\"worktree:setup\"]\nrun = \"bash scripts/worktree/setup.sh\"\n\n[tasks.\"worktree:teardown\"]\nrun = \"bash scripts/worktree/teardown.sh\"\n"),
    );
    assert!(f.violations_for(None, AgRuleId::AgWt001).is_empty());
}

#[test]
fn wt001_shared_cargo_target_dir_fails() {
    let f = Fixture::new();
    f.stage("Cargo.toml", "[package]\nname = \"x\"\n");
    f.stage(".worktreeinclude", "target/\n");
    f.stage(
        "mise.toml",
        &format!("{MISE_TOML}\n[tasks.\"worktree:setup\"]\nrun = \"true\"\n\n[tasks.\"worktree:teardown\"]\nrun = \"true\"\n"),
    );
    f.stage(
        ".cargo/config.toml",
        "[build]\ntarget-dir = \"/tmp/shared-rust-target\"\n",
    );
    let v = f.violations_for(None, AgRuleId::AgWt001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("shared across worktrees"), "{v:?}");
}

#[test]
fn wt001_non_rust_repo_with_tooling_is_not_lifecycle_targeted() {
    let f = Fixture::new();
    f.stage(".config/wt.toml", "[pre-start]\nsetup = \"echo\"\n");
    f.stage("package.json", "{\"name\": \"x\"}");
    assert!(f.violations_for(None, AgRuleId::AgWt001).is_empty());
}

/// T19: the dotted root form `build.target-dir` is equivalent to
/// `target-dir` under `[build]`, and same-named keys in other tables are
/// not misattributed.
#[test]
fn wt001_dotted_cargo_target_dir_fails_and_other_tables_pass() {
    // Dotted root form is flagged.
    let f = Fixture::new();
    f.stage("Cargo.toml", "[package]\nname = \"x\"\n");
    f.stage(".worktreeinclude", "target/\n");
    f.stage(
        "mise.toml",
        &format!("{MISE_TOML}\n[tasks.\"worktree:setup\"]\nrun = \"true\"\n\n[tasks.\"worktree:teardown\"]\nrun = \"true\"\n"),
    );
    f.stage(
        ".cargo/config.toml",
        "build.target-dir = \"/var/tmp/shared\" # shared across worktrees\n",
    );
    let v = f.violations_for(None, AgRuleId::AgWt001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("build.target-dir"), "{v:?}");

    // A bare `target-dir` under a non-`[build]` table is not a Cargo
    // build-dir setting.
    let f = Fixture::new();
    f.stage("Cargo.toml", "[package]\nname = \"x\"\n");
    f.stage(".worktreeinclude", "target/\n");
    f.stage(
        "mise.toml",
        &format!("{MISE_TOML}\n[tasks.\"worktree:setup\"]\nrun = \"true\"\n\n[tasks.\"worktree:teardown\"]\nrun = \"true\"\n"),
    );
    f.stage(
        ".cargo/config.toml",
        "[alias]\ntarget-dir = \"/var/tmp/shared\"\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgWt001).is_empty());
}

#[test]
fn wt001_valid_waiver_suppresses_and_expired_does_not() {
    let f = Fixture::new();
    f.stage(".worktreeinclude", ".env\n");
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, VALID_WAIVER_WT001),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgWt001),
        "{:?}",
        out.violations
    );

    let f2 = Fixture::new();
    f2.stage(".worktreeinclude", ".env\n");
    f2.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, EXPIRED_WAIVER_WT001),
    );
    f2.stage("mise.toml", MISE_TOML);
    let out2 = f2.audit(None);
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWt001)
    );
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

// ---- AG-DOC-002 (issue #124) ----

const VALID_WAIVER_DOC002: &str = "  - rule_id: \"AG-DOC-002\"\n    reason: ADR filenames predate the strict number-only contract\n    issue: \"rebuildup/guard#124\"\n    expires: \"2027-03-31\"\n";
const EXPIRED_WAIVER_DOC002: &str = "  - rule_id: \"AG-DOC-002\"\n    reason: ADR filenames predate the strict number-only contract\n    issue: \"rebuildup/guard#124\"\n    expires: \"2026-12-17\"\n";

#[test]
fn doc002_malformed_adr_filename_fails() {
    let f = Fixture::new();
    f.stage("docs/adr/notes.md", "# notes\n");
    f.stage("docs/adr/ADR-0009--design.md", "# ADR-0009\n");
    f.stage("docs/adr/adr-0010.md", "# ADR-0010\n");
    let v = f.violations_of(AgRuleId::AgDoc002);
    assert_eq!(v.len(), 3, "{v:?}");
    for violation in &v {
        assert_eq!(violation.severity, ag::Severity::Error);
        assert!(violation.required());
    }
    assert!(v.iter().any(|x| x.file == "docs/adr/notes.md"));
    assert!(v.iter().any(|x| x.file == "docs/adr/ADR-0009--design.md"));
    assert!(v.iter().any(|x| x.file == "docs/adr/adr-0010.md"));
}

#[test]
fn doc002_canonical_adr_filename_and_shape_passes() {
    let f = Fixture::new();
    f.stage("docs/adr/ADR-0009.md", "# ADR-0009\n");
    f.stage("docs/adr/ADR-0010.md", "# ADR-0010\n");
    // Optional kebab-case slug (guard#167, aude-skills#358).
    f.stage("docs/adr/ADR-0011-enforcement-scope.md", "# ADR-0011\n");
    f.stage("docs/adr/ADR-0012-v2.md", "# ADR-0012\n");
    f.stage("docs/architecture.md", "# Architecture\n");
    assert!(f.violations_of(AgRuleId::AgDoc002).is_empty());
}

#[test]
fn doc002_invalid_slug_shapes_fail() {
    let f = Fixture::new();
    for name in [
        "ADR-0009-.md",
        "ADR-0009--design.md",
        "ADR-0009-Design.md",
        "ADR-0009-design_.md",
        "ADR-0009-design.md.bak",
    ] {
        f.stage(&format!("docs/adr/{name}"), "# ADR\n");
    }
    let v = f.violations_of(AgRuleId::AgDoc002);
    assert_eq!(v.len(), 5, "{v:?}");
    for name in [
        "ADR-0009-.md",
        "ADR-0009--design.md",
        "ADR-0009-Design.md",
        "ADR-0009-design_.md",
        "ADR-0009-design.md.bak",
    ] {
        let path = format!("docs/adr/{name}");
        assert!(v.iter().any(|x| x.file == path), "{path} in {v:?}");
    }
}

#[test]
fn doc002_duplicated_root_docs_fail() {
    let f = Fixture::new();
    f.stage("README.md", "# Project\n");
    f.stage("docs/README.md", "# Project\n");
    f.stage("AGENTS.md", "# Agent Contract\n");
    f.stage("packages/app/AGENTS.md", "# Agent Contract\n");
    let v = f.violations_of(AgRuleId::AgDoc002);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().all(|x| x.severity == ag::Severity::Error));
    assert!(v.iter().any(|x| x.file == "docs/README.md"));
    assert!(v.iter().any(|x| x.file == "packages/app/AGENTS.md"));
}

#[test]
fn doc002_distinct_directory_readmes_pass() {
    // guard#146: the registry bans *copies* of the root entry documents;
    // directory READMEs with their own content are conventional.
    let f = Fixture::new();
    f.stage("README.md", "# Project\n\nRoot entry doc.\n");
    f.stage("AGENTS.md", "# Agent Contract\n");
    f.stage("docs/adr/README.md", "# ADR index\n\n- ADR-0001: first\n");
    f.stage(
        "docs/README.md",
        "# Docs\n\nDocumentation index, not the root README.\n",
    );
    f.stage("packages/app/README.md", "# app package\n");
    f.stage("packages/app/AGENTS.md", "# package-local agent notes\n");
    // Formatting-only drift still counts as a duplicate.
    f.stage(
        "vendor-copy/README.md",
        "# Project\r\n\r\nRoot entry doc.  \n",
    );
    let v = f.violations_of(AgRuleId::AgDoc002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].file, "vendor-copy/README.md");
}

#[test]
fn doc002_missing_root_doc_cannot_be_duplicated() {
    let f = Fixture::new();
    f.stage("docs/README.md", "# Docs\n");
    f.stage("packages/app/AGENTS.md", "# Agent Contract\n");
    assert!(f.violations_of(AgRuleId::AgDoc002).is_empty());
}

#[test]
fn doc002_root_documents_at_root_pass() {
    let f = Fixture::new();
    f.stage("README.md", "# Project\n");
    f.stage("AGENTS.md", "# Agent Contract\n");
    f.stage("docs/guide.md", "# Guide\n");
    assert!(f.violations_of(AgRuleId::AgDoc002).is_empty());
}

#[test]
fn doc002_ad_hoc_root_config_fails_and_native_configs_pass() {
    let f = Fixture::new();
    f.stage("settings.yaml", "key: value\n");
    f.stage("Cargo.toml", "[package]\nname = \"x\"\n");
    f.stage(".config/tools.json", "{}\n");
    f.stage("mise.toml", MISE_TOML);
    let v = f.violations_of(AgRuleId::AgDoc002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].file, "settings.yaml");
    assert!(v[0].message.contains(".config/<capability>.json"));
}

#[test]
fn doc002_valid_waiver_suppresses() {
    let f = Fixture::new();
    f.stage("docs/adr/notes.md", "# notes\n");
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, VALID_WAIVER_DOC002),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgDoc002),
        "{:?}",
        out.violations
    );
}

#[test]
fn doc002_expired_waiver_does_not_suppress_and_violates() {
    let f = Fixture::new();
    f.stage("docs/adr/notes.md", "# notes\n");
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, EXPIRED_WAIVER_DOC002),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgDoc002)
    );
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

// ---- AG-DOC-002 vendored skill lock boundary (guard#147, aude-skills#322) ----

/// `computedHash` (skills-lock v2 folder hash) of the `demo` skill fixture:
/// `.agents/skills/demo/{AGENTS.md,README.md,SKILL.md}` with the contents
/// staged by [`stage_vendored_demo`]. Independently computed with the
/// `folderHashV2` algorithm from `scripts/skills-contract.mts`.
const DEMO_SKILL_HASH: &str = "f4884f23f3eba129f4e0c3f902cd0ec4f0e79e609043f15cf859febd1016735d";

/// Stage a vendored `demo` skill whose README/AGENTS duplicate the root
/// documents, plus a `skills-lock.json` registering it with `hash`
/// (`None` omits the skills entry entirely).
fn stage_vendored_demo(f: &Fixture, hash: Option<&str>) {
    f.stage("README.md", "# Project\n");
    f.stage("AGENTS.md", "# Agent Contract\n");
    f.stage(".agents/skills/demo/SKILL.md", "# Demo skill\n");
    f.stage(".agents/skills/demo/README.md", "# Project\n");
    f.stage(".agents/skills/demo/AGENTS.md", "# Agent Contract\n");
    let skills = match hash {
        Some(h) => format!(
            "{{\"demo\":{{\"source\":\"x/y\",\"ref\":\"v1\",\"commit\":\"0\",\"sourceType\":\"github\",\"skillPath\":\"skills/demo/SKILL.md\",\"computedHash\":\"{h}\",\"installMode\":\"copy\"}}}}"
        ),
        None => "{}".to_string(),
    };
    f.stage(
        "skills-lock.json",
        &format!("{{\"version\":2,\"skills\":{skills}}}\n"),
    );
}

#[test]
fn doc002_lock_verified_vendored_skill_docs_pass() {
    let f = Fixture::new();
    stage_vendored_demo(&f, Some(DEMO_SKILL_HASH));
    assert!(
        f.violations_of(AgRuleId::AgDoc002).is_empty(),
        "{:?}",
        f.violations_of(AgRuleId::AgDoc002)
    );
}

#[test]
fn doc002_unregistered_vendored_skill_docs_fail() {
    let f = Fixture::new();
    stage_vendored_demo(&f, None);
    let v = f.violations_of(AgRuleId::AgDoc002);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().any(|x| x.file == ".agents/skills/demo/README.md"));
    assert!(v.iter().any(|x| x.file == ".agents/skills/demo/AGENTS.md"));
}

#[test]
fn doc002_modified_vendored_skill_copy_fails() {
    let f = Fixture::new();
    // Lock pins a hash that does not match the staged bytes.
    stage_vendored_demo(&f, Some(&"0".repeat(64)));
    let v = f.violations_of(AgRuleId::AgDoc002);
    assert_eq!(v.len(), 2, "{v:?}");
}

#[test]
fn doc002_extra_file_in_vendored_skill_dir_fails() {
    let f = Fixture::new();
    stage_vendored_demo(&f, Some(DEMO_SKILL_HASH));
    // An unregistered file inside the skill dir breaks the folder hash:
    // the copy is no longer the locked artifact (aude-skills#322 T01).
    f.stage(".agents/skills/demo/extra.txt", "self-made\n");
    let v = f.violations_of(AgRuleId::AgDoc002);
    assert_eq!(v.len(), 2, "{v:?}");
}

#[test]
fn doc002_self_made_skills_dir_copy_fails() {
    let f = Fixture::new();
    // Same shape, but the skill is absent from the lock: a self-made
    // duplicate is not a vendored artifact.
    f.stage("README.md", "# Project\n");
    f.stage(".agents/skills/selfmade/README.md", "# Project\n");
    f.stage("skills-lock.json", "{\"version\":2,\"skills\":{}}\n");
    let v = f.violations_of(AgRuleId::AgDoc002);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].file, ".agents/skills/selfmade/README.md");
}

#[test]
fn doc002_binary_reports_structured_violation_and_nonzero_exit() {
    let f = Fixture::new();
    f.stage("docs/adr/notes.md", "# notes\n");
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-DOC-002"
            && v["severity"] == "error"
            && v["file"] == "docs/adr/notes.md"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("onboarding")),
        "{parsed}"
    );
}

// ---- AG-DOC-001 (issue #124) ----

/// Baseline pointer-style AGENTS.md (33 bytes).
const AGENTS_BASE: &str = "# Agent Contract\n\nPointers only.\n";

/// ~600 bytes of always-on prose growth, above the norm's regression
/// threshold max(10% of baseline, 512 bytes).
fn over_budget_agents() -> String {
    format!(
        "{AGENTS_BASE}\n## Extra always-on prose\n\n{}\n",
        "Always-on context should stay pointer-sized. ".repeat(12)
    )
}

#[test]
fn doc001_growth_over_threshold_hints_as_warning() {
    let f = Fixture::new();
    f.stage("AGENTS.md", AGENTS_BASE);
    f.commit_all("base");
    f.stage("AGENTS.md", &over_budget_agents());
    let v = f.violations_of(AgRuleId::AgDoc001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].severity, ag::Severity::Warning);
    assert!(!v[0].required());
    assert!(v[0].message.contains("context budget hint"), "{v:?}");
}

#[test]
fn doc001_small_growth_and_unchanged_files_pass() {
    // Unchanged vs HEAD.
    let f = Fixture::new();
    f.stage("AGENTS.md", AGENTS_BASE);
    f.commit_all("base");
    f.stage("AGENTS.md", AGENTS_BASE);
    assert!(f.violations_of(AgRuleId::AgDoc001).is_empty());
    // Small growth stays below max(10% of baseline, 512 bytes).
    let grown = format!("{AGENTS_BASE}{}", "x".repeat(100));
    f.stage("AGENTS.md", &grown);
    assert!(f.violations_of(AgRuleId::AgDoc001).is_empty());
}

#[test]
fn doc001_new_always_on_file_follows_the_norms_growth_model() {
    // A newly tracked always-on file has a 0-byte HEAD baseline, so its
    // whole size is growth per the norm's formula.
    let over = Fixture::new();
    over.stage("AGENTS.md", &format!("{AGENTS_BASE}{}", "y".repeat(600)));
    assert_eq!(over.violations_of(AgRuleId::AgDoc001).len(), 1);
    // Below the 512-byte quantum: no hint.
    let under = Fixture::new();
    under.stage("AGENTS.md", &format!("{AGENTS_BASE}{}", "y".repeat(400)));
    assert!(under.violations_of(AgRuleId::AgDoc001).is_empty());
}

#[test]
fn doc001_hand_maintained_file_index_hints_with_line() {
    let f = Fixture::new();
    // Under the byte threshold, but a five-item repo-path index section.
    f.stage(
        "AGENTS.md",
        "# Agent Contract\n\n## Files\n\n- docs/architecture.md\n- docs/development.md\n- docs/troubleshooting.md\n- docs/security.md\n- docs/recovery.md\n",
    );
    let v = f.violations_of(AgRuleId::AgDoc001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].severity, ag::Severity::Warning);
    assert_eq!(v[0].line, Some(5), "{v:?}");
    assert!(v[0].message.contains("file-index"), "{v:?}");
}

#[test]
fn doc001_capability_table_and_pointer_links_pass() {
    let f = Fixture::new();
    // guard's own AGENTS.md shape: a table of capability -> Skill pointers
    // and isolated canonical-doc links are not a hand-maintained index.
    f.stage(
        "AGENTS.md",
        "# Agent Contract\n\n## Skills\n\n| delivery | `.agents/skills/github-delivery/SKILL.md` | Issue / PR |\n| recovery | `.agents/skills/agent-recovery/SKILL.md` | recovery |\n| quality | `.agents/skills/quality-gate/SKILL.md` | gates |\n| naming | `.agents/skills/code-naming/SKILL.md` | naming |\n| onboarding | `.agents/skills/onboarding/SKILL.md` | docs |\n\n## Pointers\n\n- implementation table: `docs/rule-catalog.md`\n",
    );
    assert!(f.violations_of(AgRuleId::AgDoc001).is_empty());
}

#[test]
fn doc001_waiver_declaration_for_warning_rule_violates() {
    let f = Fixture::new();
    f.stage("AGENTS.md", &over_budget_agents());
    f.stage("mise.toml", MISE_TOML);
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-DOC-001\"\n    reason: hint is advisory\n    issue: \"rebuildup/guard#124\"\n    expires: \"2027-03-31\"\n",
        ),
    );
    let out = f.audit(None);
    // Warning rules are N/A (warning): declaring the waiver is a violation
    // and the hint is not suppressed.
    assert!(out.violations.iter().any(
        |v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("does not allow waivers")
    ));
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgDoc001)
    );
}

#[test]
fn doc001_binary_reports_warning_with_zero_exit() {
    let f = Fixture::new();
    f.stage("AGENTS.md", &over_budget_agents());
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage("mise.toml", MISE_TOML);
    f.stage("quality-profile.yaml", &profile(LANES_OK, ""));
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(out.status.success(), "advisory hints keep exit code 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(true));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-DOC-001"
            && v["severity"] == "warning"
            && v["file"] == "AGENTS.md"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("policy-evaluation")),
        "{parsed}"
    );
}

// ---- AG-PORT-001 (issue #124) ----

const FIX_HOME_PATH: &str = concat!("/ho", "me/alice/dev/leaked.txt");
const FIX_USERS_PATH: &str = concat!("/Us", "ers/bob/work/leaked.rs");
const FIX_WINDOWS_PATH: &str = concat!("C:", "\\Us", "ers\\carol\\leaked.cfg");

const VALID_WAIVER_PORT001: &str = "  - rule_id: \"AG-PORT-001\"\n    reason: intentional fixture string in a portability test\n    issue: \"rebuildup/guard#124\"\n    expires: \"2027-03-31\"\n";
const EXPIRED_WAIVER_PORT001: &str = "  - rule_id: \"AG-PORT-001\"\n    reason: intentional fixture string in a portability test\n    issue: \"rebuildup/guard#124\"\n    expires: \"2026-12-17\"\n";

#[test]
fn port001_personal_absolute_paths_fail() {
    let f = Fixture::new();
    f.stage(
        "src/config.rs",
        &format!("// config\nroot = {FIX_HOME_PATH}\n"),
    );
    f.stage("scripts/run.sh", &format!("cd {FIX_USERS_PATH}\n"));
    f.stage(
        ".github/workflows/ci.yml",
        &format!("jobs:\n  x:\n    steps:\n      - run: dir {FIX_WINDOWS_PATH}\n"),
    );
    let v = f.violations_of(AgRuleId::AgPort001);
    assert_eq!(v.len(), 3, "{v:?}");
    assert!(v.iter().all(|x| x.severity == ag::Severity::Error));
    assert!(v.iter().all(|x| x.required()));
    let by_file = |name: &str| {
        v.iter()
            .find(|x| x.file == name)
            .unwrap_or_else(|| panic!("missing {name} in {v:?}"))
    };
    assert_eq!(by_file("src/config.rs").line, Some(2));
    assert_eq!(by_file("scripts/run.sh").line, Some(1));
    assert_eq!(by_file(".github/workflows/ci.yml").line, Some(4));
    // Masked reporting: the matched path text never appears in messages.
    assert!(v.iter().all(|x| !x.message.contains("alice")));
    assert!(v.iter().all(|x| !x.message.contains("carol")));
}

#[test]
fn port001_portable_and_system_paths_pass() {
    let f = Fixture::new();
    f.stage(
        "src/main.rs",
        "bin = /usr/local/bin\nshrug = /homeless/shelter\ntilde = ~/notes\nanchor = /Users\nhome = /home\n",
    );
    f.stage(
        ".github/workflows/ci.yml",
        "jobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: mise run validate:fast\n",
    );
    assert!(f.violations_of(AgRuleId::AgPort001).is_empty());
}

#[test]
fn port001_markdown_documentation_is_out_of_scope() {
    let f = Fixture::new();
    // Registry target: "Tracked source, configs, workflows, tests". Prose
    // documentation must be able to name the pattern shapes (see this
    // repository's docs/rule-catalog.md).
    f.stage(
        "docs/guide.md",
        &format!("never write {FIX_HOME_PATH} in code\n"),
    );
    f.stage("AGENTS.md", &format!("no {FIX_USERS_PATH} here\n"));
    assert!(f.violations_of(AgRuleId::AgPort001).is_empty());
}

#[test]
fn port001_committed_artifact_classes_are_out_of_scope() {
    // guard#146: captured evidence, vendored trees, and Pen design
    // documents legitimately embed the capturing machine's paths; the
    // registry targets source / configs / workflows / tests.
    let f = Fixture::new();
    for path in [
        "vendor/cpui/src/lib.rs",
        "docs/design/evidence/review/run.log",
        "harness/story/evidence/web/ui/state.json",
        "docs/design/mockups/hoxay-shell.pen",
    ] {
        f.stage(path, &format!("captured = {FIX_HOME_PATH}\n"));
    }
    assert!(
        f.violations_of(AgRuleId::AgPort001).is_empty(),
        "artifact classes must not flag"
    );
    // Real source leaks still flag next to the exempt artifacts.
    f.stage("src/config.rs", &format!("root = {FIX_HOME_PATH}\n"));
    let v = f.violations_of(AgRuleId::AgPort001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].file, "src/config.rs");
}

#[test]
fn port001_valid_waiver_suppresses() {
    let f = Fixture::new();
    f.stage("src/config.rs", &format!("root = {FIX_HOME_PATH}\n"));
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, VALID_WAIVER_PORT001),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgPort001),
        "{:?}",
        out.violations
    );
}

#[test]
fn port001_expired_waiver_does_not_suppress_and_violates() {
    let f = Fixture::new();
    f.stage("src/config.rs", &format!("root = {FIX_HOME_PATH}\n"));
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, EXPIRED_WAIVER_PORT001),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgPort001)
    );
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

#[test]
fn port001_binary_reports_structured_violation_and_nonzero_exit() {
    let f = Fixture::new();
    f.stage("src/config.rs", &format!("root = {FIX_HOME_PATH}\n"));
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-PORT-001"
            && v["severity"] == "error"
            && v["file"] == "src/config.rs"
            && v["line"] == 1
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("onboarding")),
        "{parsed}"
    );
}

// ---- AG-PORT-001 evidence roots (guard#160/#169, aude-skills#322) ----
//
// A declared root is not a bare prefix and not a self-declared hash
// list: `prefix` must be a directory boundary outside the execution
// surface, and the `.config/` manifest must prove provenance — `as_of`
// names the capture commit, `files` must equal that commit's tree under
// the prefix, and `generator` pins a tracked producer contract. Only
// captured-output-class files whose index oid matches are exempt;
// source/config/workflow/test material stays scanned, and content that
// was never committed cannot be registered at all.

const EVIDENCE_PREFIX: &str = "docs/verification/";
const EVIDENCE_MANIFEST: &str = ".config/evidence-manifests/verification.json";
const EVIDENCE_GENERATOR: &str = "scripts/check/repo/evidence-manifest.mjs";

/// `git ls-tree -r <sha> -- <prefix>` as a path → blob oid map (the same
/// shape the guard-side provenance check verifies).
fn tree_files(f: &Fixture, sha: &str, prefix: &str) -> serde_json::Map<String, serde_json::Value> {
    let out = Command::new("git")
        .args(["ls-tree", "-r", sha, "--", prefix])
        .current_dir(&f.root)
        .output()
        .unwrap();
    assert!(out.status.success());
    let mut map = serde_json::Map::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let (meta, path) = line.split_once('\t').unwrap();
        let oid = meta.split_whitespace().nth(2).unwrap();
        map.insert(path.to_string(), serde_json::json!(oid));
    }
    map
}

/// Stage the producer contract file and return its index blob id.
fn stage_generator(f: &Fixture) -> String {
    f.stage(EVIDENCE_GENERATOR, "// evidence manifest generator\n");
    f.staged_oid(EVIDENCE_GENERATOR)
}

/// Stage `.config/evidence-roots.json` declaring `prefix`.
fn stage_evidence_config(f: &Fixture, prefix: &str) {
    f.stage(
        ".config/evidence-roots.json",
        &serde_json::json!({
            "roots": [{
                "prefix": prefix,
                "reason": "immutable issue-closure evidence",
                "manifest": EVIDENCE_MANIFEST,
            }]
        })
        .to_string(),
    );
}

/// Stage a schema-v2 manifest whose `files` equal the `as_of` tree under
/// the prefix and whose `generator` pins `generator_oid`.
fn stage_evidence_root(f: &Fixture, as_of: &str, generator_oid: &str) {
    stage_evidence_manifest(
        f,
        &serde_json::json!({
            "schema_version": 2,
            "root": EVIDENCE_PREFIX,
            "generator": {"path": EVIDENCE_GENERATOR, "oid": generator_oid},
            "as_of": as_of,
            "files": tree_files(f, as_of, EVIDENCE_PREFIX),
        }),
    );
    stage_evidence_config(f, EVIDENCE_PREFIX);
}

/// Stage a caller-supplied manifest JSON verbatim.
fn stage_evidence_manifest(f: &Fixture, manifest: &serde_json::Value) {
    f.stage(EVIDENCE_MANIFEST, &manifest.to_string());
}

#[test]
fn port001_registered_evidence_artifacts_are_exempt() {
    let f = Fixture::new();
    let artifact = "docs/verification/issue-1/evidence.json";
    f.stage(artifact, &format!("captured = {FIX_HOME_PATH}\n"));
    f.commit_all("capture evidence");
    let as_of = f.head_sha();
    let goid = stage_generator(&f);
    stage_evidence_root(&f, &as_of, &goid);
    assert!(
        f.violations_of(AgRuleId::AgPort001).is_empty(),
        "registered artifacts must not flag"
    );
}

#[test]
fn port001_unregistered_or_mismatched_artifacts_stay_scanned() {
    let f = Fixture::new();
    let registered = "docs/verification/issue-1/evidence.json";
    let mutated = "docs/verification/issue-3/mutated.json";
    f.stage(registered, &format!("captured = {FIX_HOME_PATH}\n"));
    f.stage(mutated, "v1 = clean\n");
    f.commit_all("capture evidence");
    let as_of = f.head_sha();
    // A self-made file under the prefix committed after the capture
    // point: it is in no `as_of` tree, so it cannot be registered.
    f.stage(
        "docs/verification/issue-2/self-made.json",
        &format!("leak = {FIX_USERS_PATH}\n"),
    );
    // A registered path whose staged content changed after the capture:
    // the index oid no longer matches the manifest oid.
    f.stage(mutated, &format!("v2 = {FIX_HOME_PATH}\n"));
    let goid = stage_generator(&f);
    stage_evidence_root(&f, &as_of, &goid);
    let v = f.violations_of(AgRuleId::AgPort001);
    let files: Vec<&str> = v.iter().map(|x| x.file.as_str()).collect();
    assert!(
        files.contains(&"docs/verification/issue-2/self-made.json"),
        "{v:?}"
    );
    assert!(files.contains(&mutated), "{v:?}");
    assert!(!files.contains(&registered), "{v:?}");
}

#[test]
fn port001_source_file_under_root_stays_scanned() {
    // guard#169: a provenance-verified registration never exempts
    // producer material. A committed generator script under the prefix
    // is registered (its bytes match `as_of`) yet still scanned.
    let f = Fixture::new();
    let script = "docs/verification/gen.py";
    f.stage(script, &format!("path = {FIX_HOME_PATH}\n"));
    f.commit_all("add generator capture");
    let as_of = f.head_sha();
    let goid = stage_generator(&f);
    stage_evidence_root(&f, &as_of, &goid);
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(v.iter().any(|x| x.file == script), "{v:?}");
}

#[test]
fn port001_unrelated_new_registration_is_rejected() {
    // guard#169: registering content that exists in no `as_of` tree —
    // even with a correct-looking self-computed oid — fails the
    // manifest and the file stays scanned.
    let f = Fixture::new();
    let artifact = "docs/verification/issue-1/evidence.json";
    f.stage(artifact, &format!("captured = {FIX_HOME_PATH}\n"));
    f.commit_all("capture evidence");
    let as_of = f.head_sha();
    let fresh = "docs/verification/issue-9/new-capture.json";
    f.stage(fresh, &format!("leak = {FIX_USERS_PATH}\n"));
    let goid = stage_generator(&f);
    let mut files = tree_files(&f, &as_of, EVIDENCE_PREFIX);
    files.insert(fresh.to_string(), serde_json::json!(f.staged_oid(fresh)));
    stage_evidence_manifest(
        &f,
        &serde_json::json!({
            "schema_version": 2,
            "root": EVIDENCE_PREFIX,
            "generator": {"path": EVIDENCE_GENERATOR, "oid": goid},
            "as_of": as_of,
            "files": files,
        }),
    );
    stage_evidence_config(&f, EVIDENCE_PREFIX);
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(v.iter().any(|x| x.file == EVIDENCE_MANIFEST), "{v:?}");
    assert!(v.iter().any(|x| x.file == fresh), "{v:?}");
}

#[test]
fn port001_fake_or_unpinned_generator_fails_closed() {
    // guard#169: the producer must be a tracked file whose index oid
    // matches the pin — a name string or a fabricated path is not
    // provenance.
    let f = Fixture::new();
    let artifact = "docs/verification/issue-1/evidence.json";
    f.stage(artifact, &format!("captured = {FIX_HOME_PATH}\n"));
    f.commit_all("capture evidence");
    let as_of = f.head_sha();
    let goid = stage_generator(&f);
    // Wrong oid: the pinned contract is not the committed producer.
    stage_evidence_manifest(
        &f,
        &serde_json::json!({
            "schema_version": 2,
            "root": EVIDENCE_PREFIX,
            "generator": {"path": EVIDENCE_GENERATOR, "oid": "0".repeat(40)},
            "as_of": as_of,
            "files": tree_files(&f, &as_of, EVIDENCE_PREFIX),
        }),
    );
    stage_evidence_config(&f, EVIDENCE_PREFIX);
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(v.iter().any(|x| x.file == EVIDENCE_MANIFEST), "{v:?}");
    assert!(v.iter().any(|x| x.file == artifact), "{v:?}");
    let _ = goid;

    // Untracked generator path.
    let f = Fixture::new();
    f.stage(artifact, &format!("captured = {FIX_HOME_PATH}\n"));
    f.commit_all("capture evidence");
    let as_of = f.head_sha();
    stage_evidence_manifest(
        &f,
        &serde_json::json!({
            "schema_version": 2,
            "root": EVIDENCE_PREFIX,
            "generator": {"path": "scripts/does-not-exist.mjs", "oid": "0".repeat(40)},
            "as_of": as_of,
            "files": tree_files(&f, &as_of, EVIDENCE_PREFIX),
        }),
    );
    stage_evidence_config(&f, EVIDENCE_PREFIX);
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(v.iter().any(|x| x.file == EVIDENCE_MANIFEST), "{v:?}");
    assert!(v.iter().any(|x| x.file == artifact), "{v:?}");
}

#[test]
fn port001_as_of_outside_history_fails_closed() {
    // guard#169: `as_of` must be an ancestor of HEAD. A fabricated
    // parentless commit resolves but is not part of this history.
    let f = Fixture::new();
    let artifact = "docs/verification/issue-1/evidence.json";
    f.stage(artifact, &format!("captured = {FIX_HOME_PATH}\n"));
    f.commit_all("capture evidence");
    let head = f.head_sha();
    let side = Command::new("git")
        .args(["commit-tree", &format!("{head}^{{tree}}"), "-m", "side"])
        .current_dir(&f.root)
        .output()
        .unwrap();
    assert!(side.status.success());
    let side_sha = String::from_utf8_lossy(&side.stdout).trim().to_string();
    let goid = stage_generator(&f);
    stage_evidence_manifest(
        &f,
        &serde_json::json!({
            "schema_version": 2,
            "root": EVIDENCE_PREFIX,
            "generator": {"path": EVIDENCE_GENERATOR, "oid": goid},
            "as_of": side_sha,
            "files": tree_files(&f, &head, EVIDENCE_PREFIX),
        }),
    );
    stage_evidence_config(&f, EVIDENCE_PREFIX);
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(v.iter().any(|x| x.file == EVIDENCE_MANIFEST), "{v:?}");
    assert!(v.iter().any(|x| x.file == artifact), "{v:?}");
}

#[test]
fn port001_execution_surface_and_boundary_prefixes_are_rejected() {
    // `src/` overlaps the execution surface: the config itself is a
    // violation and the source file stays scanned.
    let f = Fixture::new();
    f.stage("src/config.rs", &format!("root = {FIX_HOME_PATH}\n"));
    f.stage(
        ".config/evidence-roots.json",
        &serde_json::json!({
            "roots": [{
                "prefix": "src/",
                "reason": "sneaky",
                "manifest": EVIDENCE_MANIFEST,
            }]
        })
        .to_string(),
    );
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(v.iter().any(|x| x.file == "src/config.rs"), "{v:?}");
    assert!(
        v.iter().any(|x| x.file == ".config/evidence-roots.json"),
        "{v:?}"
    );

    // `docs/ver` is not a directory boundary and must fail closed.
    let f = Fixture::new();
    f.stage(
        "docs/verification/evidence.json",
        &format!("captured = {FIX_HOME_PATH}\n"),
    );
    f.stage(
        ".config/evidence-roots.json",
        &serde_json::json!({
            "roots": [{
                "prefix": "docs/ver",
                "reason": "boundary escape",
                "manifest": EVIDENCE_MANIFEST,
            }]
        })
        .to_string(),
    );
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(
        v.iter().any(|x| x.file == ".config/evidence-roots.json"),
        "{v:?}"
    );
    assert!(
        v.iter()
            .any(|x| x.file == "docs/verification/evidence.json"),
        "{v:?}"
    );
}

#[test]
fn port001_missing_or_malformed_manifest_fails_closed() {
    // Manifest absent from the index: the root exempts nothing.
    let f = Fixture::new();
    let artifact = "docs/verification/issue-1/evidence.json";
    f.stage(artifact, &format!("captured = {FIX_HOME_PATH}\n"));
    f.stage(
        ".config/evidence-roots.json",
        &serde_json::json!({
            "roots": [{
                "prefix": EVIDENCE_PREFIX,
                "reason": "immutable issue-closure evidence",
                "manifest": EVIDENCE_MANIFEST,
            }]
        })
        .to_string(),
    );
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(v.iter().any(|x| x.file == EVIDENCE_MANIFEST), "{v:?}");
    assert!(v.iter().any(|x| x.file == artifact), "{v:?}");

    // Manifest whose root disagrees with the declared prefix.
    let f = Fixture::new();
    let artifact = "docs/verification/issue-1/evidence.json";
    f.stage(artifact, &format!("captured = {FIX_HOME_PATH}\n"));
    stage_evidence_manifest(
        &f,
        &serde_json::json!({
            "schema_version": 2,
            "root": "docs/migration/",
            "generator": {"path": EVIDENCE_GENERATOR, "oid": "0".repeat(40)},
            "as_of": "HEAD",
            "files": {},
        }),
    );
    stage_evidence_config(&f, EVIDENCE_PREFIX);
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(v.iter().any(|x| x.file == EVIDENCE_MANIFEST), "{v:?}");
    assert!(v.iter().any(|x| x.file == artifact), "{v:?}");

    // Schema v1 manifest (pre-guard#169 shape) is malformed: fail closed.
    let f = Fixture::new();
    f.stage(artifact, &format!("captured = {FIX_HOME_PATH}\n"));
    let oid = f.staged_oid(artifact);
    let entries: serde_json::Map<String, serde_json::Value> =
        [(artifact.to_string(), serde_json::json!(oid))]
            .into_iter()
            .collect();
    f.stage(
        EVIDENCE_MANIFEST,
        &serde_json::json!({
            "root": EVIDENCE_PREFIX,
            "generator": "g",
            "files": entries,
        })
        .to_string(),
    );
    stage_evidence_config(&f, EVIDENCE_PREFIX);
    let v = f.violations_of(AgRuleId::AgPort001);
    assert!(v.iter().any(|x| x.file == EVIDENCE_MANIFEST), "{v:?}");
    assert!(v.iter().any(|x| x.file == artifact), "{v:?}");
}

// ---- AG-GATE-003 / AG-TEST-001 (issue #123) ----
//
// Trigger literals are assembled from fragments at runtime so that this
// test file — itself an AG-GATE-003 scan target (it lives under `tests/`) —
// contains no contiguous false-green pattern (same rationale as
// PAT_GITHUB_PAT above).

const PAT_OR_TRUE: &str = concat!("|| ", "true");
const PAT_OR_COLON: &str = concat!("|| ", ":");
const PAT_SEMI_EXIT0: &str = concat!("; ", "exit 0");
const PAT_PASS_NO_TESTS: &str = concat!("--passWithNo", "Tests");
const PAT_DOT_ONLY: &str = concat!(".on", "ly(");

/// A minimal PR workflow whose validation step swallows failures.
fn gate003_workflow(tail: &str) -> String {
    format!(
        "name: validate\non:\n  pull_request:\njobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n      - run: mise run validate:fast{tail}\n"
    )
}

#[test]
fn gate003_workflow_exit_swallow_fails_with_line() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        &gate003_workflow(&format!(" {PAT_OR_TRUE}")),
    );
    let v = f.violations_of(AgRuleId::AgGate003);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].file, ".github/workflows/ci.yml");
    assert_eq!(v[0].line, Some(8));
    assert_eq!(v[0].severity.as_str(), "error");
    assert!(v[0].required());
    assert!(v[0].remediation_ref.contains("gate-honesty"), "{v:?}");
}

#[test]
fn gate003_yaml_extension_workflows_are_scanned_too() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yaml",
        &gate003_workflow(&format!(" {PAT_OR_TRUE}")),
    );
    assert_eq!(f.violations_of(AgRuleId::AgGate003).len(), 1);
}

#[test]
fn gate003_shell_and_mise_patterns_fail_with_lines() {
    let f = Fixture::new();
    f.stage(
        "scripts/ci.sh",
        &format!("make check{PAT_SEMI_EXIT0}\nupload {PAT_OR_COLON}\n"),
    );
    f.stage(
        "mise.toml",
        &format!("[tasks.ci]\nrun = \"mise run build{PAT_SEMI_EXIT0}\"\n"),
    );
    let v = f.violations_of(AgRuleId::AgGate003);
    assert_eq!(v.len(), 3, "{v:?}");
    assert!(
        v.iter()
            .any(|v| v.file == "scripts/ci.sh" && v.line == Some(1))
    );
    assert!(
        v.iter()
            .any(|v| v.file == "scripts/ci.sh" && v.line == Some(2))
    );
    assert!(v.iter().any(|v| v.file == "mise.toml" && v.line == Some(2)));
}

#[test]
fn gate003_pass_with_no_tests_and_focused_leftovers_fail() {
    let f = Fixture::new();
    f.stage(
        "tests/e2e/app.spec.ts",
        &format!(
            "exec(\"vitest {PAT_PASS_NO_TESTS}\")\nit{PAT_DOT_ONLY}\"only this\", () => {{}});\n"
        ),
    );
    let v = f.violations_of(AgRuleId::AgGate003);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().all(|v| v.file == "tests/e2e/app.spec.ts"));
    assert_eq!(v[0].line, Some(1));
    assert_eq!(v[1].line, Some(2));
}

#[test]
fn gate003_comment_lines_and_unrelated_prose_pass() {
    let f = Fixture::new();
    f.stage(
        "scripts/ci.sh",
        &format!("# {PAT_OR_TRUE} is forbidden\nupload && verify\n"),
    );
    f.stage(
        "README.md",
        &format!("The phrase {PAT_OR_TRUE} appears in prose.\n"),
    );
    assert!(f.violations_of(AgRuleId::AgGate003).is_empty());
}

#[test]
fn gate003_semi_exit0_is_not_flagged_inside_test_files() {
    // Documented narrow reading: the `exit 0`-suffix pattern is flagged only
    // on the validation-step carriers (workflows, shell scripts, mise.toml);
    // test files hold fixture stub scripts that legitimately end with
    // explicit exit codes.
    let f = Fixture::new();
    f.stage(
        "tests/stub.sh.rs",
        &format!("echo Version: 9.9.9{PAT_SEMI_EXIT0}\n"),
    );
    assert!(f.violations_of(AgRuleId::AgGate003).is_empty());
}

#[test]
fn gate003_or_colon_fails_in_workflow() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        &gate003_workflow(&format!(" {PAT_OR_COLON}")),
    );
    assert_eq!(f.violations_of(AgRuleId::AgGate003).len(), 1);
}

#[test]
fn gate003_valid_waiver_suppresses_and_expired_does_not() {
    let waiver = |expires: &str| {
        format!(
            "  - rule_id: \"AG-GATE-003\"\n    reason: legacy release script swallows failures\n    issue: \"rebuildup/guard#123\"\n    expires: \"{expires}\"\n"
        )
    };
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        &gate003_workflow(&format!(" {PAT_OR_TRUE}")),
    );
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, &waiver("2027-03-31")),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgGate003),
        "{:?}",
        out.violations
    );

    let f2 = Fixture::new();
    f2.stage(
        ".github/workflows/ci.yml",
        &gate003_workflow(&format!(" {PAT_OR_TRUE}")),
    );
    f2.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, &waiver("2026-12-17")),
    );
    f2.stage("mise.toml", MISE_TOML);
    let out2 = f2.audit(None);
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgGate003)
    );
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

#[test]
fn gate003_non_string_approval_binding_does_not_suppress() {
    for value in ["42", "[]", "null"] {
        let f = Fixture::new();
        f.stage(
            ".github/workflows/ci.yml",
            &gate003_workflow(&format!(" {PAT_OR_TRUE}")),
        );
        let waiver = format!(
            "  - rule_id: \"AG-GATE-003\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-03-31\"\n    approved_change_sha256: {value}\n"
        );
        f.stage("quality-profile.yaml", &profile(LANES_OK, &waiver));
        f.stage("mise.toml", MISE_TOML);
        let out = f.audit(None);
        assert!(
            out.violations
                .iter()
                .any(|v| v.rule_id == AgRuleId::AgGate003),
            "{value}: {:?}",
            out.violations
        );
        assert!(
            out.violations.iter().any(|v| {
                v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("approved_change_sha256")
            }),
            "{value}: {:?}",
            out.violations
        );
    }
}

// ---- AG-WAIVER-001 `paths:` scoping (issue #165) ----

const WAIVER_GATE003_PATHS: &str = "  - rule_id: \"AG-GATE-003\"\n    reason: probe scripts swallow expected failures\n    issue: \"rebuildup/guard#165\"\n    expires: \"2027-03-31\"\n    paths:\n      - \"scripts/**\"\n";

#[test]
fn gate003_paths_scoped_waiver_suppresses_only_matching_files() {
    let f = Fixture::new();
    f.stage("scripts/ci.sh", &format!("upload {PAT_OR_TRUE}\n"));
    f.stage(
        ".github/workflows/ci.yml",
        &gate003_workflow(&format!(" {PAT_OR_TRUE}")),
    );
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, WAIVER_GATE003_PATHS),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    let v: Vec<_> = out
        .violations
        .iter()
        .filter(|v| v.rule_id == AgRuleId::AgGate003)
        .collect();
    assert_eq!(v.len(), 1, "{:?}", out.violations);
    assert_eq!(v[0].file, ".github/workflows/ci.yml");
}

#[test]
fn gate003_paths_glob_star_does_not_cross_separator() {
    // `*` stays inside one path segment; `**` crosses directories.
    let f = Fixture::new();
    f.stage("scripts/ci.sh", &format!("upload {PAT_OR_TRUE}\n"));
    f.stage("scripts/sub/deep.sh", &format!("upload {PAT_OR_TRUE}\n"));
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-GATE-003\"\n    reason: top-level probe scripts only\n    issue: \"rebuildup/guard#165\"\n    expires: \"2027-03-31\"\n    paths:\n      - \"scripts/*\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    let v: Vec<_> = out
        .violations
        .iter()
        .filter(|v| v.rule_id == AgRuleId::AgGate003)
        .collect();
    assert_eq!(v.len(), 1, "{:?}", out.violations);
    assert_eq!(v[0].file, "scripts/sub/deep.sh");
}

#[test]
fn gate003_paths_non_matching_suppresses_nothing_without_violation() {
    let f = Fixture::new();
    f.stage("scripts/ci.sh", &format!("upload {PAT_OR_TRUE}\n"));
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-GATE-003\"\n    reason: scoped elsewhere\n    issue: \"rebuildup/guard#165\"\n    expires: \"2027-03-31\"\n    paths:\n      - \"other/**\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgGate003 && v.file == "scripts/ci.sh"),
        "{:?}",
        out.violations
    );
    assert!(
        !out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001),
        "{:?}",
        out.violations
    );
}

#[test]
fn waiver001_malformed_paths_fail_closed() {
    for (label, paths_yaml) in [
        ("non-sequence", "    paths: \"scripts/**\"\n"),
        ("empty list", "    paths: []\n"),
        ("non-string entry", "    paths:\n      - 42\n"),
        ("empty pattern", "    paths:\n      - \"  \"\n"),
        ("invalid glob", "    paths:\n      - \"[unclosed\"\n"),
    ] {
        let f = Fixture::new();
        f.stage("scripts/ci.sh", &format!("upload {PAT_OR_TRUE}\n"));
        f.stage(
            "quality-profile.yaml",
            &profile(
                LANES_OK,
                &format!(
                    "  - rule_id: \"AG-GATE-003\"\n    reason: scoped\n    issue: \"rebuildup/guard#165\"\n    expires: \"2027-03-31\"\n{paths_yaml}"
                ),
            ),
        );
        f.stage("mise.toml", MISE_TOML);
        let out = f.audit(None);
        assert!(
            out.violations
                .iter()
                .any(|v| v.rule_id == AgRuleId::AgGate003 && v.file == "scripts/ci.sh"),
            "{label}: violation must remain, {:?}",
            out.violations
        );
        assert!(
            out.violations
                .iter()
                .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("paths")),
            "{label}: expected AG-WAIVER-001 paths diagnostic, {:?}",
            out.violations
        );
    }
}

// ---- AG-TEST-001 (advisory warnings, issue #123) ----

#[test]
fn test001_mock_heavy_integration_file_warns_without_boundary_evidence() {
    let f = Fixture::new();
    f.stage(
        "tests/integration/api.spec.ts",
        "import { vi } from 'vitest';\nvi.mock('@/api', () => ({ get: jest.fn() }));\nconst srv = await import('@/api');\n",
    );
    let out = f.audit(None);
    let w: Vec<_> = out
        .violations
        .iter()
        .filter(|v| v.rule_id == AgRuleId::AgTest001)
        .collect();
    assert_eq!(w.len(), 1, "{:?}", out.violations);
    assert_eq!(w[0].severity.as_str(), "warning");
    assert!(!w[0].required());
    assert_eq!(w[0].file, "tests/integration/api.spec.ts");
    assert_eq!(w[0].line, None);
    assert_eq!(
        w[0].remediation_ref,
        "aude-skills/skills/quality-gate/SKILL.md"
    );
}

#[test]
fn test001_mock_heavy_with_boundary_call_evidence_passes() {
    let f = Fixture::new();
    f.stage(
        "tests/integration/api.spec.ts",
        "import { vi } from 'vitest';\nvi.mock('@/auth');\nconst res = await fetch('/api/health');\n",
    );
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgTest001),
        "{:?}",
        out.violations
    );
}

#[test]
fn test001_out_of_scope_test_files_are_not_hinted() {
    let f = Fixture::new();
    f.stage(
        "tests/unit/api.spec.ts",
        "import { vi } from 'vitest';\nvi.mock('@/api');\n",
    );
    assert!(
        f.audit(None)
            .violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgTest001)
    );
}

#[test]
fn test001_assertionless_block_warns_at_declaration_line() {
    let f = Fixture::new();
    f.stage(
        "tests/e2e/flow.spec.ts",
        "it('loads without crashing', async () => {\n  const out = await load();\n  log(out);\n});\n\nit('asserts the result', () => {\n  expect(1).toBe(1);\n});\n",
    );
    let out = f.audit(None);
    let w: Vec<_> = out
        .violations
        .iter()
        .filter(|v| v.rule_id == AgRuleId::AgTest001)
        .collect();
    assert_eq!(w.len(), 1, "{:?}", out.violations);
    assert_eq!(w[0].line, Some(1));
    assert!(w[0].message.contains("no assertion"));
}

#[test]
fn test001_rust_test_without_assertion_warns() {
    let f = Fixture::new();
    f.stage(
        "tests/contract/quiet.rs",
        "#[test]\nfn quiet_case() {\n  log(1);\n}\n\n#[test]\nfn loud_case() {\n  assert_eq!(1, 1);\n}\n",
    );
    let w = f.violations_of(AgRuleId::AgTest001);
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!(w[0].line, Some(1));
}

#[test]
fn test001_empty_catch_warns_with_line() {
    let f = Fixture::new();
    f.stage(
        "tests/contract/api.test.ts",
        "try {\n  run();\n} catch (e) {}\n",
    );
    let w = f.violations_of(AgRuleId::AgTest001);
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!(w[0].line, Some(3));
    assert!(w[0].message.contains("catch"));
}

#[test]
fn test001_waiver_is_not_allowed() {
    let f = Fixture::new();
    f.stage(
        "tests/integration/api.spec.ts",
        "import { vi } from 'vitest';\nvi.mock('@/api');\n",
    );
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-TEST-001\"\n    reason: mock-only legacy suite\n    issue: \"rebuildup/guard#123\"\n    expires: \"2027-03-31\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    // The hint itself is still reported: warnings are not waiver-eligible.
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgTest001),
        "{:?}",
        out.violations
    );
    // Declaring the waiver is an AG-WAIVER-001 violation.
    assert!(out.violations.iter().any(
        |v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("does not allow waivers")
    ));
}

// ---- structured output through the real binary (issue #123) ----

#[test]
fn binary_check_reports_gate003_error_with_nonzero_exit() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        &gate003_workflow(&format!(" {PAT_OR_TRUE}")),
    );
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "must exit non-zero");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-GATE-003"
            && v["severity"] == "error"
            && v["file"] == ".github/workflows/ci.yml"
            && v["line"] == 8
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("gate-honesty")),
        "{parsed}"
    );
}

#[test]
fn binary_check_reports_test001_warning_with_zero_exit() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage(
        "tests/integration/api.spec.ts",
        "import { vi } from 'vitest';\nvi.mock('@/api');\n",
    );
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(out.status.success(), "warnings must keep exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(true));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-TEST-001"
            && v["severity"] == "warning"
            && v["file"] == "tests/integration/api.spec.ts"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("quality-gate/SKILL.md")),
        "{parsed}"
    );
}

// ---- AG-DEP-001 / AG-SEC-003 (issue #125, warning hints) ----

// Fixture trigger literals are assembled from fragments so this test file
// contains no contiguous high-risk pattern shape (AG-SEC-003 scans guard's
// own sources too; warning rules are never waiver-eligible).
const FIX_EVAL: &str = concat!("ev", "al(");
const FIX_INNER_HTML: &str = concat!("dangerouslySet", "InnerHTML");
const FIX_CHMOD: &str = concat!("chmod ", "777");
const FIX_NO_VERIFY: &str = concat!("--no-", "verify");
const FIX_HTTP: &str = concat!("ht", "tp://api.example.com/v1");
const FIX_HTTPS: &str = concat!("ht", "tps://api.example.com/v1");

/// Workflow that satisfies AG-CI-001/AG-CI-003/AG-CI-004 (router delegation,
/// concurrency, timeout, SHA-pinned Action, top-level permissions).
const CLEAN_WORKFLOW: &str = "\
name: router
on: [workflow_call]
permissions: read-all
concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  fast:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: mise run validate:fast
";

const MUTABLE_ACTION_WORKFLOW: &str = "\
name: ci
on: [push]
permissions: read-all
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@main
      - uses: actions/setup-node@master
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
";

#[test]
fn dep001_mise_latest_tool_version_warns() {
    let f = Fixture::new();
    f.stage(
        "mise.toml",
        "[tools]\nbun = \"latest\"\nrust = \"1.100.1\"\n",
    );
    let v = f.violations_of(AgRuleId::AgDep001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("latest"), "{v:?}");
    assert_eq!(v[0].line, Some(2));
    // Warning hint: advisory severity, never blocking.
    assert_eq!(v[0].severity, guard::checks::ag::Severity::Warning);
    assert!(!v[0].required());
}

#[test]
fn dep001_mise_pinned_tool_versions_pass() {
    let f = Fixture::new();
    f.stage("mise.toml", MISE_TOML);
    assert!(f.violations_for(None, AgRuleId::AgDep001).is_empty());
}

#[test]
fn dep001_missing_lockfile_warns() {
    let f = Fixture::new();
    f.stage("package.json", "{\"name\": \"x\"}");
    let v = f.violations_of(AgRuleId::AgDep001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("lockfile"), "{v:?}");

    let f2 = Fixture::new();
    f2.stage("package.json", "{\"name\": \"x\"}");
    f2.stage("bun.lock", "");
    assert!(f2.violations_for(None, AgRuleId::AgDep001).is_empty());
}

#[test]
fn dep001_cargo_manifest_without_lockfile_warns() {
    let f = Fixture::new();
    f.stage("Cargo.toml", "[package]\nname = \"x\"\n");
    let v = f.violations_of(AgRuleId::AgDep001);
    assert_eq!(v.len(), 1, "{v:?}");

    let f2 = Fixture::new();
    f2.stage("Cargo.toml", "[package]\nname = \"x\"\n");
    f2.stage("Cargo.lock", "# placeholder lock\n");
    assert!(f2.violations_for(None, AgRuleId::AgDep001).is_empty());
}

#[test]
fn dep001_nested_manifest_shares_root_lockfile() {
    let f = Fixture::new();
    f.stage("package.json", "{\"name\": \"x\"}");
    f.stage("packages/app/package.json", "{\"name\": \"app\"}");
    f.stage("bun.lock", "");
    assert!(f.violations_for(None, AgRuleId::AgDep001).is_empty());
}

#[test]
fn dep001_mutable_branch_action_warns() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci.yml", MUTABLE_ACTION_WORKFLOW);
    let v = f.violations_of(AgRuleId::AgDep001);
    let mutable: Vec<_> = v
        .iter()
        .filter(|x| x.message.contains("mutable branch"))
        .collect();
    assert_eq!(mutable.len(), 2, "{v:?}");
    assert_eq!(mutable[0].line, Some(9));
    assert_eq!(mutable[1].line, Some(10));
    assert!(mutable.iter().all(|x| !x.required()));
}

#[test]
fn dep001_clean_workflow_passes() {
    let f = Fixture::new();
    f.stage(".github/workflows/ci-router.yml", CLEAN_WORKFLOW);
    assert!(f.violations_for(None, AgRuleId::AgDep001).is_empty());
}

#[test]
fn dep001_missing_permissions_warns() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo ok\n",
    );
    let v = f.violations_of(AgRuleId::AgDep001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("permissions:"), "{v:?}");
}

#[test]
fn dep001_waiver_declaration_is_itself_a_violation() {
    let f = Fixture::new();
    f.stage("package.json", "{\"name\": \"x\"}");
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-DEP-001\"\n    reason: reproducibility handled elsewhere\n    issue: \"rebuildup/guard#125\"\n    expires: \"2027-03-31\"\n",
        ),
    );
    let out = f.audit(None);
    // Warning rules are "N/A (warning)" in the registry: declaring the
    // waiver is an AG-WAIVER-001 violation and suppresses nothing.
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001
                && v.message.contains("does not allow waivers")),
        "{:?}",
        out.violations
    );
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgDep001)
    );
}

#[test]
fn dep001_binary_reports_warning_with_zero_exit() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage("package.json", "{\"name\": \"x\"}");
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(out.status.success(), "warning hints keep exit code 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(true));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-DEP-001"
            && v["severity"] == "warning"
            && v["file"] == "package.json"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("security-maintenance")),
        "{parsed}"
    );
}

#[test]
fn sec003_risky_patterns_warn() {
    let f = Fixture::new();
    f.stage(
        "src/app.jsx",
        &format!("el.{FIX_INNER_HTML} = html;\nexport const run = () => {FIX_EVAL}code);\n"),
    );
    f.stage(
        "scripts/setup.sh",
        &format!("{FIX_CHMOD} /opt/app\ngit commit {FIX_NO_VERIFY} -m x\n"),
    );
    let v = f.violations_of(AgRuleId::AgSec003);
    assert_eq!(v.len(), 4, "{v:?}");
    assert!(
        v.iter()
            .all(|x| x.severity == guard::checks::ag::Severity::Warning)
    );
    assert!(v.iter().all(|x| !x.required()));
    assert!(
        v.iter()
            .all(|x| x.remediation_ref.contains("security-audit"))
    );
}

#[test]
fn sec003_plaintext_http_endpoint_warns_https_passes() {
    let f = Fixture::new();
    f.stage("src/client.go", &format!("let u = \"{FIX_HTTP}\";\n"));
    let v = f.violations_of(AgRuleId::AgSec003);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("http"), "{v:?}");

    let f2 = Fixture::new();
    f2.stage("src/client.go", &format!("let u = \"{FIX_HTTPS}\";\n"));
    assert!(f2.violations_for(None, AgRuleId::AgSec003).is_empty());
}

#[test]
fn sec003_clean_source_passes() {
    let f = Fixture::new();
    f.stage(
        "src/lib.ts",
        "export function add(a: number, b: number): number {\n  return a + b;\n}\n",
    );
    f.stage("scripts/build.sh", "cargo build --locked\n");
    assert!(f.violations_for(None, AgRuleId::AgSec003).is_empty());
}

#[test]
fn sec003_hook_bypass_is_scoped_out_of_test_infrastructure() {
    let f = Fixture::new();
    f.stage(
        "tests/fixture.sh",
        &format!("git commit {FIX_NO_VERIFY} -m x\n"),
    );
    // Non-test sources still report the pattern.
    let f2 = Fixture::new();
    f2.stage(
        "scripts/commit.sh",
        &format!("git commit {FIX_NO_VERIFY} -m x\n"),
    );
    let v2 = f2.violations_of(AgRuleId::AgSec003);
    assert_eq!(v2.len(), 1, "{v2:?}");
    // Comment lines are prose, not executable code.
    let f3 = Fixture::new();
    f3.stage(
        "docs/tool.sh",
        &format!("# never run `git commit {FIX_NO_VERIFY}`\n"),
    );
    assert!(f3.violations_for(None, AgRuleId::AgSec003).is_empty());
}

#[test]
fn sec003_waiver_declaration_is_itself_a_violation() {
    let f = Fixture::new();
    f.stage("src/app.js", &format!("{FIX_EVAL}x);\n"));
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-SEC-003\"\n    reason: reviewed finding\n    issue: \"rebuildup/guard#125\"\n    expires: \"2027-03-31\"\n",
        ),
    );
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001
                && v.message.contains("does not allow waivers")),
        "{:?}",
        out.violations
    );
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgSec003)
    );
}

#[test]
fn sec003_binary_reports_warning_with_zero_exit() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage("src/app.js", &format!("{FIX_EVAL}x);\n"));
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(out.status.success(), "warning-only run exits 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(true));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-SEC-003"
            && v["severity"] == "warning"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("security-audit")),
        "{parsed}"
    );
    assert!(
        !violations.iter().any(|v| v["severity"] == "error"),
        "{parsed}"
    );
}

// ---- AG-HARNESS-001 (issue #126) ----

/// Reference-implementation-shaped Stop hook: failure log on stderr, short
/// message on stdout, rejection via `exit 2`.
const STOP_HOOK_OK: &str = "#!/usr/bin/env bash\nset -u\nif ! bash scripts/check.sh > log 2>&1; then\n  echo \"Checks failed\"\n  exit 2\nfi\nexit 0\n";

/// Stop hook that lets the gate failure surface as `exit 1` (swallowed
/// stop decision).
const STOP_HOOK_EXIT_1: &str = "#!/usr/bin/env bash\nset -u\nif ! bash scripts/check.sh; then\n  echo \"Checks failed\"\n  exit 1\nfi\nexit 0\n";

/// Stop hook that rejects via `exit 2` but never writes stdout.
const STOP_HOOK_SILENT: &str = "#!/usr/bin/env bash\nset -u\nif ! bash scripts/check.sh > log 2>&1; then\n  exit 2\nfi\nexit 0\n";

const STOP_SETTINGS: &str = r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"bash","args":["${CLAUDE_PROJECT_DIR}/.claude/hooks/on-stop.sh"]}]}]}}"#;

const PRETOOLUSE_SETTINGS: &str = r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node","args":[".claude/hooks/guard.mts"]}]}]}}"#;

const SUPERVISOR_SETTINGS_OK: &str = r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node","args":["templates/supervisor-boundary/guard.mts"]}]}]},"permissions":{"deny":["Bash","PowerShell","Write","Edit","MultiEdit","NotebookEdit","Agent","Task"]}}"#;

const SUPERVISOR_SETTINGS_MISSING_DENY: &str = r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node","args":["templates/supervisor-boundary/guard.mts"]}]}]}}"#;

const SUPERVISOR_SETTINGS_WEAKENED: &str = r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node","args":["templates/supervisor-boundary/guard.mts"]}]}]},"permissions":{"allow":["Edit","Write","Bash","PowerShell"]}}"#;

const VALID_WAIVER_HARNESS001: &str = "  - rule_id: \"AG-HARNESS-001\"\n    reason: legacy hook migration in progress\n    issue: \"rebuildup/guard#126\"\n    expires: \"2027-03-31\"\n";
const EXPIRED_WAIVER_HARNESS001: &str = "  - rule_id: \"AG-HARNESS-001\"\n    reason: legacy hook migration in progress\n    issue: \"rebuildup/guard#126\"\n    expires: \"2026-12-17\"\n";

#[test]
fn harness001_repo_without_claude_files_does_not_fire() {
    let f = Fixture::new();
    f.stage("src/main.rs", "fn main() {}\n");
    assert!(f.violations_for(None, AgRuleId::AgHarness001).is_empty());
}

#[test]
fn harness001_stop_hook_with_exit_1_fails() {
    let f = Fixture::new();
    f.stage(".claude/hooks/on-stop.sh", STOP_HOOK_EXIT_1);
    f.stage(".claude/settings.json", STOP_SETTINGS);
    let v = f.violations_of(AgRuleId::AgHarness001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("exit 1"), "{v:?}");
    assert_eq!(v[0].line, Some(5));
    assert!(v[0].required());
}

#[test]
fn harness001_reference_style_stop_hook_passes() {
    let f = Fixture::new();
    f.stage(".claude/hooks/on-stop.sh", STOP_HOOK_OK);
    f.stage(".claude/settings.json", STOP_SETTINGS);
    assert!(f.violations_for(None, AgRuleId::AgHarness001).is_empty());
}

#[test]
fn harness001_silent_rejection_path_fails() {
    let f = Fixture::new();
    f.stage(".claude/hooks/on-stop.sh", STOP_HOOK_SILENT);
    f.stage(".claude/settings.json", STOP_SETTINGS);
    let v = f.violations_of(AgRuleId::AgHarness001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("stdout"), "{v:?}");
}

#[test]
fn harness001_hook_script_without_settings_is_treated_as_stop_gate() {
    let f = Fixture::new();
    f.stage(".claude/hooks/on-stop.sh", STOP_HOOK_EXIT_1);
    assert_eq!(f.violations_for(None, AgRuleId::AgHarness001).len(), 1);
}

#[test]
fn harness001_pretooluse_only_wiring_excludes_unrelated_hook_scripts() {
    let f = Fixture::new();
    f.stage(".claude/hooks/guard.mts", STOP_HOOK_EXIT_1);
    f.stage(".claude/settings.json", PRETOOLUSE_SETTINGS);
    assert!(f.violations_for(None, AgRuleId::AgHarness001).is_empty());
}

#[test]
fn harness001_supervisor_settings_missing_deny_fails() {
    let f = Fixture::new();
    f.stage(".claude/settings.json", SUPERVISOR_SETTINGS_MISSING_DENY);
    let v = f.violations_of(AgRuleId::AgHarness001);
    assert_eq!(v.len(), 4, "{v:?}");
    assert!(
        v.iter()
            .all(|x| x.message.contains("lack a permissions.deny rule"))
    );
    for tool in ["`Bash`", "`PowerShell`", "`Write`", "`Edit`"] {
        assert!(v.iter().any(|x| x.message.contains(tool)), "{v:?}");
    }
}

#[test]
fn harness001_supervisor_settings_weakened_by_allow_fails() {
    let f = Fixture::new();
    f.stage(".claude/settings.json", SUPERVISOR_SETTINGS_WEAKENED);
    let v = f.violations_of(AgRuleId::AgHarness001);
    assert_eq!(v.len(), 4, "{v:?}");
    assert!(
        v.iter()
            .all(|x| x.message.contains("via permissions.allow"))
    );
}

#[test]
fn harness001_supervisor_settings_with_full_deny_passes() {
    let f = Fixture::new();
    f.stage(".claude/settings.json", SUPERVISOR_SETTINGS_OK);
    assert!(f.violations_for(None, AgRuleId::AgHarness001).is_empty());
}

#[test]
fn harness001_worker_settings_without_supervisor_marker_passes() {
    let f = Fixture::new();
    f.stage(
        ".claude/settings.json",
        r#"{"permissions":{"deny":["Edit(/.claude/hooks/**)"]}}"#,
    );
    assert!(f.violations_for(None, AgRuleId::AgHarness001).is_empty());
}

#[test]
fn harness001_invalid_settings_json_fails_closed_with_diagnostic() {
    let f = Fixture::new();
    f.stage(".claude/hooks/on-stop.sh", STOP_HOOK_OK);
    f.stage(".claude/settings.json", "{ not json");
    let out = f.audit(None);
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.rule_id == "AG-HARNESS-001" && d.required),
        "{:?}",
        out.diagnostics
    );
}

#[test]
fn harness001_valid_waiver_suppresses_and_expired_does_not() {
    let f = Fixture::new();
    f.stage(".claude/hooks/on-stop.sh", STOP_HOOK_EXIT_1);
    f.stage(".claude/settings.json", STOP_SETTINGS);
    f.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, VALID_WAIVER_HARNESS001),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .all(|v| v.rule_id != AgRuleId::AgHarness001),
        "{:?}",
        out.violations
    );

    let f2 = Fixture::new();
    f2.stage(".claude/hooks/on-stop.sh", STOP_HOOK_EXIT_1);
    f2.stage(".claude/settings.json", STOP_SETTINGS);
    f2.stage(
        "quality-profile.yaml",
        &profile(LANES_OK, EXPIRED_WAIVER_HARNESS001),
    );
    f2.stage("mise.toml", MISE_TOML);
    let out2 = f2.audit(None);
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgHarness001)
    );
    assert!(
        out2.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001 && v.message.contains("expired"))
    );
}

#[test]
fn binary_check_reports_harness001_violation_with_error_severity() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage(".claude/hooks/on-stop.sh", STOP_HOOK_EXIT_1);
    f.stage(".claude/settings.json", STOP_SETTINGS);
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "must exit non-zero");
    let parsed: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-HARNESS-001"
            && v["severity"] == "error"
            && v["file"] == ".claude/hooks/on-stop.sh"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("harness-enforcement")),
        "{parsed}"
    );
}

// ---- AG-EXEC-001 (issue #126) ----

// Fixture literals are assembled from fragments so this test source itself
// contains no contiguous AG-EXEC-001 trigger (tests/ is in the hint scan
// scope, and warning rules are not waiver-eligible).
const FIX_HERDR_NO_TIMEOUT: &str = concat!("herdr agent prom", "pt worker \"run checks\" --wait\n");
const FIX_HERDR_TIMEOUT_OK: &str =
    "herdr agent prompt worker \"run checks\" --wait --timeout 120000\n";
const FIX_UNBOUNDED_LOOP: &str = concat!("while", " true; do\n  sleep 5\ndone\n");
const FIX_BOUNDED_LOOP: &str =
    "while true; do\n  sleep 5\n  curl -sf http://localhost:8080/health && break\ndone\n";
const FIX_GUI_TAKEOVER: &str = concat!(
    "osascript -e 'tell application \"Terminal\" to acti",
    "vate'\nxdoto",
    "ol key ctrl+l\nimport pyauto",
    "gui\n"
);

#[test]
fn exec001_herdr_prompt_without_timeout_hints() {
    let f = Fixture::new();
    f.stage("scripts/wait-for-worker.sh", FIX_HERDR_NO_TIMEOUT);
    let v = f.violations_of(AgRuleId::AgExec001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("--timeout"), "{v:?}");
    assert_eq!(v[0].line, Some(1));
    // Advisory hint: warning severity, never required.
    assert_eq!(v[0].severity.as_str(), "warning");
    assert!(!v[0].required());
}

#[test]
fn exec001_herdr_prompt_with_timeout_passes() {
    let f = Fixture::new();
    f.stage("scripts/wait-for-worker.sh", FIX_HERDR_TIMEOUT_OK);
    assert!(f.violations_for(None, AgRuleId::AgExec001).is_empty());
}

#[test]
fn exec001_unbounded_loop_hints_and_bounded_loop_passes() {
    let f = Fixture::new();
    f.stage("scripts/poll.sh", FIX_UNBOUNDED_LOOP);
    let v = f.violations_of(AgRuleId::AgExec001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].message.contains("unbounded wait loop"), "{v:?}");
    assert_eq!(v[0].line, Some(1));

    let f2 = Fixture::new();
    f2.stage("scripts/poll.sh", FIX_BOUNDED_LOOP);
    assert!(f2.violations_for(None, AgRuleId::AgExec001).is_empty());
}

#[test]
fn exec001_unbounded_python_loop_hints() {
    let f = Fixture::new();
    f.stage(
        "tests/e2e/wait_ui.py",
        concat!("while", " True:\n    time.sleep(1)\n"),
    );
    let v = f.violations_of(AgRuleId::AgExec001);
    assert_eq!(v.len(), 1, "{v:?}");
}

#[test]
fn exec001_gui_takeover_apis_hint() {
    let f = Fixture::new();
    f.stage("scripts/ui-check.sh", FIX_GUI_TAKEOVER);
    let v = f.violations_of(AgRuleId::AgExec001);
    assert_eq!(v.len(), 3, "{v:?}");
    assert!(v.iter().all(|x| x.message.contains("GUI takeover")));
    let lines: Vec<u32> = v.iter().filter_map(|x| x.line).collect();
    assert_eq!(lines, vec![1, 2, 3]);
    assert!(v.iter().all(|x| !x.required()));
}

#[test]
fn exec001_waiver_declaration_violates() {
    // Warning rules are never waiver-eligible (registry: N/A).
    let f = Fixture::new();
    f.stage("scripts/wait-for-worker.sh", FIX_HERDR_NO_TIMEOUT);
    f.stage(
        "quality-profile.yaml",
        &profile(
            LANES_OK,
            "  - rule_id: \"AG-EXEC-001\"\n    reason: hint only\n    issue: \"rebuildup/guard#126\"\n    expires: \"2027-03-31\"\n",
        ),
    );
    f.stage("mise.toml", MISE_TOML);
    let out = f.audit(None);
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgWaiver001
                && v.message.contains("does not allow waivers")),
        "{:?}",
        out.violations
    );
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgExec001),
        "the hint itself must still be reported"
    );
}

#[test]
fn binary_check_reports_exec001_as_warning_and_keeps_exit_zero() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage("scripts/wait-for-worker.sh", FIX_HERDR_NO_TIMEOUT);
    let config = f.root.join(".guard-config/rules");
    fs::create_dir_all(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(out.status.success(), "advisory hints keep exit code 0");
    let parsed: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(parsed["ok"], serde_json::Value::Bool(true));
    let violations = parsed["violations"].as_array().unwrap();
    assert!(
        violations.iter().any(|v| v["rule_id"] == "AG-EXEC-001"
            && v["severity"] == "warning"
            && v["file"] == "scripts/wait-for-worker.sh"
            && v["remediation_ref"]
                .as_str()
                .unwrap()
                .contains("debug-execution")),
        "{parsed}"
    );

    // `--all` escalates advisory findings back to failures.
    let out = Command::new(env!("CARGO_BIN_EXE_guard"))
        .args(["check", "--format", "json", "--no-cache", "--all"])
        .current_dir(&f.root)
        .env("GUARD_CONFIG_DIR", f.root.join(".guard-config"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "--all must escalate warnings");
    let parsed: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert!(
        parsed["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule_id"] == "AG-EXEC-001" && v["severity"] == "error"),
        "--all escalates the warning to an error in the structured output"
    );
}

// ---- PR #141 review-thread regression coverage ----

/// T2: a tracked symlink at a mandatory-config path must fail closed
/// (required diagnostic), not look "untracked" and NOT_RUN.
#[test]
fn tracked_symlink_profile_fails_closed_instead_of_not_run() {
    let f = Fixture::new();
    f.stage_symlink("quality-profile.yaml", "../elsewhere/profile.yaml");
    let out = f.audit(None);
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.required && (d.rule_id == "AG-WAIVER-001" || d.rule_id == "AG-CI-002")),
        "symlinked profile must fail closed: {:?}",
        out.diagnostics
    );
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| d.message.contains("NOT_RUN") && d.rule_id == "AG-CI-002"),
        "symlink must not look untracked: {:?}",
        out.diagnostics
    );
}

/// T21 e2e: a mapping-shaped `waivers:` is an invalid waiver configuration
/// and fails closed.
#[test]
fn wtvr001_mapping_waivers_fail_closed() {
    let f = Fixture::new();
    f.stage("mise.toml", MISE_TOML);
    f.stage("quality-profile.yaml", "schema_version: 1\nlanes:\n  fast: \"mise run validate:fast\"\n  integration: \"mise run validate:integration\"\nwaivers:\n  rule_id: \"AG-CI-001\"\n  reason: r\n  issue: \"rebuildup/guard#1\"\n  expires: \"2027-01-01\"\n");
    let v = f.violations_for(None, AgRuleId::AgWaiver001);
    assert!(!v.is_empty(), "{v:?}");
    assert!(v[0].contains("`waivers` must be a list"), "{v:?}");
}

/// T9: keyword matching is case-insensitive like the date pattern.
#[test]
fn tmp001_dated_memo_keyword_is_case_insensitive() {
    let f = Fixture::new();
    f.stage(".gitignore", GITIGNORE_OK);
    f.stage("PLAN_20260105.md", "memo\n");
    let v = f.violations_for(None, AgRuleId::AgTmp001);
    assert_eq!(v.len(), 1, "{v:?}");
}

/// T11: a negation after the `.tmp/` rule can re-include paths under
/// `.tmp/` (Git last-match-wins); the contract must fail closed.
#[test]
fn tmp001_negation_reincluding_tmp_paths_fails_gitignore_contract() {
    let f = Fixture::new();
    f.stage(".gitignore", ".tmp/**\n!/.tmp/keep\n");
    let v = f.violations_for(None, AgRuleId::AgTmp001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("does not ignore `.tmp/`"), "{v:?}");
}

/// T13: a later negation re-including `.env` defeats the ignore rule.
#[test]
fn sec001_negated_env_rule_fails_gitignore_contract() {
    let f = Fixture::new();
    f.stage(".gitignore", ".env\n!/.env\n");
    let v = f.violations_for(None, AgRuleId::AgSec001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("no rule that ignores"), "{v:?}");
}

/// T17: gitignore-style `?` and `[...]` wildcards are glob shapes too.
#[test]
fn wt001_question_and_bracket_wildcards_are_glob_shapes() {
    let f = Fixture::new();
    f.stage("Cargo.toml", "[package]\nname = \"x\"\n");
    f.stage(".worktreeinclude", "logs/run?.log\ndocs/run[12].log\n");
    let v = f.violations_for(None, AgRuleId::AgWt001);
    // Both glob entries are flagged (plus, in this minimal fixture, the
    // missing mise entry points); the glob shapes must be among them.
    assert!(v.iter().any(|m| m.contains("logs/run?.log")), "{v:?}");
    assert!(v.iter().any(|m| m.contains("docs/run[12].log")), "{v:?}");
}

/// T18: `.env.example.local` / `.env.schema.local` are local overrides and
/// are flagged as secret entries.
#[test]
fn wt001_env_example_local_variants_fail() {
    let f = Fixture::new();
    f.stage(
        ".worktreeinclude",
        ".env.example.local\nconfig/.env.schema.local\n",
    );
    let v = f.violations_for(None, AgRuleId::AgWt001);
    assert_eq!(v.len(), 2, "{v:?}");
}

/// T49: a closing fence with trailing whitespace still closes the block.
#[test]
fn sot001_closing_fence_with_trailing_whitespace_reopens_prose() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "```md\n[nope](nope.md)\n```   \n\n[broken](missing.md)\n",
    );
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("missing.md"), "{v:?}");
}

/// T50: balanced parentheses inside an inline link target do not break it.
#[test]
fn sot001_link_target_with_balanced_parens() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "See [docs](guide(v1).md) and [missing](missing(v1).md).\n",
    );
    f.stage("docs/guide(v1).md", "# Guide\n");
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("missing(v1).md"), "{v:?}");
}

/// T51: a code-span heading registers its GitHub anchor.
#[test]
fn sot001_code_span_heading_registers_anchor() {
    let f = Fixture::new();
    f.stage("docs/guide.md", "## `guard check`\n\n[run](#guard-check)\n");
    assert!(f.violations_for(None, AgRuleId::AgSot001).is_empty());
}

/// T52: Setext headings register anchors; frontmatter and thematic breaks
/// do not.
#[test]
fn sot001_setext_headings_register_anchors() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "Setup\n=====\n\nDetails\n---\n\n[設定](#setup) and [詳細](#details) and [無い](#nope)\n",
    );
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("#nope"), "{v:?}");
}

/// An angle destination may contain unbalanced parentheses; they are path
/// characters, and later links on the line are still extracted.
#[test]
fn sot001_angle_destination_parens_are_literal() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "See [資料](<メモ(草稿.md>) and [missing](missing.md).\n",
    );
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().any(|m| m.contains("メモ(草稿.md")), "{v:?}");
    assert!(v.iter().any(|m| m.contains("missing.md")), "{v:?}");
}

/// A quoted title may contain unbalanced parentheses; the title is not
/// part of the target and does not swallow later links.
#[test]
fn sot001_quoted_title_parens_are_literal() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "See [a](missing1.md \"v1 (draft\") and [b](missing2.md).\n",
    );
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 2, "{v:?}");
}

/// The frontmatter opening delimiter starts the block instead of closing
/// it: frontmatter content never registers as a Setext heading anchor.
#[test]
fn sot001_frontmatter_opening_delimiter_starts_the_block() {
    let f = Fixture::new();
    f.stage(
        "docs/guide.md",
        "---\ntitle: Intro\n---\n\n# Guide\n\n[無い](#title-intro) and [ok](#guide)\n",
    );
    let v = f.violations_for(None, AgRuleId::AgSot001);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("#title-intro"), "{v:?}");
}

/// T38 + T39: the AG-CI-004 finding points at the unref-ed checkout line
/// (the second one), with the corrected line computation.
#[test]
fn ci004_violation_points_at_the_unrefed_checkout() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: validate\non:\n  pull_request:\nconcurrency:\n  group: ci\n  cancel-in-progress: true\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - uses: actions/checkout@v4\n      - run: echo \"branch ${GITHUB_HEAD_REF}\"\n",
    );
    let v = f.violations_of(AgRuleId::AgCi004);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].line, Some(15), "{v:?}");
}

/// T40: a workflow name mentioning e2e is not an integration run.
#[test]
fn ci001_workflow_name_mentioning_e2e_is_not_an_integration_run() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: e2e documentation\non:\n  pull_request:\nconcurrency:\n  group: ci\n  cancel-in-progress: true\njobs:\n  fmt:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: cargo fmt --check\n",
    );
    assert!(f.violations_for(None, AgRuleId::AgCi001).is_empty());
}

/// T40: E2E executed via a local composite action is still an integration
/// run.
#[test]
fn ci001_e2e_via_action_uses_is_still_an_integration_run() {
    let f = Fixture::new();
    f.stage(
        ".github/workflows/ci.yml",
        "name: validate\non:\n  pull_request:\nconcurrency:\n  group: ci\n  cancel-in-progress: true\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - uses: ./.github/actions/run-e2e\n",
    );
    assert_eq!(f.violations_for(None, AgRuleId::AgCi001).len(), 1);
}

/// Quoted table headers (`["build"]` / `['build']`) denote the same table
/// as `[build]` in TOML.
#[test]
fn wt001_quoted_build_table_header_is_recognized() {
    for header in ["[\"build\"]", "['build']"] {
        let f = Fixture::new();
        f.stage("Cargo.toml", "[package]\nname = \"x\"\n");
        f.stage(".worktreeinclude", "target/\n");
        f.stage(
            "mise.toml",
            &format!("{MISE_TOML}\n[tasks.\"worktree:setup\"]\nrun = \"true\"\n\n[tasks.\"worktree:teardown\"]\nrun = \"true\"\n"),
        );
        f.stage(
            ".cargo/config.toml",
            &format!("{header}\ntarget-dir = \"/tmp/shared-rust-target\"\n"),
        );
        let v = f.violations_for(None, AgRuleId::AgWt001);
        assert_eq!(v.len(), 1, "{header}: {v:?}");
        assert!(v[0].contains("shared across worktrees"), "{v:?}");
    }
}

#[test]
fn source_gate001_rename_loses_protected_path_but_copy_keeps_it() {
    let f = Fixture::new();
    let path = ".source/tsconfig.json";
    git(&f.root, &["config", "diff.renames", "true"]);
    f.stage(path, "{}");
    f.commit_all("base");
    git(&f.root, &["mv", path, "outside.json"]);
    f.commit_all("move");
    let out = f.audit(Some("HEAD~1"));
    assert!(
        out.violations
            .iter()
            .any(|v| v.rule_id == AgRuleId::AgGate001 && v.file == path)
    );
    f.stage(path, "{}");
    f.commit_all("restore");
    f.stage("copy.json", "{}");
    f.commit_all("copy");
    assert!(
        f.violations_for(Some("HEAD~1"), AgRuleId::AgGate001)
            .is_empty()
    );
}
