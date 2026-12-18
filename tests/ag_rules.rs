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
        Self { root }
    }

    fn stage(&self, path: &str, content: &str) {
        let p = self.root.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        git(&self.root, &["add", "--", path]);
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
    assert_eq!(v.len(), 2, "{v:?}");
    assert!(v.iter().any(|m| m.contains("`fast`")));
    assert!(v.iter().any(|m| m.contains("`integration`")));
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
