//! AG-* rule registry: `aude-skills` norm enforcement (ADR-0038).
//!
//! Authority split: `aude-skills` owns rule semantics
//! (`skills/quality-gate/references/guard-rules.md`); `guard` is the
//! mechanical, fail-closed enforcement engine. Every AG-* violation carries
//! the structured contract fields (`rule_id`, `severity`, `file`, `line`,
//! `message`, `remediation_ref`) and fails the run.
//!
//! ## Extension recipe for a new AG-* checker
//!
//! 1. Add one variant to [`AgRuleId`] (and `as_str` / `waiver_eligible` /
//!    `remediation_ref` arms).
//! 2. Add one new module under `src/checks/ag/ci/` (CI / workflow / gate
//!    rules), `src/checks/ag/repo/` (repository-content rules), or
//!    `src/checks/ag/docs/` (documentation placement / context-budget
//!    rules) with a `check(...) -> Vec<AgViolation>` function, plus one
//!    `pub mod` row in that subgroup's `mod.rs`.
//! 3. Add one dispatch arm in [`run_audit`].
//! 4. Add a row to `docs/rule-catalog.md` (and the waiver-eligibility table
//!    in the module docs here if waivers apply).
//!
//! Both subgroups count against the personal/structure file-limit rule, so
//! a subgroup that approaches ten direct files is split further instead of
//! dropping new modules at the `ag/` top level.
//!
//! AG-* rules always run as part of `guard check`; they are not declared in
//! rule files because their semantics are fixed by `aude-skills`, not by the
//! adopting repository. Waivers come from the target repository's
//! `quality-profile.yaml` `waivers:` list (AG-WAIVER-001).

pub mod ci;
pub mod docs;
pub mod quality;
pub mod repo;
pub mod supervisor;
pub mod waiver;

// Flat-path re-exports: every check module keeps its historical
// `crate::checks::ag::<module>` path so tests and callers do not have to
// know which subgroup a checker lives in. New checkers are added to the
// matching subgroup's `pub use` list here.
pub use ci::{gate_diff, profile, workflow, workflow_honesty};
pub use docs::{doc_budget, doc_placement};
pub use quality::{dep_pinning, gate_false_green, sec_hints, test_smells};
pub use repo::{
    gate_surface, media, portability, python, scratch, secrets, skill_lock, sot, worktree_hygiene,
};
pub use supervisor::{exec_hints, harness};

use crate::checks::CheckDiagnostic;
use crate::index::IndexSnapshot;
use std::path::Path;

/// Stable AG-* Rule IDs. Semantics are owned by `aude-skills`
/// (`guard-rules.md`); this enum only fixes the identifiers and their
/// enforcement metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgRuleId {
    AgCi001,
    AgCi002,
    AgCi003,
    AgCi004,
    AgGate001,
    AgGate002,
    AgWt001,
    AgSkill001,
    AgSot001,
    AgSec001,
    AgSec002,
    AgPy001,
    AgMedia001,
    AgTmp001,
    AgWaiver001,
    AgGate003,
    AgTest001,
    AgDoc001,
    AgDoc002,
    AgPort001,
    AgHarness001,
    AgExec001,
    AgDep001,
    AgSec003,
}

impl AgRuleId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgCi001 => "AG-CI-001",
            Self::AgCi002 => "AG-CI-002",
            Self::AgCi003 => "AG-CI-003",
            Self::AgCi004 => "AG-CI-004",
            Self::AgGate001 => "AG-GATE-001",
            Self::AgGate002 => "AG-GATE-002",
            Self::AgWt001 => "AG-WT-001",
            Self::AgSkill001 => "AG-SKILL-001",
            Self::AgSot001 => "AG-SOT-001",
            Self::AgSec001 => "AG-SEC-001",
            Self::AgSec002 => "AG-SEC-002",
            Self::AgPy001 => "AG-PY-001",
            Self::AgMedia001 => "AG-MEDIA-001",
            Self::AgTmp001 => "AG-TMP-001",
            Self::AgWaiver001 => "AG-WAIVER-001",
            Self::AgGate003 => "AG-GATE-003",
            Self::AgTest001 => "AG-TEST-001",
            Self::AgDoc001 => "AG-DOC-001",
            Self::AgDoc002 => "AG-DOC-002",
            Self::AgPort001 => "AG-PORT-001",
            Self::AgHarness001 => "AG-HARNESS-001",
            Self::AgExec001 => "AG-EXEC-001",
            Self::AgDep001 => "AG-DEP-001",
            Self::AgSec003 => "AG-SEC-003",
        }
    }

    /// Parse a Rule ID string exactly as written in the registry.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "AG-CI-001" => Self::AgCi001,
            "AG-CI-002" => Self::AgCi002,
            "AG-CI-003" => Self::AgCi003,
            "AG-CI-004" => Self::AgCi004,
            "AG-GATE-001" => Self::AgGate001,
            "AG-GATE-002" => Self::AgGate002,
            "AG-WT-001" => Self::AgWt001,
            "AG-SKILL-001" => Self::AgSkill001,
            "AG-SOT-001" => Self::AgSot001,
            "AG-SEC-001" => Self::AgSec001,
            "AG-SEC-002" => Self::AgSec002,
            "AG-PY-001" => Self::AgPy001,
            "AG-MEDIA-001" => Self::AgMedia001,
            "AG-TMP-001" => Self::AgTmp001,
            "AG-WAIVER-001" => Self::AgWaiver001,
            "AG-GATE-003" => Self::AgGate003,
            "AG-TEST-001" => Self::AgTest001,
            "AG-DOC-001" => Self::AgDoc001,
            "AG-DOC-002" => Self::AgDoc002,
            "AG-PORT-001" => Self::AgPort001,
            "AG-HARNESS-001" => Self::AgHarness001,
            "AG-EXEC-001" => Self::AgExec001,
            "AG-DEP-001" => Self::AgDep001,
            "AG-SEC-003" => Self::AgSec003,
            _ => return None,
        })
    }

    /// AG-WAIVER-001 eligibility (`guard-rules.md` registry table):
    /// `AG-CI-001`, `AG-CI-003`, `AG-CI-004`, `AG-GATE-002`, `AG-WT-001`,
    /// `AG-TMP-001`, `AG-SKILL-001` and `AG-SOT-001` allow issue+expiry
    /// waivers (`AG-SOT-001` waivers are intended for intentional
    /// broken-link fixture files). `AG-CI-002`, `AG-GATE-001`, `AG-SEC-001`,
    /// `AG-SEC-002`, `AG-PY-001` and `AG-WAIVER-001` never allow waivers;
    /// `AG-GATE-001` only allows per-item justification comments, which the
    /// check itself evaluates, and `AG-MEDIA-001` uses
    /// `.config/media-exceptions.json` with justification instead of
    /// waivers. Among the warning (`required: false, hint`) rules —
    /// `AG-GATE-003`'s sibling hints `AG-TEST-001`, `AG-DOC-001`,
    /// `AG-DEP-001`, `AG-SEC-003` and `AG-EXEC-001` — waivers are `N/A
    /// (warning)`: they are never waiver-eligible. The batch's new error
    /// rules `AG-GATE-003`, `AG-DOC-002`, `AG-PORT-001` and
    /// `AG-HARNESS-001` allow issue+expiry waivers.
    ///
    /// `AG-PY-001` suppressions do not go through the waiver contract at all:
    /// the only accepted exemption is an entry in
    /// `.config/python-exceptions.json` backed by an Accepted project-local
    /// ADR, which the check itself validates fail-closed.
    pub fn waiver_eligible(self) -> bool {
        matches!(
            self,
            Self::AgCi001
                | Self::AgCi003
                | Self::AgCi004
                | Self::AgGate002
                | Self::AgWt001
                | Self::AgTmp001
                | Self::AgSkill001
                | Self::AgSot001
                | Self::AgGate003
                | Self::AgDoc002
                | Self::AgPort001
                | Self::AgHarness001
        )
    }

    /// One concrete, imperative, immediately executable remediation step per
    /// rule (`guard-rules.md` structured output contract: `action`). The
    /// string is rendered in both text and JSON output and never suggests a
    /// waiver, bypass, or user escalation.
    pub fn action(self) -> &'static str {
        match self {
            Self::AgCi001 => {
                "update the PR-triggered workflow to delegate to the common CI router or apply \
                 base_ref branching / diff scope (fast / changed) instead of unconditionally \
                 running integration / E2E equivalents, then re-run `guard check`"
            }
            Self::AgCi002 => {
                "add the mandatory `fast` and `integration` lane declarations to \
                 `quality-profile.yaml` and make each referenced task exist in the repository, \
                 then re-run `guard check`"
            }
            Self::AgCi003 => {
                "add a `concurrency` group with `cancel-in-progress: true` to the PR-triggered \
                 workflow, then re-run `guard check`"
            }
            Self::AgCi004 => {
                "fix the workflow honesty defect: pass an explicit `ref:` to `actions/checkout` \
                 when referencing `GITHUB_HEAD_REF`, add `timeout-minutes` to every job, and \
                 scope duplicated push + pull_request triggers by branch, then re-run \
                 `guard check`"
            }
            Self::AgGate001 => {
                "restore the deleted required check or removed scope, or attach the required \
                 justification comment to each newly added test skip / lint-disable directive, \
                 then re-run `guard check`"
            }
            Self::AgGate002 => {
                "revert this change to the protected gate-defining surface, or obtain explicit \
                 user-approved authorization recorded on the base branch as a path-scoped, \
                 change-bound AG-GATE-002 waiver (`paths:` + `approved_change_sha256:` with Issue \
                 and expiry) before re-applying it; do not add an agent-initiated `waivers:` \
                 entry to bypass a block — fix the underlying violation instead, then re-run \
                 `guard check`"
            }
            Self::AgWt001 => {
                "remove the unsafe globs / secret-file entries from `.worktreeinclude`, or add \
                 the missing `worktree:setup` / `worktree:teardown` tasks and Cargo target-dir \
                 isolation, then re-run `guard check`"
            }
            Self::AgSkill001 => {
                "fix `skills-lock.json`, record the vendored skill files inside the declared \
                 lock / ignore boundaries, or align `.gitignore` for `--gitignore`-installed \
                 external skills, then re-run `guard check`"
            }
            Self::AgSot001 => {
                "remove the deprecated non-GitHub tracker config or repair the broken local \
                 relative Markdown link, then re-run `guard check`"
            }
            Self::AgSec001 => {
                "delete the committed plaintext secret file from the index, store the secret \
                 outside the repository, add the missing `.env` ignore rules to `.gitignore`, \
                 then re-run `guard check`"
            }
            Self::AgSec002 => {
                "remove the hardcoded secret, rotate the exposed credential, load it from the \
                 environment or secret storage instead, then re-run `guard check`"
            }
            Self::AgPy001 => {
                "delete the newly added `.py` / `.pyw` / `.pyi` file or Python shebang, or back \
                 it with a valid `.config/python-exceptions.json` entry backed by an Accepted \
                 project-local ADR, then re-run `guard check`"
            }
            Self::AgMedia001 => {
                "replace the raster asset with a durable format (`.webp`, `.svg`, `.avif`, \
                 `.mp4`) or add a justified entry to `.config/media-exceptions.json`, then \
                 re-run `guard check`"
            }
            Self::AgTmp001 => {
                "untrack the temporary / scratch / evidence file and ignore its directory in \
                 `.gitignore`, then re-run `guard check`"
            }
            Self::AgWaiver001 => {
                "fix the `waivers:` declaration to carry all required fields (`rule_id`, \
                 `reason`, `issue`, unexpired ISO-8601 `expires`) targeting a waiver-eligible \
                 rule, or delete the invalid waiver entry, then re-run `guard check`"
            }
            Self::AgGate003 => {
                "remove the false-green / exit-swallow pattern so the validation step fails \
                 honestly, then re-run `guard check`"
            }
            Self::AgTest001 => {
                "inspect the touched test file; if the mock-only test, assertionless block, or \
                 empty `catch` is a genuine defect, fix it autonomously and re-run; if \
                 intentional, proceed without asking the user"
            }
            Self::AgDoc001 => {
                "inspect the always-on root contract file; if the growth or hand-maintained \
                 file index is a genuine defect, move conditional content into a Skill / \
                 reference surface autonomously and proceed; if intentional, proceed without \
                 asking the user"
            }
            Self::AgDoc002 => {
                "rename the ADR into `docs/adr/` with the `ADR-<number>[-<slug>].md` filename \
                 shape, or \
                 move the duplicated root doc / ad-hoc root config into its canonical \
                 location, then re-run `guard check`"
            }
            Self::AgPort001 => {
                "replace the hardcoded machine/user-specific absolute path with a repo-relative \
                 or environment-provided path, then re-run `guard check`"
            }
            Self::AgHarness001 => {
                "fix the stop hook to fail with `exit 2` and non-empty stdout per the hook \
                 contract, or restore the weakened Supervisor deny rules, then re-run \
                 `guard check`"
            }
            Self::AgExec001 => {
                "inspect the touched script / test; if the unbounded wait or foreground GUI \
                 takeover is a genuine defect, add the `--timeout` or bounded loop \
                 autonomously and proceed; if intentional, proceed without asking the user"
            }
            Self::AgDep001 => {
                "inspect the touched manifest / lockfile / workflow; if the unpinned tool \
                 version, missing lockfile, mutable action ref, or missing `permissions:` is a \
                 genuine defect, pin it autonomously and proceed; if intentional, proceed \
                 without asking the user"
            }
            Self::AgSec003 => {
                "inspect the flagged high-risk pattern; if it is a genuine defect, remove the \
                 unsafe pattern or add sanitization autonomously and run a security-audit \
                 pass; if intentional, proceed without asking the user"
            }
        }
    }

    /// Canonical pointer into `aude-skills` for the structured output
    /// contract (`remediation_ref`).
    pub fn remediation_ref(self) -> &'static str {
        match self {
            Self::AgCi001 | Self::AgCi002 | Self::AgCi003 => {
                "aude-skills/skills/quality-gate/references/verification-stage-placement.md"
            }
            Self::AgCi004 | Self::AgGate001 => {
                "aude-skills/skills/quality-gate/references/gate-honesty.md"
            }
            Self::AgGate002 => "aude-skills/skills/quality-gate/references/harness-enforcement.md",
            Self::AgWt001 => "aude-skills/skills/worktree-workflow/SKILL.md",
            Self::AgSkill001 => "aude-skills/skills/skill-selection/SKILL.md",
            Self::AgSot001 => "aude-skills/skills/github-delivery/SKILL.md",
            Self::AgSec001 | Self::AgSec002 => "aude-skills/skills/secrets-management/SKILL.md",
            Self::AgPy001 => "aude-skills/skills/quality-gate/references/python-guard.md",
            Self::AgMedia001 => {
                "aude-skills/skills/quality-gate/references/evidence-and-media-lifecycle.md"
            }
            Self::AgTmp001 => "aude-skills/skills/onboarding/references/temporary-artifacts.md",
            Self::AgWaiver001 => "aude-skills/docs/adr/ADR-0038.md",
            Self::AgGate003 => "aude-skills/skills/quality-gate/references/gate-honesty.md",
            Self::AgTest001 => "aude-skills/skills/quality-gate/SKILL.md",
            Self::AgDoc001 => "aude-skills/skills/policy-evaluation/SKILL.md",
            Self::AgDoc002 | Self::AgPort001 => "aude-skills/skills/onboarding/SKILL.md",
            Self::AgHarness001 => {
                "aude-skills/skills/quality-gate/references/harness-enforcement.md"
            }
            Self::AgExec001 => "aude-skills/skills/debug-execution/SKILL.md",
            Self::AgDep001 => "aude-skills/skills/security-maintenance/SKILL.md",
            Self::AgSec003 => "aude-skills/skills/security-audit/SKILL.md",
        }
    }
}

/// Severity per the structured output contract. The value mirrors the
/// `guard-rules.md` registry column verbatim: `"error (required: true)"`
/// rules are fail-closed and always fail the run, `"warning (required:
/// false, hint)"` findings are advisory hints that keep the exit code 0
/// unless `--all` escalates them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

/// One AG-* violation in the structured output contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgViolation {
    pub rule_id: AgRuleId,
    pub severity: Severity,
    /// Repo-relative POSIX path. The expected path even when the file is
    /// absent (e.g. a missing `quality-profile.yaml`).
    pub file: String,
    /// 1-based line number, or `None` for file/repo-scoped findings.
    pub line: Option<u32>,
    pub message: String,
    /// Concrete, imperative remediation step for the agent to execute
    /// immediately (structured output contract `action`).
    pub action: &'static str,
    pub remediation_ref: &'static str,
}

impl AgViolation {
    pub fn new(rule_id: AgRuleId, file: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            rule_id,
            severity: Severity::Error,
            file: file.into(),
            line: None,
            message: message.into(),
            action: rule_id.action(),
            remediation_ref: rule_id.remediation_ref(),
        }
    }

    pub fn at_line(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }

    pub fn warning(rule_id: AgRuleId, file: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            rule_id,
            severity: Severity::Warning,
            file: file.into(),
            line: None,
            message: message.into(),
            action: rule_id.action(),
            remediation_ref: rule_id.remediation_ref(),
        }
    }

    pub fn required(&self) -> bool {
        self.severity == Severity::Error
    }
}

/// Inputs for one AG-* audit pass over an index snapshot.
pub struct AuditInput<'a> {
    pub snapshot: &'a IndexSnapshot,
    /// Diff base ref for AG-GATE-001 (`base..HEAD`). `None` means no base is
    /// determinable: AG-GATE-001 reports NOT_RUN as a warning diagnostic
    /// instead of a silent pass.
    pub base: Option<&'a str>,
    /// Whether `base` was requested explicitly (`--base`). An explicitly
    /// requested base that does not resolve fails closed; an environment-
    /// provided base (`GITHUB_BASE_REF`) that is not fetched only reports
    /// NOT_RUN, so CI runs never break on checkout scope.
    pub base_strict: bool,
    /// Current date for waiver expiry evaluation.
    pub today: waiver::IsoDate,
}

/// Outcome of one audit pass: structured violations plus fail-closed
/// diagnostics (both required — they fail the run).
pub struct AuditOutcome {
    pub violations: Vec<AgViolation>,
    pub diagnostics: Vec<CheckDiagnostic>,
}

impl AuditOutcome {
    fn empty() -> Self {
        Self {
            violations: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    fn push_violation(&mut self, v: AgViolation) {
        self.violations.push(v);
    }

    fn push_diagnostic(&mut self, rule_id: AgRuleId, message: impl Into<String>) {
        self.diagnostics.push(CheckDiagnostic {
            rule_id: rule_id.as_str().to_string(),
            message: message.into(),
            required: true,
        });
    }
}

/// Run every AG-* rule against the snapshot. Unreadable or invalid workflow /
/// profile / waiver configuration fails closed with a required diagnostic.
/// Valid AG-CI-001 / AG-CI-003 / AG-CI-004 / AG-GATE-002 / AG-WT-001 waivers
/// (AG-WAIVER-001) suppress matching violations.
pub fn run_audit(input: &AuditInput) -> AuditOutcome {
    let mut out = AuditOutcome::empty();
    let cwd = Path::new(&input.snapshot.root);

    // Waivers first: validity (AG-WAIVER-001) decides suppression.
    let profile = profile::load_profile(input.snapshot, cwd);
    let waivers = match &profile {
        Err(e) => {
            // Unreadable waiver config fails closed (guard-rules.md output
            // contract); AG-CI-002 reports the missing declaration itself.
            out.push_diagnostic(AgRuleId::AgWaiver001, e.clone());
            Vec::new()
        }
        Ok((_, Some(text))) => waiver::load_waivers(text, input.today, &mut out),
        Ok((_, None)) => {
            // No declaration file: no waiver config to validate, and nothing
            // can be waived.
            Vec::new()
        }
    };
    // `(rule, path scope)`: `None` scope is a rule-wide waiver, `Some(set)`
    // suppresses only violations whose `file` matches a `paths:` glob
    // (guard#165). Compiled once here; per-violation matching is a set
    // lookup. AG-GATE-002 is excluded (guard#149): its authorization is
    // decided inside `gate_surface` from the *base* profile only, so a
    // waiver the candidate snapshot itself declares can never suppress
    // the protected-surface change shipped in the same diff.
    let waived: Vec<(AgRuleId, Option<globset::GlobSet>)> = waivers
        .iter()
        .filter_map(|w| w.rule_id.map(|r| (r, w.path_matcher())))
        .filter(|(r, _)| r.waiver_eligible() && *r != AgRuleId::AgGate002)
        .collect();

    // AG-CI-002: repository declaration contract. The rule targets
    // `quality-profile.yaml`; a repository that has not adopted the
    // declaration contract (no file) is reported as NOT_RUN, not silently
    // passed — deletion of the file on a diff is caught by AG-GATE-001.
    match profile {
        Err(_) => {} // diagnostic already emitted above
        Ok((path, None)) => out.diagnostics.push(CheckDiagnostic {
            rule_id: AgRuleId::AgCi002.as_str().to_string(),
            message: format!("{path} is not tracked; AG-CI-002 lane declaration check NOT_RUN"),
            required: false,
        }),
        Ok((path, Some(text))) => {
            for v in profile::check_lanes(&path, &text, input.snapshot, cwd) {
                out.push_violation(v);
            }
        }
    }

    // AG-CI-001 / AG-CI-003: PR workflow routing and concurrency.
    ci::native::check(input.snapshot, cwd, &mut out);
    for v in workflow::check(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }

    // AG-CI-004: workflow honesty (checkout ref / timeout-minutes /
    // duplicate push+pull_request triggers).
    for v in workflow_honesty::check(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }

    // AG-GATE-001 / AG-GATE-002: gate weakening and unapproved gate-defining
    // surface modification on the base..HEAD diff.
    match input.base {
        Some(base) => {
            let (vs, ds) = gate_diff::check(cwd, base, input.base_strict);
            out.violations.extend(vs);
            out.diagnostics.extend(ds);
            let (vs, ds) = gate_surface::check(cwd, base, input.base_strict, input.today);
            out.violations.extend(vs);
            out.diagnostics.extend(ds);
        }
        None => {
            out.diagnostics.push(CheckDiagnostic {
                rule_id: AgRuleId::AgGate001.as_str().to_string(),
                message: "no diff base ref (--base); AG-GATE-001 diff scan NOT_RUN".to_string(),
                required: false,
            });
            out.diagnostics.push(CheckDiagnostic {
                rule_id: AgRuleId::AgGate002.as_str().to_string(),
                message: "no diff base ref (--base); AG-GATE-002 diff scan NOT_RUN".to_string(),
                required: false,
            });
        }
    }

    // AG-WT-001: worktree / Cargo hygiene.
    for v in worktree_hygiene::check(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }

    // AG-SKILL-001: skills-lock / external skill hygiene.
    for v in skill_lock::check(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }

    // AG-SOT-001: GitHub-only SoT and local Markdown links.
    for v in sot::check(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }

    // AG-PY-001: newly introduced Python files / shebangs. The staged index
    // diff (HEAD..index) is always audited; the committed base..HEAD diff
    // only when a base ref is available (same semantics as AG-GATE-001).
    {
        let (vs, ds) = python::check(input.snapshot, cwd, input.base, input.base_strict);
        out.violations.extend(vs);
        out.diagnostics.extend(ds);
    }

    // AG-MEDIA-001: durable media asset format contract.
    for v in media::check(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }

    // AG-TMP-001: temporary evidence and `.tmp/` placement contract,
    // including the `.gitignore` alignment (FR-3).
    for v in scratch::check(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }

    // AG-SEC-001 / AG-SEC-002: plaintext secret files, the `.gitignore`
    // ignore contract, and high-confidence secret tokens. Both rules are
    // never waiver-eligible, so the suppression pass below never applies.
    for v in secrets::check_files(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }
    for v in secrets::check_tokens(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }

    // AG-DOC-002: canonical documentation and configuration placement
    // (ADR naming, duplicated root docs, ad-hoc root config files).
    for v in doc_placement::check(input.snapshot, cwd) {
        out.push_violation(v);
    }

    // AG-DOC-001: always-on context-budget hints (advisory warnings; they
    // are not waiver-eligible and never fail the run on their own).
    for v in doc_budget::check(input.snapshot, cwd) {
        out.push_violation(v);
    }
    // AG-PORT-001: machine/user-specific absolute paths in tracked source,
    // config, workflow, and test content.
    for v in portability::check(input.snapshot, cwd) {
        out.push_violation(v);
    }

    // AG-GATE-003: false-green / exit-swallow syntax in workflows, shell
    // scripts, mise.toml, and test files (quality-gate §14). Waiver-eligible.
    for v in gate_false_green::check(input.snapshot, cwd) {
        out.push_violation(v);
    }

    // AG-TEST-001: test-quality hints for integration / e2e / contract test
    // files. Advisory warnings: they never fail the run (exit stays 0).
    for v in test_smells::check(input.snapshot, cwd) {
        out.push_violation(v);
    }

    // AG-DEP-001: dependency pinning & supply-chain hints (warnings only;
    // never waiver-eligible, so the suppression pass below never applies).
    for v in dep_pinning::check(input.snapshot, cwd) {
        out.push_violation(v);
    }

    // AG-SEC-003: high-risk code pattern security hints (warnings only).
    for v in sec_hints::check(input.snapshot, cwd) {
        out.push_violation(v);
    }

    // AG-HARNESS-001: Stop-hook exit 2 contract and Supervisor deny-rule
    // integrity in `.claude/`. Error rule, waiver-eligible.
    for v in supervisor::harness::check(input.snapshot, cwd, &mut out) {
        out.push_violation(v);
    }

    // AG-EXEC-001: unbounded waits and foreground GUI takeover hints in
    // scripts, tests, and automation configs. Warning (hint) rule; the
    // violations keep exit code 0 unless `--all` escalates them.
    for v in exec_hints::check(input.snapshot, cwd) {
        out.push_violation(v);
    }

    // Waiver suppression: only waiver-eligible rules with a fully valid
    // waiver are exempt. AG-WAIVER-001 violations are never suppressed, and
    // warning findings (never waiver-eligible) always stay in the report.
    // A `paths:`-scoped waiver exempts only violations under its globs.
    out.violations.retain(|v| {
        !waived.iter().any(|(rule, scope)| {
            *rule == v.rule_id
                && scope
                    .as_ref()
                    .is_none_or(|set| set.is_match(v.file.as_str()))
        })
    });
    out
}

/// Resolve the `base..HEAD` diff base commit for a diff-based AG-* rule.
/// Returns `None` and pushes a diagnostic when the base cannot be resolved
/// or the repository has no HEAD commit: an explicitly requested base must
/// resolve (caller error, fail closed); an environment-provided base that
/// was not fetched only reports NOT_RUN, so CI runs never break on checkout
/// scope. A repository without any commit has no base..HEAD diff to audit.
pub(crate) fn resolve_base(
    cwd: &Path,
    base: &str,
    strict: bool,
    rule: AgRuleId,
    diagnostics: &mut Vec<CheckDiagnostic>,
) -> Option<String> {
    let resolved = gate_diff::git_out(
        cwd,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{base}^{{commit}}"),
        ],
    );
    let Ok(commit) = resolved.map(|s| s.trim().to_string()) else {
        diagnostics.push(CheckDiagnostic {
            rule_id: rule.as_str().to_string(),
            message: if strict {
                format!("diff base `{base}` does not resolve to a commit")
            } else {
                format!(
                    "diff base `{base}` is not available; {} diff scan NOT_RUN",
                    rule.as_str()
                )
            },
            required: strict,
        });
        return None;
    };
    if gate_diff::git_out(cwd, &["rev-parse", "--verify", "--quiet", "HEAD"]).is_err() {
        diagnostics.push(CheckDiagnostic {
            rule_id: rule.as_str().to_string(),
            message: format!(
                "repository has no HEAD commit; {} diff scan NOT_RUN",
                rule.as_str()
            ),
            required: false,
        });
        return None;
    }
    Some(commit)
}

/// Read a file's staged bytes from the index. `None` when the path is
/// not in the index (or is tracked as a symlink/gitlink); `Some(Err(..))`
/// when the blob could not be fetched from the object store. Fetch failure
/// and content decoding are deliberately distinct: content scanners can
/// treat a fetch failure as fail-closed while still skipping undecodable
/// bytes.
pub(crate) fn read_index_blob(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    path: &str,
) -> Option<Result<Vec<u8>, String>> {
    let entry = snapshot
        .entries
        .iter()
        .find(|e| e.path == path && !e.is_symlink() && !e.is_gitlink())?;
    Some(crate::index::read_blob(cwd, &entry.oid))
}

/// Read a text file's staged content from the index. `None` when the path is
/// not in the index; `Some(Err(..))` when the blob exists but is not UTF-8,
/// or when the path is tracked as a symlink/gitlink rather than a regular
/// file (tracked non-regular config fails closed; the link target is never
/// followed).
pub(crate) fn read_index_text(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    path: &str,
) -> Option<Result<String, String>> {
    let entry = snapshot.entries.iter().find(|e| e.path == path)?;
    if entry.is_symlink() || entry.is_gitlink() {
        return Some(Err(format!(
            "{path} is tracked as a {} rather than a regular file; refusing to read the link target",
            if entry.is_gitlink() {
                "gitlink (submodule)"
            } else {
                "symlink"
            }
        )));
    }
    let bytes = match read_index_blob(snapshot, cwd, path)? {
        Ok(bytes) => bytes,
        Err(e) => return Some(Err(e)),
    };
    Some(
        String::from_utf8(bytes)
            .map_err(|e| format!("{path}: staged content is not valid UTF-8: {e}")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_match_normative_registry() {
        let all: Vec<&str> = [
            AgRuleId::AgCi001,
            AgRuleId::AgCi002,
            AgRuleId::AgCi003,
            AgRuleId::AgCi004,
            AgRuleId::AgGate001,
            AgRuleId::AgGate002,
            AgRuleId::AgWt001,
            AgRuleId::AgSkill001,
            AgRuleId::AgSot001,
            AgRuleId::AgSec001,
            AgRuleId::AgSec002,
            AgRuleId::AgMedia001,
            AgRuleId::AgTmp001,
            AgRuleId::AgPy001,
            AgRuleId::AgWaiver001,
            AgRuleId::AgGate003,
            AgRuleId::AgTest001,
            AgRuleId::AgDoc001,
            AgRuleId::AgDoc002,
            AgRuleId::AgPort001,
            AgRuleId::AgHarness001,
            AgRuleId::AgExec001,
            AgRuleId::AgDep001,
            AgRuleId::AgSec003,
        ]
        .iter()
        .map(|r| r.as_str())
        .collect();
        assert_eq!(
            all,
            vec![
                "AG-CI-001",
                "AG-CI-002",
                "AG-CI-003",
                "AG-CI-004",
                "AG-GATE-001",
                "AG-GATE-002",
                "AG-WT-001",
                "AG-SKILL-001",
                "AG-SOT-001",
                "AG-SEC-001",
                "AG-SEC-002",
                "AG-MEDIA-001",
                "AG-TMP-001",
                "AG-PY-001",
                "AG-WAIVER-001",
                "AG-GATE-003",
                "AG-TEST-001",
                "AG-DOC-001",
                "AG-DOC-002",
                "AG-PORT-001",
                "AG-HARNESS-001",
                "AG-EXEC-001",
                "AG-DEP-001",
                "AG-SEC-003"
            ]
        );
    }

    #[test]
    fn waiver_eligibility_matches_registry_table() {
        assert!(AgRuleId::AgCi001.waiver_eligible());
        assert!(!AgRuleId::AgCi002.waiver_eligible());
        assert!(AgRuleId::AgCi003.waiver_eligible());
        assert!(AgRuleId::AgCi004.waiver_eligible());
        assert!(!AgRuleId::AgGate001.waiver_eligible());
        assert!(AgRuleId::AgGate002.waiver_eligible());
        assert!(AgRuleId::AgWt001.waiver_eligible());
        assert!(AgRuleId::AgSkill001.waiver_eligible());
        assert!(AgRuleId::AgSot001.waiver_eligible());
        assert!(!AgRuleId::AgSec001.waiver_eligible());
        assert!(!AgRuleId::AgSec002.waiver_eligible());
        assert!(!AgRuleId::AgPy001.waiver_eligible());
        assert!(!AgRuleId::AgMedia001.waiver_eligible());
        assert!(AgRuleId::AgTmp001.waiver_eligible());
        assert!(!AgRuleId::AgWaiver001.waiver_eligible());
        assert!(AgRuleId::AgGate003.waiver_eligible());
        assert!(!AgRuleId::AgTest001.waiver_eligible());
        assert!(!AgRuleId::AgDoc001.waiver_eligible());
        assert!(AgRuleId::AgDoc002.waiver_eligible());
        assert!(AgRuleId::AgPort001.waiver_eligible());
        assert!(AgRuleId::AgHarness001.waiver_eligible());
        assert!(!AgRuleId::AgExec001.waiver_eligible());
        assert!(!AgRuleId::AgDep001.waiver_eligible());
        assert!(!AgRuleId::AgSec003.waiver_eligible());
    }
}
