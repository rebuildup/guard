//! Protected gate-defining surface detection on the `base..HEAD` diff
//! (AG-GATE-002, `guard-rules.md` + `harness-enforcement.md` /
//! `review-policy.md`).
//!
//! Any change (added, modified, deleted, renamed, copied) to a protected
//! gate-defining surface on the `base..HEAD` diff is a violation unless the
//! change is authorized through one of the two base-bound routes below
//! (guard#149). The rule is intentionally surface-level: "what changed on a
//! gate-defining file" is decidable from the diff alone, while "was this
//! specific change approved" must be decided from a record the candidate
//! diff itself cannot issue. There is no inline-justification escape here —
//! unlike AG-GATE-001, a commit-message or comment claim cannot authorize
//! touching the gate definition itself.
//!
//! Authorization routes (both read only the *base* side of the diff):
//!
//! 1. **Base-recorded content-bound approval.** The base commit's
//!    `quality-profile.yaml` carries a valid AG-GATE-002 waiver whose
//!    `paths:` scope matches the changed protected path and whose
//!    `approved_sha256:` equals the SHA-256 of the path's `HEAD` content
//!    (for `quality-profile.yaml`, the content with the `waivers:` block
//!    stripped). The owner lands the approval on the base branch first —
//!    that is the boundary a candidate cannot forge — and the approved
//!    diff is exactly the content the hash names: any later or additional
//!    change to the same path hashes differently and stays a violation.
//!    A waiver the candidate diff adds, edits, or re-dates is never an
//!    authorization (self-approval), however well-formed its fields are.
//! 2. **Shrink-only waiver withdrawal.** A `quality-profile.yaml` change
//!    whose only semantic effect is removing `waivers:` entries (every
//!    other key unchanged, the candidate waiver set a subset of the base
//!    set) monotonically shrinks the exemption surface, so it needs no
//!    approval: an expired, unapproved, or broad waiver can be withdrawn
//!    through a normal PR instead of deadlocking on its own removal.
//!    Any simultaneous non-waiver change (lane edits included) leaves
//!    the violation in place.
//!
//! Protected surfaces (`guard-rules.md` registry, verbatim):
//!
//! - `.github/workflows/**`
//! - `quality-profile.yaml`
//! - `REVIEW.md`
//! - `.claude/settings*.json`
//! - `CODEOWNERS` (root, `.github/`, or `docs/` — the three locations Git
//!   and GitHub recognize)
//!
//! The diff is computed with Git between the caller-provided base ref and
//! `HEAD`, the same `base..HEAD` surface AG-GATE-001 audits; staged but
//! uncommitted content is out of its view.

use super::{AgRuleId, AgViolation};
use crate::checks::ag::waiver::{IsoDate, Waiver};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Command;

pub fn check(
    cwd: &Path,
    base: &str,
    strict: bool,
    today: IsoDate,
) -> (Vec<AgViolation>, Vec<crate::checks::CheckDiagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(base_commit) =
        super::resolve_base(cwd, base, strict, AgRuleId::AgGate002, &mut diagnostics)
    else {
        return (Vec::new(), diagnostics);
    };
    let name_status = match crate::checks::ag::gate_diff::git_out(
        cwd,
        &[
            "diff",
            "--name-status",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            &base_commit,
            "HEAD",
        ],
    ) {
        Ok(out) => out,
        Err(e) => {
            diagnostics.push(crate::checks::CheckDiagnostic {
                rule_id: AgRuleId::AgGate002.as_str().to_string(),
                message: format!(
                    "failed to retrieve the base..HEAD name-status; AG-GATE-002 scan NOT_RUN: {e}"
                ),
                required: true,
            });
            return (Vec::new(), diagnostics);
        }
    };
    // Audit both sides of a rename/copy: the origin was a protected (or
    // formerly protected) path and is gone or moved, the destination is the
    // protected path now. Only single-path records carry `orig_path: None`.
    let mut paths = std::collections::BTreeSet::new();
    for entry in crate::checks::ag::gate_diff::parse_name_status(&name_status) {
        if entry.status.is_empty() {
            continue;
        }
        if let Some(orig) = entry.orig_path {
            paths.insert(orig);
        }
        paths.insert(entry.path);
    }
    // Authorization is decided from the base side only (guard#149): the
    // base profile's content-bound AG-GATE-002 approvals, plus the
    // shrink-only withdrawal route for the profile itself. A profile that
    // does not exist at the base yields no approvals and no withdrawal —
    // every protected change then stays a violation, which fails closed.
    let base_profile = git_show_bytes(cwd, &base_commit, "quality-profile.yaml");
    let base_approvals = base_profile
        .as_deref()
        .map(|bytes| base_gate_approvals(bytes, today))
        .unwrap_or_default();
    let violations = paths
        .iter()
        .filter(|path| is_protected(path))
        .filter(|path| {
            !is_authorized(
                cwd,
                &base_commit,
                path,
                base_profile.as_deref(),
                &base_approvals,
            )
        })
        .map(|path| {
            AgViolation::new(
                AgRuleId::AgGate002,
                path,
                "protected gate-defining surface modified on the base..HEAD diff without explicit authorization; agent-initiated `waivers:` additions to bypass a block are prohibited — obtain explicit user-approved authorization recorded on the base branch as a path-scoped, content-bound AG-GATE-002 waiver (`paths:` + `approved_sha256:` with Issue and expiry) before re-applying it, or fix the underlying violation instead",
            )
        })
        .collect();
    (violations, diagnostics)
}

/// Whether the protected change at `path` is authorized from the base side:
/// a shrink-only waiver withdrawal (profile only), or a base-recorded
/// AG-GATE-002 waiver whose `paths:` scope matches `path` and whose
/// `approved_sha256:` names the exact `HEAD` content of `path`.
fn is_authorized(
    cwd: &Path,
    base_commit: &str,
    path: &str,
    base_profile: Option<&[u8]>,
    base_approvals: &[Waiver],
) -> bool {
    if path == "quality-profile.yaml"
        && let Some(base) = base_profile
        && let Some(head) = git_show_bytes(cwd, "HEAD", path)
        && is_shrink_only_withdrawal(base, &head)
    {
        return true;
    }
    let Some(head) = git_show_bytes(cwd, "HEAD", path) else {
        // Deleted (or unreadable) at HEAD: no content exists for a
        // content-bound approval to name.
        return false;
    };
    let _ = base_commit;
    let digest = approved_content_sha256(path, &head);
    base_approvals.iter().any(|w| {
        w.approved_sha256.as_deref() == Some(digest.as_str())
            && w.path_matcher().is_some_and(|set| set.is_match(path))
    })
}

/// Valid AG-GATE-002 approvals recorded in the base profile. Loading goes
/// through the same validation as the candidate profile (issue reference,
/// unexpired `expires`, `paths:` + `approved_sha256:` binding), into a
/// throwaway outcome: base-side findings were already reported when that
/// profile was the candidate, and an invalid base entry simply approves
/// nothing (fail closed).
fn base_gate_approvals(profile_bytes: &[u8], today: IsoDate) -> Vec<Waiver> {
    let Ok(text) = std::str::from_utf8(profile_bytes) else {
        return Vec::new();
    };
    let mut sink = super::super::AuditOutcome::empty();
    crate::checks::ag::waiver::load_waivers(text, today, &mut sink)
        .into_iter()
        .filter(|w| w.rule_id == Some(AgRuleId::AgGate002))
        .collect()
}

/// SHA-256 (lower-case hex) of the content an AG-GATE-002 approval binds:
/// the file bytes, except for `quality-profile.yaml`, where the
/// `waivers:` block is stripped first so an approval recorded *in* that
/// block can name the rest of the profile without a self-reference.
fn approved_content_sha256(path: &str, bytes: &[u8]) -> String {
    let bound: Vec<u8> = if path == "quality-profile.yaml" {
        strip_waivers_block(&String::from_utf8_lossy(bytes)).into_bytes()
    } else {
        bytes.to_vec()
    };
    let digest = Sha256::digest(&bound);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Remove the top-level `waivers:` block: from its key line up to (but not
/// including) the next non-empty line at an indent less than or equal to
/// the key's. Everything else is kept byte-for-byte, so the result is
/// reproducible with plain text tools.
fn strip_waivers_block(text: &str) -> String {
    let mut out = String::new();
    let mut in_waivers = false;
    let mut waivers_indent = 0usize;
    for line in text.split_inclusive('\n') {
        let content = line.trim_end_matches(['\r', '\n']);
        let indent = content.len() - content.trim_start().len();
        let non_empty = !content.trim().is_empty();
        if in_waivers && non_empty && indent <= waivers_indent {
            in_waivers = false;
        }
        if !in_waivers && content.trim_start().starts_with("waivers:") && indent == 0 {
            in_waivers = true;
            waivers_indent = indent;
            continue;
        }
        if !in_waivers {
            out.push_str(line);
        }
    }
    out
}

/// Whether the base→HEAD profile change only shrinks the exemption
/// surface: both documents parse as mappings, every non-`waivers` key is
/// semantically identical, and each candidate waiver entry already
/// existed verbatim at the base (subset — removals only, never additions
/// or edits). Comments and formatting may differ freely; they change no
/// enforcement.
fn is_shrink_only_withdrawal(base: &[u8], head: &[u8]) -> bool {
    let (Ok(base_text), Ok(head_text)) = (std::str::from_utf8(base), std::str::from_utf8(head))
    else {
        return false;
    };
    let (Ok(mut base_value), Ok(mut head_value)) = (
        serde_yml::from_str::<serde_yml::Value>(base_text),
        serde_yml::from_str::<serde_yml::Value>(head_text),
    ) else {
        return false;
    };
    let (Some(base_map), Some(head_map)) =
        (base_value.as_mapping_mut(), head_value.as_mapping_mut())
    else {
        return false;
    };
    let base_waivers = base_map.remove("waivers");
    let head_waivers = head_map.remove("waivers");
    if base_value != head_value {
        return false;
    }
    let entries = |v: Option<serde_yml::Value>| -> Option<Vec<serde_yml::Value>> {
        match v {
            None => Some(Vec::new()),
            Some(v) => v.as_sequence().map(|s| s.as_slice().to_vec()),
        }
    };
    let (Some(base_entries), Some(head_entries)) = (entries(base_waivers), entries(head_waivers))
    else {
        return false;
    };
    head_entries.iter().all(|e| base_entries.contains(e))
}

/// Raw bytes of `path` at `rev`, or `None` when the path does not exist
/// there (or git cannot produce it — callers treat both as "no content",
/// which approves nothing).
fn git_show_bytes(cwd: &Path, rev: &str, path: &str) -> Option<Vec<u8>> {
    let spec = format!("{rev}:{path}");
    let output = Command::new("git")
        .args(["show", "--no-textconv", &spec])
        .current_dir(cwd)
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

/// Whether a repo-relative path is one of the protected gate-defining
/// surfaces from the `guard-rules.md` registry.
pub(crate) fn is_protected(path: &str) -> bool {
    if path == "quality-profile.yaml" || path == "REVIEW.md" {
        return true;
    }
    if path.starts_with(".github/workflows/") {
        return true;
    }
    // `.claude/settings*.json` is not a recursive glob: `*` must not match
    // `/`, so only files directly under `.claude/` are protected (same
    // semantics as `supervisor/harness.rs::is_settings_path`).
    if path
        .strip_prefix(".claude/settings")
        .is_some_and(|rest| !rest.contains('/') && rest.ends_with(".json"))
    {
        return true;
    }
    matches!(
        path,
        "CODEOWNERS" | ".github/CODEOWNERS" | "docs/CODEOWNERS"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn protected_surfaces_match_the_registry() {
        for path in [
            ".github/workflows/ci.yml",
            ".github/workflows/ci-router.yml",
            ".github/workflows/sub/dir.yml",
            "quality-profile.yaml",
            "REVIEW.md",
            ".claude/settings.json",
            ".claude/settings.local.json",
            "CODEOWNERS",
            ".github/CODEOWNERS",
            "docs/CODEOWNERS",
        ] {
            assert!(is_protected(path), "{path}");
        }
    }

    #[test]
    fn unprotected_paths_are_not_matched() {
        for path in [
            "src/main.rs",
            "quality-profile.yml",
            "review.md",
            ".github/workflow/x.yml",
            ".claude/settings.yaml",
            ".claude/settings.local.json5",
            ".claude/settings-old/sample.json",
            "scripts/CODEOWNERS",
            "sub/CODEOWNERS",
        ] {
            assert!(!is_protected(path), "{path}");
        }
    }

    #[test]
    fn temp_repo_gate_surface_end_to_end() {
        let dir = std::env::temp_dir().join(format!("guard-gate-surface-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        std::fs::write(dir.join("README.md"), "hi\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = crate::checks::ag::gate_diff::git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        std::fs::write(dir.join("REVIEW.md"), "# weakened\n").unwrap();
        std::fs::write(dir.join("src.rs"), "fn main() {}\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "change"]);
        let (violations, diagnostics) = check(&dir, &base, true, test_today());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].file, "REVIEW.md");
        assert_eq!(violations[0].rule_id, AgRuleId::AgGate002);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_today() -> IsoDate {
        IsoDate::parse("2026-12-18").unwrap()
    }

    /// A temp repo with `review` content + profile at base, then `head_files`
    /// written and committed. Returns (dir, base_commit).
    fn repo_with(
        name: &str,
        base_files: &[(&str, &str)],
        head_files: &[(&str, &str)],
    ) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("guard-gate149-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        for (path, content) in base_files {
            let p = dir.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, content).unwrap();
        }
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = crate::checks::ag::gate_diff::git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        for (path, content) in head_files {
            let p = dir.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, content).unwrap();
        }
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "candidate"]);
        (dir, base)
    }

    fn gate002_violations(dir: &Path, base: &str) -> Vec<AgViolation> {
        let (violations, diagnostics) = check(dir, base, true, test_today());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        violations
    }

    const PROFILE_NO_WAIVERS: &str = "lanes:\n  fast: \"mise run validate:fast\"\n  integration: \"mise run validate:integration\"\n";

    fn profile_with_approval(hash: &str) -> String {
        format!(
            "{PROFILE_NO_WAIVERS}waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: owner approved this exact review criteria change\n    issue: \"o/r#149\"\n    expires: \"2027-03-31\"\n    paths:\n      - \"REVIEW.md\"\n    approved_sha256: \"{hash}\"\n"
        )
    }

    #[test]
    fn base_approval_passes_only_the_exact_approved_content() {
        // ② approved content only: the base already records an approval
        // naming this exact REVIEW.md content; the candidate applies it.
        let approved = "# Review criteria, owner approved\n";
        let hash = approved_content_sha256("REVIEW.md", approved.as_bytes());
        let (dir, base) = repo_with(
            "approved",
            &[
                ("REVIEW.md", "# Review criteria\n"),
                ("quality-profile.yaml", &profile_with_approval(&hash)),
            ],
            &[("REVIEW.md", approved)],
        );
        assert!(gate002_violations(&dir, &base).is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // ③ same path, unapproved further change: content differs from
        // the hash the base approval names, so it must still violate.
        let (dir, base) = repo_with(
            "approved-plus",
            &[
                ("REVIEW.md", "# Review criteria\n"),
                ("quality-profile.yaml", &profile_with_approval(&hash)),
            ],
            &[("REVIEW.md", "# Review criteria, weakened beyond approval\n")],
        );
        let v = gate002_violations(&dir, &base);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].file, "REVIEW.md");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidate_issued_approval_never_authorizes() {
        // ① self-approval: no approval at base; the candidate adds both
        // the protected change and a well-formed bound waiver for it.
        let weakened = "# Review criteria, weakened\n";
        let hash = approved_content_sha256("REVIEW.md", weakened.as_bytes());
        let (dir, base) = repo_with(
            "self-approve",
            &[
                ("REVIEW.md", "# Review criteria\n"),
                ("quality-profile.yaml", PROFILE_NO_WAIVERS),
            ],
            &[
                ("REVIEW.md", weakened),
                ("quality-profile.yaml", &profile_with_approval(&hash)),
            ],
        );
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "REVIEW.md"),
            "self-issued approval must not authorize REVIEW.md: {v:?}"
        );
        assert!(
            v.iter().any(|x| x.file == "quality-profile.yaml"),
            "adding the waiver itself is a protected change: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shrink_only_withdrawal_passes_and_mixed_weakening_fails() {
        let legacy = "waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: legacy broad waiver\n    issue: \"o/r#1\"\n    expires: \"2026-12-17\"\n";
        let base_profile = format!("{PROFILE_NO_WAIVERS}{legacy}");

        // ④ withdrawal only — even of an expired waiver: the profile
        // change is exactly the removal in `head`, nothing else moves.
        let (dir, base) = repo_with(
            "withdraw",
            &[("quality-profile.yaml", &base_profile)],
            &[("quality-profile.yaml", PROFILE_NO_WAIVERS)],
        );
        assert!(gate002_violations(&dir, &base).is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // ⑤ withdrawal mixed with a lane weakening: the non-waiver part
        // of the profile changed, so the withdrawal route must not apply.
        let weakened_profile = "lanes:\n  fast: \"mise run validate:fast --relaxed\"\n  integration: \"mise run validate:integration\"\n";
        let (dir, base) = repo_with(
            "withdraw-plus",
            &[("quality-profile.yaml", &base_profile)],
            &[("quality-profile.yaml", weakened_profile)],
        );
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "quality-profile.yaml"),
            "withdrawal mixed with lane change must violate: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn withdrawal_helper_rejects_additions_and_edits() {
        let base = format!(
            "{PROFILE_NO_WAIVERS}waivers:\n  - rule_id: \"AG-CI-001\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n"
        );
        // Pure removal passes.
        assert!(is_shrink_only_withdrawal(
            base.as_bytes(),
            PROFILE_NO_WAIVERS.as_bytes()
        ));
        // Identical waivers pass (formatting-only change).
        assert!(is_shrink_only_withdrawal(base.as_bytes(), base.as_bytes()));
        // Editing a remaining waiver (expiry extension) is not a removal.
        let extended = base.replace("2027-01-01", "2028-01-01");
        assert!(!is_shrink_only_withdrawal(
            base.as_bytes(),
            extended.as_bytes()
        ));
        // Adding a waiver is not a withdrawal.
        let added = format!(
            "{base}  - rule_id: \"AG-CI-003\"\n    reason: r\n    issue: \"o/r#2\"\n    expires: \"2027-01-01\"\n"
        );
        assert!(!is_shrink_only_withdrawal(
            base.as_bytes(),
            added.as_bytes()
        ));
        // No base profile content to withdraw from.
        assert!(!is_shrink_only_withdrawal(
            b"",
            PROFILE_NO_WAIVERS.as_bytes()
        ));
    }

    #[test]
    fn profile_hash_ignores_the_waivers_block() {
        // The approval hash for quality-profile.yaml itself must not
        // change when only waivers: entries change — otherwise an
        // approval recorded inside the block could never name the
        // profile it lives in.
        let with_waiver =
            format!("{PROFILE_NO_WAIVERS}waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: r\n");
        let other_waiver = format!(
            "{PROFILE_NO_WAIVERS}waivers:\n  - rule_id: \"AG-CI-001\"\n    reason: different\n"
        );
        let h1 = approved_content_sha256("quality-profile.yaml", with_waiver.as_bytes());
        let h2 = approved_content_sha256("quality-profile.yaml", other_waiver.as_bytes());
        let h3 = approved_content_sha256("quality-profile.yaml", PROFILE_NO_WAIVERS.as_bytes());
        assert_eq!(h1, h2);
        assert_eq!(h1, h3);
        // ...but a lane change does move the hash.
        let lane_changed = with_waiver.replace("validate:fast\"", "validate:fast --x\"");
        assert_ne!(
            h1,
            approved_content_sha256("quality-profile.yaml", lane_changed.as_bytes())
        );
    }

    fn git(dir: &Path, args: &[&str]) {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(dir)
                .env(
                    "GIT_CONFIG_GLOBAL",
                    std::env::temp_dir().join("guard-test-gitconfig")
                )
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn temp_repo_renamed_protected_surface_is_caught_by_destination() {
        let dir = std::env::temp_dir().join(format!("guard-gate-rename-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        std::fs::write(dir.join("notes.md"), "hi\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = crate::checks::ag::gate_diff::git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        // Rename onto a protected destination; rename detection must
        // surface `REVIEW.md` as the changed protected path.
        std::fs::rename(dir.join("notes.md"), dir.join("REVIEW.md")).unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "rename"]);
        let (violations, diagnostics) = check(&dir, &base, true, test_today());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == AgRuleId::AgGate002 && v.file == "REVIEW.md"),
            "{violations:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_retrieval_failure_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("guard-gate-surface-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = crate::checks::ag::gate_diff::git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        std::fs::write(dir.join("file.txt"), "x\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "head"]);
        // A broken diff config makes `git diff` fail; the scan must fail
        // closed with a required diagnostic, never pass as empty.
        git(
            &dir,
            &["config", "diff.orderFile", "/nonexistent/orderfile"],
        );
        let (violations, diagnostics) = check(&dir, &base, true, test_today());
        assert!(violations.is_empty(), "{violations:?}");
        assert!(
            diagnostics
                .iter()
                .any(|d| d.required && d.message.contains("NOT_RUN")),
            "{diagnostics:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
