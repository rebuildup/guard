//! Protected gate-defining surface detection on the `base..HEAD` diff
//! (AG-GATE-002, `guard-rules.md` + `harness-enforcement.md` /
//! `review-policy.md`).
//!
//! Any change (added, modified, deleted, renamed, copied) to a protected
//! gate-defining surface on the `base..HEAD` diff is a violation unless the
//! repository declares a valid waiver (AG-GATE-002 is waiver-eligible with
//! issue + expiry). The rule is intentionally surface-level: "what changed
//! on a gate-defining file" is decidable from the diff alone, while "was
//! this specific change approved" is exactly what the waiver record (issue +
//! expiry) carries. There is no inline-justification escape here — unlike
//! AG-GATE-001, a commit-message or comment claim cannot authorize touching
//! the gate definition itself.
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
use std::path::Path;

pub fn check(
    cwd: &Path,
    base: &str,
    strict: bool,
) -> (Vec<AgViolation>, Vec<crate::checks::CheckDiagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(base_commit) =
        super::resolve_base(cwd, base, strict, AgRuleId::AgGate002, &mut diagnostics)
    else {
        return (Vec::new(), diagnostics);
    };
    let name_status = crate::checks::ag::gate_diff::git_out(
        cwd,
        &["diff", "--name-status", "-z", &base_commit, "HEAD"],
    )
    .unwrap_or_default();
    let violations = crate::checks::ag::gate_diff::parse_name_status(&name_status)
        .iter()
        .filter(|(status, path)| {
            // `status` may carry a score for renames/copies (e.g. `R100`).
            !status.is_empty() && is_protected(path)
        })
        .map(|(_, path)| {
            AgViolation::new(
                AgRuleId::AgGate002,
                path,
                "protected gate-defining surface modified on the base..HEAD diff without explicit authorization; agent-initiated `waivers:` additions to bypass a block are prohibited — obtain explicit user-approved authorization (AG-GATE-002 waiver with Issue and expiry) or fix the underlying violation instead",
            )
        })
        .collect();
    (violations, diagnostics)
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
    if path
        .strip_prefix(".claude/settings")
        .is_some_and(|rest| rest.ends_with(".json"))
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
        let (violations, diagnostics) = check(&dir, &base, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].file, "REVIEW.md");
        assert_eq!(violations[0].rule_id, AgRuleId::AgGate002);
        let _ = std::fs::remove_dir_all(&dir);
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
                .status()
                .unwrap()
                .success()
        );
    }
}
