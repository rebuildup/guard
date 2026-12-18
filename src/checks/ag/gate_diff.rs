//! Gate weakening detection on the `base..HEAD` diff (AG-GATE-001,
//! `guard-rules.md` + `gate-honesty.md`).
//!
//! The diff is computed with Git between the caller-provided base ref and
//! `HEAD` (this is the `base..HEAD` surface from the rule registry; staged
//! but uncommitted content is out of its view). Detected weakening:
//!
//! - deletion of a whole gate-defining file (`.github/workflows/*.yml`,
//!   `quality-profile.yaml`);
//! - removal of a line that ran a required check (`mise run validate:*`,
//!   `cargo test` / `clippy` / `build`, `guard check`) from a workflow or
//!   the quality profile;
//! - removal of a lane declaration or CI scope entry from the quality
//!   profile;
//! - `paths-ignore` (unjustified exclusion from CI scope) added without a
//!   justification reference;
//! - a test `skip` / lint-disable directive newly added without a
//!   justification comment on the same or preceding line.
//!
//! No repo-level waiver applies: AG-GATE-001 is not waiver-eligible, so the
//! only accepted justification is an inline issue reference or justification
//! comment next to the change.

use super::{AgRuleId, AgViolation};
use std::path::Path;
use std::process::Command;

/// Newly added lines matching these markers are gate weakening unless
/// justified inline.
const SKIP_DIRECTIVES: &[&str] = &[
    ".skip(",
    "describe.skip",
    "it.skip",
    "test.skip",
    "pytest.skip",
    "pytest.mark.skip",
    "unittest.skip",
    "#[ignore",
    "@ignore",
    "@unittest.skip",
    "passWithNoTests",
    "--passWithNoTests",
    "eslint-disable",
    "biome-ignore",
    "tslint:disable",
    "noinspection",
    "@suppresswarnings",
    "#[allow(",
    "#![allow(",
    "@ts-ignore",
    "@ts-expect-error",
    "deno-lint-ignore",
    "type: ignore",
    "shellcheck disable",
    "nolint",
];

/// Removed lines in gate-defining files matching these markers deleted a
/// required check invocation.
const REQUIRED_CHECK_MARKERS: &[&str] = &[
    "validate:",
    "cargo test",
    "cargo clippy",
    "cargo build",
    "guard check",
];

/// Inline justification accepted for a newly added skip/lint-disable
/// directive or CI scope exclusion: an issue reference or an explicit
/// justification/reason note on the same or the preceding line.
fn is_justified(line: &str, previous: Option<&str>) -> bool {
    let has_issue = |s: &str| {
        s.split('#')
            .nth(1)
            .is_some_and(|rest| rest.bytes().next().is_some_and(|b| b.is_ascii_digit()))
    };
    let has_note = |s: &str| {
        let lower = s.to_lowercase();
        lower.contains("justif") || lower.contains("reason") || lower.contains("waiver")
    };
    has_issue(line) || has_note(line) || previous.is_some_and(|p| has_issue(p) || has_note(p))
}

pub fn check(
    cwd: &Path,
    base: &str,
    strict: bool,
) -> (Vec<AgViolation>, Vec<crate::checks::CheckDiagnostic>) {
    let mut violations = Vec::new();
    let mut diagnostics = Vec::new();
    let resolved = git_out(
        cwd,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{base}^{{commit}}"),
        ],
    );
    let Ok(base_commit) = resolved.map(|s| s.trim().to_string()) else {
        // An explicitly requested base must resolve (caller error); an
        // environment-provided base that was not fetched only reports
        // NOT_RUN, so CI runs never break on checkout scope.
        diagnostics.push(crate::checks::CheckDiagnostic {
            rule_id: AgRuleId::AgGate001.as_str().to_string(),
            message: if strict {
                format!("diff base `{base}` does not resolve to a commit")
            } else {
                format!("diff base `{base}` is not available; AG-GATE-001 diff scan NOT_RUN")
            },
            required: strict,
        });
        return (violations, diagnostics);
    };
    if git_out(cwd, &["rev-parse", "--verify", "--quiet", "HEAD"]).is_err() {
        // A repository without any commit has no base..HEAD diff to audit;
        // nothing can have been weakened yet.
        diagnostics.push(crate::checks::CheckDiagnostic {
            rule_id: AgRuleId::AgGate001.as_str().to_string(),
            message: "repository has no HEAD commit; AG-GATE-001 diff scan NOT_RUN".to_string(),
            required: false,
        });
        return (violations, diagnostics);
    }
    // Deleted gate-defining files.
    let name_status =
        git_out(cwd, &["diff", "--name-status", "-z", &base_commit, "HEAD"]).unwrap_or_default();
    for (status, path) in parse_name_status(&name_status) {
        if status.contains('D') && is_gate_defining(&path) {
            violations.push(AgViolation::new(
                AgRuleId::AgGate001,
                &path,
                "gate-defining file deleted on the base..HEAD diff",
            ));
        }
    }
    // Line-level weakening.
    let diff =
        git_out(cwd, &["diff", "-U1", "--no-color", &base_commit, "HEAD"]).unwrap_or_default();
    audit_unified_diff(&diff, &mut violations);
    (violations, diagnostics)
}

fn is_gate_defining(path: &str) -> bool {
    path == "quality-profile.yaml"
        || (path.starts_with(".github/workflows/") && path.ends_with(".yml"))
}

/// Parse `--name-status -z` output: NUL-separated `status`, `path` (and a
/// second path for renames/copies).
fn parse_name_status(raw: &str) -> Vec<(String, String)> {
    let mut parts = raw.split('\0').filter(|p| !p.is_empty());
    let mut out = Vec::new();
    while let Some(status) = parts.next() {
        let Some(path) = parts.next() else {
            break;
        };
        out.push((status.to_string(), path.to_string()));
    }
    out
}

/// Scan a unified diff for weakening added/removed lines, tracking per-file
/// line numbers from hunk headers.
fn audit_unified_diff(diff: &str, violations: &mut Vec<AgViolation>) {
    let mut file: Option<String> = None;
    let mut new_line: u32 = 0;
    // The previous non-header diff line (context or added): an immediately
    // preceding justification comment is accepted for a new directive.
    let mut previous: Option<String> = None;
    for raw in diff.lines() {
        if let Some(path) = raw.strip_prefix("+++ b/") {
            file = Some(path.to_string());
            previous = None;
            continue;
        }
        if raw.starts_with("--- ") {
            continue;
        }
        if let Some(header) = raw.strip_prefix("@@") {
            // `@@ -l,c +l,c @@`
            if let Some((_, rest)) = header.split_once('+') {
                let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                new_line = num.parse().unwrap_or(1).max(1);
            }
            continue;
        }
        if let Some(line) = raw.strip_prefix('+') {
            if let Some(file) = &file {
                // Unjustified CI scope exclusion.
                if (file.ends_with(".yml") || file == "quality-profile.yaml")
                    && line.contains("paths-ignore")
                    && !is_justified(line, previous.as_deref())
                {
                    violations.push(
                        AgViolation::new(
                            AgRuleId::AgGate001,
                            file,
                            "CI scope exclusion (`paths-ignore`) added without a justification",
                        )
                        .at_line(new_line),
                    );
                }
                // Newly added skip / lint-disable directives.
                let lower = line.to_lowercase();
                if SKIP_DIRECTIVES.iter().any(|d| lower.contains(d))
                    && !is_justified(line, previous.as_deref())
                {
                    violations.push(
                        AgViolation::new(
                            AgRuleId::AgGate001,
                            file,
                            "test skip / lint-disable directive added without justification",
                        )
                        .at_line(new_line),
                    );
                }
            }
            new_line += 1;
            previous = Some(line.trim().to_string());
        } else if let Some(line) = raw.strip_prefix('-') {
            if let Some(file) = &file {
                let lane_decl = file == "quality-profile.yaml"
                    && (line.contains("fast:")
                        || line.contains("integration:")
                        || line.contains("lanes:"));
                if lane_decl {
                    violations.push(AgViolation::new(
                        AgRuleId::AgGate001,
                        file,
                        "lane declaration removed from quality-profile.yaml",
                    ));
                } else if is_gate_defining(file)
                    && REQUIRED_CHECK_MARKERS.iter().any(|m| line.contains(m))
                {
                    violations.push(AgViolation::new(
                        AgRuleId::AgGate001,
                        file,
                        "required check invocation removed on the base..HEAD diff",
                    ));
                }
            }
            // Removed lines do not move new-file line numbers.
        } else if raw.starts_with(' ') || raw.is_empty() {
            previous = Some(raw.trim_start().to_string());
            new_line += 1;
        }
    }
}

fn git_out(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("git {:?} failed: {e}", args.first().unwrap_or(&"")))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_status_parses_z_pairs() {
        let raw = "M\0.github/workflows/ci.yml\0D\0quality-profile.yaml\0A\0new.rs\0";
        let entries = parse_name_status(raw);
        assert_eq!(
            entries,
            vec![
                ("M".into(), ".github/workflows/ci.yml".into()),
                ("D".into(), "quality-profile.yaml".into()),
                ("A".into(), "new.rs".into()),
            ]
        );
    }

    #[test]
    fn skip_directive_without_justification_violates() {
        let diff = "--- a/tests/x.rs\n+++ b/tests/x.rs\n@@ -1,2 +1,3 @@\n fn a() {}\n+it.skip(\"gone\", () => {});\n";
        let mut violations = Vec::new();
        audit_unified_diff(diff, &mut violations);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].file, "tests/x.rs");
        assert_eq!(violations[0].line, Some(2));
    }

    #[test]
    fn justified_skip_directive_passes() {
        let diff = "--- a/tests/x.rs\n+++ b/tests/x.rs\n@@ -1,2 +1,3 @@\n fn a() {}\n+it.skip(\"gone\", () => {}); // rebuildup/guard#42\n";
        let mut violations = Vec::new();
        audit_unified_diff(diff, &mut violations);
        assert!(violations.is_empty());
    }

    #[test]
    fn justification_on_previous_line_counts() {
        let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n fn a() {}\n+// justified: known false positive, tracked in rebuildup/guard#7\n+#[allow(dead_code)]\n";
        let mut violations = Vec::new();
        audit_unified_diff(diff, &mut violations);
        assert!(violations.is_empty(), "{violations:?}");
    }

    #[test]
    fn removed_required_check_violates() {
        let diff = "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -3,3 +3,2 @@\n concurrency:\n-  run: mise run validate:integration\n";
        let mut violations = Vec::new();
        audit_unified_diff(diff, &mut violations);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("required check"));
    }

    #[test]
    fn removed_lane_declaration_violates() {
        let diff = "--- a/quality-profile.yaml\n+++ b/quality-profile.yaml\n@@ -1,3 +1,2 @@\n lanes:\n-  fast: \"mise run validate:fast\"\n";
        let mut violations = Vec::new();
        audit_unified_diff(diff, &mut violations);
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(violations[0].message.contains("lane declaration"));
    }

    #[test]
    fn unjustified_paths_ignore_violates() {
        let diff = "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -5,2 +5,3 @@\n on:\n+  paths-ignore:\n+    - \"docs/**\"\n";
        let mut violations = Vec::new();
        audit_unified_diff(diff, &mut violations);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("CI scope exclusion"));
    }

    #[test]
    fn plain_additions_pass() {
        let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}\n";
        let mut violations = Vec::new();
        audit_unified_diff(diff, &mut violations);
        assert!(violations.is_empty());
    }

    #[test]
    fn temp_repo_diff_end_to_end() {
        let dir = std::env::temp_dir().join(format!("guard-gate-diff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        std::fs::write(
            dir.join(".github/workflows/ci.yml"),
            "run: mise run validate:integration\n",
        )
        .unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "base"]);
        let base = git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        std::fs::write(dir.join(".github/workflows/ci.yml"), "run: echo hi\n").unwrap();
        std::fs::create_dir_all(dir.join("tests")).unwrap();
        std::fs::write(dir.join("tests/x.rs"), "it.skip(\"x\");\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "weaken"]);
        let (violations, diagnostics) = check(&dir, &base, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert!(
            violations
                .iter()
                .any(|v| v.message.contains("required check")),
            "{violations:?}"
        );
        assert!(
            violations.iter().any(|v| v.file == "tests/x.rs"),
            "{violations:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn git(dir: &Path, args: &[&str]) {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(dir)
                .status()
                .unwrap()
                .success()
        );
    }
}
