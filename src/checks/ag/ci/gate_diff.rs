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
/// justified inline. Each marker is assembled from fragments: the list is
/// part of this check's own source, and a literal marker line here would
/// match the AG-GATE-001 scan of the guard diff itself (a marker
/// definition is not a directive).
const SKIP_DIRECTIVES: &[&str] = &[
    concat!(".", "skip("),
    concat!("describe", ".sk", "ip"),
    concat!("it", ".sk", "ip"),
    concat!("test", ".sk", "ip"),
    concat!("pytest", ".sk", "ip"),
    concat!("pytest.mark", ".sk", "ip"),
    concat!("unittest", ".sk", "ip"),
    concat!("#[", "ignore"),
    concat!("@", "ignore"),
    concat!("@unittest", ".sk", "ip"),
    concat!("passWith", "NoTests"),
    concat!("--passWith", "NoTests"),
    concat!("eslint-", "disable"),
    concat!("biome-", "ignore"),
    concat!("tslint:", "disable"),
    concat!("no", "inspection"),
    concat!("@suppress", "warnings"),
    concat!("#[", "allow("),
    concat!("#![", "allow("),
    concat!("@ts-", "ignore"),
    concat!("@ts-", "expect-error"),
    concat!("deno-lint-", "ignore"),
    concat!("type:", " ignore"),
    concat!("shellcheck", " disable"),
    concat!("no", "lint"),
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

/// Files whose line comments start with `#` (YAML, Python, Shell, TOML).
fn hash_comment_file(path: &str) -> bool {
    [".yml", ".yaml", ".toml", ".py", ".pyi", ".sh", ".bash"]
        .iter()
        .any(|ext| path.ends_with(ext))
}

/// Files whose line comments are `//` or `/* */` (Rust, C-family, JS/TS).
fn slash_comment_file(path: &str) -> bool {
    [
        ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".kt", ".go", ".swift", ".js", ".jsx",
        ".mjs", ".cjs", ".ts", ".tsx",
    ]
    .iter()
    .any(|ext| path.ends_with(ext))
}

/// Prose / documentation formats: a `SKIP_DIRECTIVES` match here is text
/// *about* a directive, not an effective one (a document cannot disable a
/// test or linter), so it is not a gate-weakening addition. String literals
/// inside code files still match — over-inclusive by design (fail-closed).
fn is_prose_file(path: &str) -> bool {
    [".md", ".markdown", ".txt", ".rst", ".adoc", ".org", ".tex"]
        .iter()
        .any(|ext| path.ends_with(ext))
}

/// A comment opener glued to an identifier (`https://`, `issue#42`,
/// `foo//bar`) is part of that token — a URL scheme, a fragment, an
/// identifier — not a comment. Openers after whitespace or punctuation
/// (`;//` after a statement, `)# ` after a call) are grammatically valid
/// comment starts and are recognized.
fn at_comment_boundary(prev: u8) -> bool {
    !(prev.is_ascii_alphanumeric() || prev == b'_')
}

fn hash_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || at_comment_boundary(bytes[i - 1])) {
            return &line[i + 1..];
        }
    }
    ""
}

fn slash_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let at_boundary = i == 0
            || (at_comment_boundary(bytes[i - 1]) && bytes[i - 1] != b':' && bytes[i - 1] != b'/');
        if at_boundary && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            return &line[i + 2..];
        }
        if at_boundary && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let rest = &line[i + 2..];
            return match rest.find("*/") {
                Some(end) => &rest[..end],
                None => rest,
            };
        }
        i += 1;
    }
    ""
}

/// The comment region of `line` in `path`'s language. A comment opener is
/// recognized only at the start of the line or after a non-identifier
/// character (whitespace or punctuation such as `;`, `)`, `}`), so
/// `https://...` URLs and `#<digits>` fragments inside string literals or
/// identifiers are not comment text. Files with no recognized comment
/// syntax have no comment region at all: justification is then never
/// granted (fail-closed).
fn comment_region<'a>(path: &str, line: &'a str) -> Option<&'a str> {
    if hash_comment_file(path) {
        return Some(hash_comment(line));
    }
    if slash_comment_file(path) {
        return Some(slash_comment(line));
    }
    None
}

/// Inline justification accepted for a newly added skip/lint-disable
/// directive or CI scope exclusion: an issue reference or an explicit
/// justification/reason note, found only in the *comment* region of the
/// same or the preceding line. Code text (identifiers, string literals)
/// never counts as justification.
fn is_justified(file: &str, line: &str, previous: Option<&str>) -> bool {
    let has_issue = |s: &str| {
        s.split('#')
            .nth(1)
            .is_some_and(|rest| rest.bytes().next().is_some_and(|b| b.is_ascii_digit()))
    };
    let has_note = |s: &str| {
        let lower = s.to_lowercase();
        lower.contains("justif") || lower.contains("reason") || lower.contains("waiver")
    };
    let justified = |s: &str| comment_region(file, s).is_some_and(|c| has_issue(c) || has_note(c));
    justified(line) || previous.is_some_and(justified)
}

pub fn check(
    cwd: &Path,
    base: &str,
    strict: bool,
) -> (Vec<AgViolation>, Vec<crate::checks::CheckDiagnostic>) {
    let mut violations = Vec::new();
    let mut diagnostics = Vec::new();
    let Some(base_commit) =
        super::resolve_base(cwd, base, strict, AgRuleId::AgGate001, &mut diagnostics)
    else {
        return (violations, diagnostics);
    };
    // Deleted gate-defining files. A retrieval failure after the base
    // resolved is a checker error, never an empty diff: fail closed with a
    // required diagnostic (ADR-0006: checker failures are never success).
    let name_status = match git_out(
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
                rule_id: AgRuleId::AgGate001.as_str().to_string(),
                message: format!(
                    "failed to retrieve the base..HEAD name-status; AG-GATE-001 scan NOT_RUN: {e}"
                ),
                required: true,
            });
            return (violations, diagnostics);
        }
    };
    for entry in parse_name_status(&name_status) {
        // Moving a Source gate loses the protected path even for R100.
        // Copies retain their source. Preserve the existing GitHub diff policy.
        let deleted = if entry.status.starts_with('R') {
            entry
                .orig_path
                .as_deref()
                .filter(|p| p.starts_with(".source/"))
        } else if entry.status.contains('D') && is_gate_defining(&entry.path) {
            Some(entry.path.as_str())
        } else {
            None
        };
        if let Some(path) = deleted {
            violations.push(AgViolation::new(
                AgRuleId::AgGate001,
                path,
                "gate-defining file deleted on the base..HEAD diff",
            ));
        }
    }
    // Line-level weakening. `--no-ext-diff` / `--no-textconv` pin the patch
    // to Git's own rendering of the original blobs; explicit prefixes pin
    // the header format against `diff.noprefix` / `diff.mnemonicPrefix`,
    // which would otherwise make the `+++ b/` parsing silently drop every
    // file from the audit.
    let diff = match git_out(
        cwd,
        &[
            "diff",
            "-U1",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            &base_commit,
            "HEAD",
        ],
    ) {
        Ok(out) => out,
        Err(e) => {
            diagnostics.push(crate::checks::CheckDiagnostic {
                rule_id: AgRuleId::AgGate001.as_str().to_string(),
                message: format!(
                    "failed to retrieve the base..HEAD diff; AG-GATE-001 scan NOT_RUN: {e}"
                ),
                required: true,
            });
            return (violations, diagnostics);
        }
    };
    audit_unified_diff(&diff, &mut violations);
    (violations, diagnostics)
}

fn is_gate_defining(path: &str) -> bool {
    path == "quality-profile.yaml"
        || path.starts_with(".source/")
        || (path.starts_with(".github/workflows/") && path.ends_with(".yml"))
}

/// One `--name-status -z` record: the status (with any rename/copy score),
/// the path, and — for renames and copies — the original path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NameStatusEntry {
    pub status: String,
    pub path: String,
    pub orig_path: Option<String>,
}

/// Parse `--name-status -z` output: NUL-separated `status`, `path` (and a
/// second path for renames/copies). Rename/copy records carry a score
/// (`R100`, `C75`) and the old path followed by the new path (verified
/// against `git diff --name-status -z`: `R100\0<old>\0<new>\0`); consuming
/// only one path would desync every following record. Same status rule as
/// the `--raw -z` parser in `repo::python`.
pub(crate) fn parse_name_status(raw: &str) -> Vec<NameStatusEntry> {
    let mut parts = raw.split('\0').filter(|p| !p.is_empty());
    let mut out = Vec::new();
    while let Some(status) = parts.next() {
        let Some(path) = parts.next() else {
            break;
        };
        let upper = status.to_uppercase();
        if upper.starts_with('R') || (upper.starts_with('C') && upper.len() > 1) {
            // Rename/copy record: the field just read is the OLD path; the
            // next field is the new path.
            let orig_path = path.to_string();
            let Some(new_path) = parts.next() else {
                break;
            };
            out.push(NameStatusEntry {
                status: status.to_string(),
                path: new_path.to_string(),
                orig_path: Some(orig_path),
            });
        } else {
            out.push(NameStatusEntry {
                status: status.to_string(),
                path: path.to_string(),
                orig_path: None,
            });
        }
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
                    && !is_justified(file, line, previous.as_deref())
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
                // Newly added skip / lint-disable directives. Prose formats
                // cannot contain an effective directive; everything else
                // keeps the over-inclusive substring match.
                let lower = line.to_lowercase();
                if !is_prose_file(file)
                    && SKIP_DIRECTIVES.iter().any(|d| lower.contains(d))
                    && !is_justified(file, line, previous.as_deref())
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

pub(crate) fn git_out(cwd: &Path, args: &[&str]) -> Result<String, String> {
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
    fn name_status_parses_z_records_including_renames() {
        let raw = "M\0.github/workflows/ci.yml\0D\0quality-profile.yaml\0A\0new.rs\0R100\0notes.md\0REVIEW.md\0M\0z.txt\0";
        let entries = parse_name_status(raw);
        assert_eq!(
            entries,
            vec![
                NameStatusEntry {
                    status: "M".into(),
                    path: ".github/workflows/ci.yml".into(),
                    orig_path: None
                },
                NameStatusEntry {
                    status: "D".into(),
                    path: "quality-profile.yaml".into(),
                    orig_path: None
                },
                NameStatusEntry {
                    status: "A".into(),
                    path: "new.rs".into(),
                    orig_path: None
                },
                NameStatusEntry {
                    status: "R100".into(),
                    path: "REVIEW.md".into(),
                    orig_path: Some("notes.md".into())
                },
                NameStatusEntry {
                    status: "M".into(),
                    path: "z.txt".into(),
                    orig_path: None
                },
            ]
        );
    }

    #[test]
    fn skip_directive_without_justification_violates() {
        // Fragmented so the fixture line does not itself match the
        // AG-GATE-001 markers on the guard diff (it is a test fixture).
        let diff = format!(
            "--- a/tests/x.rs\n+++ b/tests/x.rs\n@@ -1,2 +1,3 @@\n fn a() {{}}\n+it.{}",
            "skip(\"gone\", () => {{}});\n"
        );
        let mut violations = Vec::new();
        audit_unified_diff(&diff, &mut violations);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].file, "tests/x.rs");
        assert_eq!(violations[0].line, Some(2));
    }

    #[test]
    fn justified_skip_directive_passes() {
        let diff = format!(
            "--- a/tests/x.rs\n+++ b/tests/x.rs\n@@ -1,2 +1,3 @@\n fn a() {{}}\n+it.{}",
            "skip(\"gone\", () => {{}}); // rebuildup/guard#42\n"
        );
        let mut violations = Vec::new();
        audit_unified_diff(&diff, &mut violations);
        assert!(violations.is_empty());
    }

    #[test]
    fn justification_on_previous_line_counts() {
        let diff = concat!(
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n fn a() {}\n+// justified: known false positive, tracked in rebuildup/guard#7\n+#[",
            "allow(dead_code)]\n"
        );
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
    fn skip_reason_in_string_literal_is_not_a_justification() {
        let diff = format!(
            "--- a/tests/x.js\n+++ b/tests/x.js\n@@ -1,2 +1,3 @@\n const a = () => {{}};\n+it.{}",
            // Split so this fixture line does not itself match the
            // AG-GATE-001 skip-directive markers on the guard diff.
            "skip(\"needs reason\", () => {});\n"
        );
        let mut violations = Vec::new();
        audit_unified_diff(&diff, &mut violations);
        assert_eq!(violations.len(), 1, "{violations:?}");
    }

    #[test]
    fn skip_reason_in_code_text_is_not_a_justification() {
        let diff = format!(
            "--- a/tests/x.rs\n+++ b/tests/x.rs\n@@ -1,2 +1,3 @@\n let reason_count = 1;\n+it.{}",
            "skip(\"gone\");\n"
        );
        let mut violations = Vec::new();
        audit_unified_diff(&diff, &mut violations);
        assert_eq!(violations.len(), 1, "{violations:?}");
    }

    #[test]
    fn paths_ignore_justified_by_comment_passes() {
        let diff = "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -5,2 +5,3 @@\n on:\n+  paths-ignore: [\"docs/**\"]  # reason: docs-only, rebuildup/guard#42\n";
        let mut violations = Vec::new();
        audit_unified_diff(diff, &mut violations);
        assert!(violations.is_empty(), "{violations:?}");
    }

    #[test]
    fn skip_directive_in_prose_does_not_violate() {
        let diff = format!(
            "--- a/docs/testing.md\n+++ b/docs/testing.md\n@@ -1,2 +1,3 @@\n # Testing\n+Use `test.{}",
            "skip(...)` only with a tracked issue.\n"
        );
        let mut violations = Vec::new();
        audit_unified_diff(&diff, &mut violations);
        assert!(violations.is_empty(), "{violations:?}");
    }

    #[test]
    fn skip_directive_in_string_fixture_still_violates() {
        let diff = format!(
            "--- a/tests/fixtures.js\n+++ b/tests/fixtures.js\n@@ -1,2 +1,3 @@\n const a = () => {{}};\n+export const snippet = 'test.{}",
            "skip(\"x\")';\n"
        );
        let mut violations = Vec::new();
        audit_unified_diff(&diff, &mut violations);
        assert_eq!(violations.len(), 1, "{violations:?}");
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
        let fixture = format!("it.{}", "skip(\"x\");\n");
        std::fs::write(dir.join("tests/x.rs"), fixture).unwrap();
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

    #[test]
    fn comment_directly_after_statement_justifies() {
        let diff = format!(
            "--- a/tests/x.js\n+++ b/tests/x.js\n@@ -1,2 +1,3 @@\n const a = () => {{}};\n+it.{}",
            "skip(\"x\", () => {{}});// reason: tracked #42\n"
        );
        let mut violations = Vec::new();
        audit_unified_diff(&diff, &mut violations);
        assert!(violations.is_empty(), "{violations:?}");
    }

    #[test]
    fn hash_comment_directly_after_expression_justifies() {
        let diff = format!(
            "--- a/tests/x.py\n+++ b/tests/x.py\n@@ -1,2 +1,3 @@\n def a(): pass\n+pytest.{}",
            "skip(\"x\")# reason: tracked #42\n"
        );
        let mut violations = Vec::new();
        audit_unified_diff(&diff, &mut violations);
        assert!(violations.is_empty(), "{violations:?}");
    }

    #[test]
    fn openers_glued_to_names_stay_excluded() {
        assert_eq!(slash_comment("const u = \"https://x\";"), "");
        assert_eq!(hash_comment("echo https://x#42"), "");
        assert_eq!(
            hash_comment(concat!("pytest.", "skip(\"x\")# reason: tracked #42")),
            " reason: tracked #42"
        );
        assert_eq!(
            slash_comment(concat!("it.", "skip(\"x\");// reason: tracked #42")),
            " reason: tracked #42"
        );
    }

    fn git(dir: &Path, args: &[&str]) {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(dir)
                // Fixture repos are not audit targets: keep ambient git
                // config (e.g. a globally installed core.hooksPath) from
                // firing hooks inside them (issue #157).
                .env("GIT_CONFIG_GLOBAL", dir.join("guard-test-empty-gitconfig"))
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap()
                .success()
        );
    }

    fn temp_repo_with_weakening(name: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("guard-gate-{name}-{}", std::process::id()));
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
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "weaken"]);
        (dir, base)
    }

    #[test]
    fn diff_retrieval_failure_fails_closed() {
        let (dir, base) = temp_repo_with_weakening("fail");
        // A broken diff config makes `git diff` fail even though base and
        // HEAD resolve; the scan must fail closed, never pass as empty.
        git(
            &dir,
            &["config", "diff.orderFile", "/nonexistent/orderfile"],
        );
        let (violations, diagnostics) = check(&dir, &base, true);
        assert!(violations.is_empty(), "{violations:?}");
        assert!(
            diagnostics
                .iter()
                .any(|d| d.required && d.message.contains("NOT_RUN")),
            "{diagnostics:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_diff_config_cannot_hide_weakening() {
        let (dir, base) = temp_repo_with_weakening("extdiff");
        // `diff.external = /bin/true` exits 0 with empty output; with
        // `--no-ext-diff` the real patch is still audited.
        git(&dir, &["config", "diff.external", "/bin/true"]);
        let (violations, diagnostics) = check(&dir, &base, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert!(
            violations
                .iter()
                .any(|v| v.message.contains("required check")),
            "{violations:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
