//! False-green / exit-swallow syntax rejection (AG-GATE-003,
//! `guard-rules.md` §7, `quality-gate` SKILL.md §14, `gate-honesty.md`).
//!
//! Norm: a validation run that silently swallows failures is a false green
//! (`quality-gate` §14: "ignored exit code / `|| true`", "no-fail option",
//! "skipped test / `.only`"). The following patterns are Error violations,
//! waiver-eligible only (issue + expiry):
//!
//! - `|| true` and `|| :` (exit-code swallowing)
//! - `; exit 0` after a validation step
//! - `--passWithNoTests` (no-fail option turning an empty run green)
//! - focused-test leftovers: `.only(` (`test.only` / `it.only` /
//!   `describe.only`)
//!
//! Documented narrow readings of the registry wording:
//!
//! - Targets are tracked workflow YAML (`.github/workflows/*.yml` and
//!   `.yaml`), shell scripts (`*.sh` / `*.bash`), `mise.toml` (basename,
//!   any directory), and test files.
//! - `; exit 0` is flagged only on the validation-step carriers (workflows,
//!   shell scripts, `mise.toml`), not in test files, where fixture stub
//!   scripts legitimately end with explicit exit codes (guard's own
//!   `tests/contract.rs` stubs do).
//! - A "test file" is a file under a `test` / `tests` / `__tests__` /
//!   `spec` / `specs` / `e2e` directory, or with a basename shaped like a
//!   test (`.test.` / `.spec.` infix, `test_` prefix, `_test.` / `_test`
//!   suffix, camelCase `test<Name>` / bare `test.<ext>` — guard#145) or
//!   named `*integration*` / `*e2e*` / `*contract*`.
//! - `.only(` is flagged only in test files (focused-test leftovers); the
//!   other patterns apply to all four targets.
//! - Lines that are entirely comments (`#`, `//`) are skipped to avoid
//!   flagging prose; inline text after code on the same line is still
//!   matched. Non-UTF-8 (binary) content is not scanned, mirroring
//!   AG-SEC-002; a blob read failure is skipped the same way (no partial
//!   content can match a pattern).

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// One AG-GATE-003 pattern: a deterministic reader-facing message plus the
/// regex that triggers it.
struct GatePattern {
    message: &'static str,
    re: Regex,
}

fn pattern(message: &'static str, re: &str) -> GatePattern {
    GatePattern {
        message,
        re: Regex::new(re).expect("AG-GATE-003 pattern compiles"),
    }
}

/// Exit-swallow / no-fail patterns for workflow YAML, shell scripts, and
/// `mise.toml` (`; exit 0` included: these are the validation-step
/// carriers).
static VALIDATION_PATTERNS: LazyLock<Vec<GatePattern>> = LazyLock::new(|| {
    vec![
        pattern(
            "exit-swallowing `|| true` suppresses the failure exit code; fix the underlying failure instead of forcing a false green",
            r"\|\|\s*true\b",
        ),
        pattern(
            "exit-swallowing `|| :` suppresses the failure exit code; fix the underlying failure instead of forcing a false green",
            r"\|\|\s*:(?:\s|;|$)",
        ),
        pattern(
            "`; exit 0` after a validation step forces a false green; let the validation failure fail the run",
            r";\s*exit\s+0\b",
        ),
        pattern(
            "no-fail option `--passWithNoTests` turns an empty test run into a green result; remove it so a run with zero collected tests fails closed",
            r"--passWithNoTests\b",
        ),
    ]
});

/// Patterns scanned in test files: the exit-swallow / no-fail patterns
/// except `; exit 0` (see module doc), plus focused-test leftovers.
static TEST_FILE_PATTERNS: LazyLock<Vec<GatePattern>> = LazyLock::new(|| {
    vec![
        pattern(
            "exit-swallowing `|| true` suppresses the failure exit code; fix the underlying failure instead of forcing a false green",
            r"\|\|\s*true\b",
        ),
        pattern(
            "exit-swallowing `|| :` suppresses the failure exit code; fix the underlying failure instead of forcing a false green",
            r"\|\|\s*:(?:\s|;|$)",
        ),
        pattern(
            "no-fail option `--passWithNoTests` turns an empty test run into a green result; remove it so a run with zero collected tests fails closed",
            r"--passWithNoTests\b",
        ),
        pattern(
            "focused test leftover `.only(` (test.only / it.only / describe.only) runs only a subset while reporting green; remove the focus filter",
            r"\.\s*only\s*\(",
        ),
    ]
});

/// AG-GATE-003: scan the tracked index for false-green / exit-swallow
/// syntax. Line-numbered Error violations.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    let mut violations: Vec<AgViolation> = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() {
            continue;
        }
        let Some(patterns) = target_patterns(&entry.path) else {
            continue;
        };
        let text = match read_index_text(snapshot, cwd, &entry.path) {
            None => continue,
            Some(Err(_)) => continue,
            Some(Ok(t)) => t,
        };
        let mut seen: Vec<(u32, usize)> = Vec::new();
        for logical in logical_lines(&text) {
            let trimmed = logical.text.trim_start();
            if trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            for (i, p) in patterns.iter().enumerate() {
                for m in p.re.find_iter(&logical.text) {
                    // Attribute the violation to the physical line holding
                    // the end of the match — for a statement split across
                    // lines that is the continuation line carrying the
                    // swallowing token (`true`, `:`, `exit 0`), not the
                    // logical line's first physical line (guard#145).
                    let line_no = logical.line_of(m.end().saturating_sub(1));
                    if !seen.contains(&(line_no, i)) {
                        seen.push((line_no, i));
                        violations.push(
                            AgViolation::new(AgRuleId::AgGate003, &entry.path, p.message)
                                .at_line(line_no),
                        );
                    }
                }
            }
        }
    }
    violations
}

/// One logical line: physical lines joined across shell continuations
/// (trailing `\`, `||`, `&&`, `|`), with the byte span of each contributing
/// physical line inside `text` so matches can be attributed to the line
/// that really contains them (guard#145).
#[derive(Debug)]
struct LogicalLine {
    text: String,
    /// `(1-based physical line, byte start, byte end)` per contributing
    /// physical line, in document order. End is exclusive and includes the
    /// single joining space when another segment follows.
    spans: Vec<(u32, usize, usize)>,
}

impl LogicalLine {
    /// The 1-based physical line containing byte offset `offset`.
    fn line_of(&self, offset: usize) -> u32 {
        self.spans
            .iter()
            .rev()
            .find(|(_, start, _)| offset >= *start)
            .map(|(line, _, _)| *line)
            .unwrap_or(1)
    }
}

/// Physical lines joined across shell continuations, paired with the byte
/// spans of each contributing physical line. A line-split `cmd ||\n  true`
/// is one statement and must be matched as one; otherwise the exit-swallow
/// bypasses the scan.
fn logical_lines(text: &str) -> Vec<LogicalLine> {
    let mut out: Vec<LogicalLine> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        let number = (i + 1) as u32;
        let continued = out
            .last()
            .is_some_and(|current: &LogicalLine| continues_expression(&current.text));
        match out.last_mut() {
            Some(current) if continued => {
                if current.text.ends_with('\\') {
                    // Shell deletes the backslash at a line continuation;
                    // keeping it would leave `|| \ true`, which no longer
                    // matches the `|| true` / `|| :` patterns.
                    current.text.pop();
                }
                current.text.push(' ');
                let start = current.text.len();
                current.text.push_str(line.trim_start());
                let end = current.text.len();
                current.spans.push((number, start, end));
            }
            _ => out.push(LogicalLine {
                text: line.to_string(),
                spans: vec![(number, 0, line.len())],
            }),
        }
    }
    out
}

/// Whether a logical line is syntactically continued onto the next line.
fn continues_expression(line: &str) -> bool {
    let trimmed = line.trim_end();
    // A comment line never continues: in shell a comment runs to the end of
    // the line, so a trailing `|` / `\` inside it does not join the next
    // line, and joining would hide the next statement behind the comment
    // skip in `check`.
    let content = trimmed.trim_start();
    if content.starts_with('#') || content.starts_with("//") {
        return false;
    }
    trimmed.ends_with('\\')
        || trimmed.ends_with("||")
        || trimmed.ends_with("&&")
        || trimmed.ends_with('|')
}

/// The pattern set for one index path, or `None` when the path is not an
/// AG-GATE-003 target.
fn target_patterns(path: &str) -> Option<&'static Vec<GatePattern>> {
    let lowered = path.to_ascii_lowercase();
    if lowered.starts_with(".github/workflows/")
        && (lowered.ends_with(".yml") || lowered.ends_with(".yaml"))
    {
        return Some(&VALIDATION_PATTERNS);
    }
    if lowered.ends_with(".sh") || lowered.ends_with(".bash") {
        return Some(&VALIDATION_PATTERNS);
    }
    if lowered.rsplit('/').next() == Some("mise.toml") {
        return Some(&VALIDATION_PATTERNS);
    }
    if is_test_path(path) {
        return Some(&TEST_FILE_PATTERNS);
    }
    None
}

/// Whether `path` names a test file (AG-GATE-003 target; see the module doc
/// for the exact shapes).
pub(super) fn is_test_path(path: &str) -> bool {
    let basename = path.rsplit('/').next().unwrap_or(path);
    // camelCase `test<Name>` and bare `test.<ext>` conventions
    // (`testIsolatedInstall.sh`, `test.py`); case matters here, so this
    // runs on the original basename before lowercasing (guard#145).
    if let Some(rest) = basename.strip_prefix("test")
        && rest
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == '.')
    {
        return true;
    }
    let lowered = path.to_ascii_lowercase();
    let mut segments = lowered.split('/');
    let basename = segments.next_back().unwrap_or("");
    if segments.any(|s| matches!(s, "test" | "tests" | "__tests__" | "spec" | "specs" | "e2e")) {
        return true;
    }
    basename.contains(".test.")
        || basename.contains(".spec.")
        || basename.starts_with("test_")
        || basename.contains("_test.")
        || basename.ends_with("_test")
        || basename.contains("integration")
        || basename.contains("e2e")
        || basename.contains("contract")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_shapes_are_recognized() {
        for p in [
            "tests/ag_rules.rs",
            "test/unit.spec.ts",
            "__tests__/a.ts",
            "spec/models/user_spec.rb",
            "e2e/check.sh",
            "suite/e2e/spec.ts",
            "src/user.test.js",
            "src/user.spec.tsx",
            "foo_test.go",
            "src/integration_suite.rs",
            "src/Contract.test.tsx",
            // guard#145: camelCase `test<Name>` and bare `test.<ext>`.
            "scripts/testIsolatedInstall.sh",
            "scripts/testGuardAdopt.sh",
            "scripts/test.py",
            "tools/testSyncDotfiles.sh",
        ] {
            assert!(is_test_path(p), "{p} should be a test path");
        }
    }

    #[test]
    fn camel_test_prefix_requires_name_boundary() {
        // `testimony` / `testing` are not the `test<Name>` convention; a
        // `test/` directory segment still counts via the segment arm.
        assert!(!is_test_path("scripts/testimony.sh"));
        assert!(!is_test_path("src/testing_utils.ts"));
        assert!(is_test_path("test/foo.ts"));
    }

    #[test]
    fn non_test_paths_are_not_test_targets() {
        for p in [
            "src/main.rs",
            "src/attestation.rs",
            "latest.txt",
            "contest.md",
            "docs/testing-guide.md",
            "mise.toml",
        ] {
            assert!(!is_test_path(p), "{p} should not be a test path");
        }
    }

    #[test]
    fn patterns_match_registry_syntax_only() {
        for (re, yes, no) in [
            (
                r"\|\|\s*true\b",
                vec!["cmd || true", "cmd||true"],
                vec!["|| ||", "cmd || truly"],
            ),
            (
                r"\|\|\s*:(?:\s|;|$)",
                vec!["cmd || :", "cmd || :;", "cmd||: echo"],
                vec!["key: value"],
            ),
            (
                r";\s*exit\s+0\b",
                vec!["make check; exit 0", "make check ;exit 0"],
                vec!["if failed; exit 1; fi"],
            ),
            (
                r"--passWithNoTests\b",
                vec!["vitest --passWithNoTests"],
                vec!["passWithNoTests"],
            ),
            (
                r"\.\s*only\s*\(",
                vec!["it.only('x')", "test.only('x')", "describe . only ( 'x' )"],
                vec!["only('x')"],
            ),
        ] {
            let re = Regex::new(re).unwrap();
            for s in yes {
                assert!(re.is_match(s), "{re} should match {s:?}");
            }
            for s in no {
                assert!(!re.is_match(s), "{re} should not match {s:?}");
            }
        }
    }

    #[test]
    fn line_split_exit_swallow_is_detected() {
        // A statement split across lines is one logical line: `||` at the
        // end and `true` on the next line must land in the same match
        // window; the match is attributed to the physical line holding
        // `true` (guard#145).
        let joined = logical_lines("make check ||\n  true\n");
        assert_eq!(joined.len(), 1);
        let m = Regex::new(r"\|\|\s*true\b")
            .unwrap()
            .find(&joined[0].text)
            .unwrap();
        assert_eq!(joined[0].line_of(m.end() - 1), 2);

        let joined = logical_lines("make check ||\n  :\n");
        assert_eq!(joined.len(), 1);
        let m = Regex::new(r"\|\|\s*:(?:\s|;|$)")
            .unwrap()
            .find(&joined[0].text)
            .unwrap();
        assert_eq!(joined[0].line_of(m.end() - 1), 2);

        // Unrelated lines keep their own logical lines and numbers.
        let joined = logical_lines("grep foo |\n  head\ngit commit --no-verify-hint || true\n");
        assert_eq!(joined.len(), 2);
        assert_eq!(joined[1].spans[0].0, 3);

        // Trailing backslash continuations join too.
        let joined = logical_lines("make check \\\n  || true\n");
        assert_eq!(joined.len(), 1);
        let m = Regex::new(r"\|\|\s*true\b")
            .unwrap()
            .find(&joined[0].text)
            .unwrap();
        assert_eq!(joined[0].line_of(m.end() - 1), 2);
    }

    #[test]
    fn comment_line_does_not_join_the_next_statement() {
        // A trailing `|` inside a shell comment does not continue the line;
        // the next physical line is a real statement and must stay scannable
        // (joining it into the comment silenced AG-GATE-003).
        let joined = logical_lines("# CI note |\ncargo test || true\n");
        assert_eq!(joined.len(), 2);
        assert_eq!(joined[1].spans[0].0, 2);
        let m = Regex::new(r"\|\|\s*true\b")
            .unwrap()
            .find(&joined[1].text)
            .unwrap();
        assert_eq!(joined[1].line_of(m.end() - 1), 2);

        // Indented `#` and `//` comment lines behave the same.
        assert_eq!(logical_lines("  # note \\\ncargo test || true\n").len(), 2);
        assert_eq!(logical_lines("// note ||\ncargo test || true\n").len(), 2);
    }

    #[test]
    fn backslash_newline_is_deleted_when_joining() {
        // `cargo test || \<newline>true` swallows the failure in shell; the
        // joined logical line must read `|| true` / `|| :` with the
        // backslash removed — whether it sits before or after the `||`.
        let joined_re = Regex::new(r"\|\|\s*(true\b|:(?:\s|;|$))").unwrap();
        for text in [
            "cargo test || \\\ntrue\n",
            "cargo test \\\n  || true\n",
            "cargo test || \\\n  :\n",
        ] {
            let joined = logical_lines(text);
            assert_eq!(joined.len(), 1, "{text:?}");
            assert!(
                joined_re.is_match(&joined[0].text),
                "{text:?} -> {joined:?}"
            );
        }
    }
}
