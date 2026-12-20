//! Unbounded waits and foreground GUI takeover hints (AG-EXEC-001,
//! `guard-rules.md` §9 + `skills/debug-execution/SKILL.md` +
//! `skills/non-interference-execution/SKILL.md` + `skills/herdr-runtime/SKILL.md`).
//!
//! Norm: managed execution must not hang the session on unbounded waits
//! ("wait には bounded timeout を指定し、永続 hang を Supervisor logic へ
//! 持ち込まない"), and foreground GUI takeover is never a default debug
//! route — it requires separate explicit current-interaction-owner
//! authorization ("Mandatory ... requests to finish never authorize
//! foreground takeover").
//!
//! AG-EXEC-001 is a **warning (hint)** rule: findings are advisory,
//! never waiver-eligible, and keep exit code 0 unless `--all` escalates
//! them.
//!
//! Documented narrow readings of the registry wording:
//!
//! - Scanned files ("scripts, tests, automation configs"): files with a
//!   script extension (`sh`, `bash`, `zsh`, `py`, `pyw`, `rb`, `pl`,
//!   `ps1`, `psm1`, `js`, `mjs`, `cjs`, `ts`, `mts`, `cts`), anything
//!   under `scripts/`, `tests/`, or `bin/`, GitHub Actions workflows, and
//!   `mise.toml` task definitions. Other configs (e.g. `package.json`)
//!   are not scanned.
//! - Unbounded waits: a `herdr agent prompt` statement without
//!   `--timeout` (backslash-continued statements are joined before the
//!   check), and loops with no exit bound: shell `while true` / `while :`,
//!   C-like `while (true)` / `while (1)`, and Python `while True` whose
//!   body contains no `break`. A `sleep` inside a bounded loop is fine;
//!   `sleep` alone outside a loop is not flagged (bounded by definition).
//! - Foreground GUI takeover APIs: `osascript` together with `activate`
//!   in the same statement, and any `xdotool` / `pyautogui` usage.
//!   `osascript` without `activate` (e.g. dialogs via `display`) is not
//!   flagged.
//! - Non-UTF-8 (binary) content is skipped; matched values are never
//!   included in messages.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// Script extensions eligible for the hint scan.
const SCRIPT_EXTENSIONS: &[&str] = &[
    "sh", "bash", "zsh", "py", "pyw", "rb", "pl", "ps1", "psm1", "js", "mjs", "cjs", "ts", "mts",
    "cts",
];

/// Directory prefixes whose contents are scanned regardless of extension.
const SCAN_DIRECTORIES: &[&str] = &["scripts/", "tests/", "bin/"];

// `:` is a non-word char, so a trailing `\b` never matches after it;
// require a syntactic terminator (whitespace, a shell operator such as
// `;`, a redirect, or a pipe, or end of line) instead.
static SHELL_UNBOUNDED_WHILE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bwhile\s+(?:true|:)(?:[\s;|&<>]|$)").expect("shell while pattern compiles")
});
static PYTHON_UNBOUNDED_WHILE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*while\s+True\s*:").expect("python while pattern compiles"));
static C_LIKE_UNBOUNDED_WHILE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bwhile\s*\(\s*(true|1)\s*\)").expect("C-like while pattern compiles")
});
static LOOP_KEYWORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(for|while|until)\b").expect("loop keyword pattern compiles"));
static DONE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bdone\b").expect("done pattern compiles"));
static BREAK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bbreak\b").expect("break pattern compiles"));

/// AG-EXEC-001: advisory hints for unbounded waits and foreground GUI
/// takeover APIs. Warnings keep exit code 0 unless `--all` escalates them.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() || !is_scannable(&entry.path) {
            continue;
        }
        let text = match read_index_text(snapshot, cwd, &entry.path) {
            None => continue,
            // Binary (non-UTF-8) content is not pattern-scannable.
            Some(Err(_)) => continue,
            Some(Ok(t)) => t,
        };
        for (line, message) in hints(&text) {
            violations.push(
                AgViolation::warning(AgRuleId::AgExec001, &entry.path, message).at_line(line),
            );
        }
    }
    violations
}

/// Whether a tracked path is in the hint-scan scope (see module docs).
fn is_scannable(path: &str) -> bool {
    if path == "mise.toml" {
        return true;
    }
    if path.starts_with(".github/workflows/") {
        return path.ends_with(".yml") || path.ends_with(".yaml");
    }
    if SCAN_DIRECTORIES.iter().any(|dir| path.starts_with(dir)) {
        return true;
    }
    match path.rsplit_once('.') {
        Some((stem, ext)) => !stem.is_empty() && SCRIPT_EXTENSIONS.contains(&ext),
        None => false,
    }
}

/// All `(1-based line, hint message)` findings in `text`, in line order.
fn hints(text: &str) -> Vec<(u32, String)> {
    let mut found: Vec<(u32, String)> = Vec::new();
    let mut push = |line: u32, message: String| {
        if !found.iter().any(|(l, m)| *l == line && *m == message) {
            found.push((line, message));
        }
    };

    // Backslash-continued statements are joined so a `--timeout` on a
    // continuation line still satisfies the herdr check.
    let statements = joined_statements(text);
    for (line, statement) in &statements {
        let lowered = statement.to_ascii_lowercase();
        if lowered.contains("herdr agent prompt") && !lowered.contains("--timeout") {
            push(
                *line,
                "unbounded wait: `herdr agent prompt` without `--timeout`; waits must be bounded (herdr-runtime)".to_string(),
            );
        }
        if lowered.contains("osascript") && lowered.contains("activate") {
            push(
                *line,
                "foreground GUI takeover API (`osascript` activate); foreground input requires separate explicit authorization (debug-execution / non-interference-execution)".to_string(),
            );
        }
        if lowered.contains("xdotool") {
            push(
                *line,
                "foreground GUI takeover API (`xdotool`); foreground input requires separate explicit authorization (debug-execution / non-interference-execution)".to_string(),
            );
        }
        if lowered.contains("pyautogui") {
            push(
                *line,
                "foreground GUI takeover API (`pyautogui`); foreground input requires separate explicit authorization (debug-execution / non-interference-execution)".to_string(),
            );
        }
    }

    for (line, message) in unbounded_loop_hints(text) {
        push(line, message);
    }

    found.sort_unstable_by_key(|(line, message)| (*line, message.clone()));
    found
}

/// Physical lines joined across trailing `\` continuations, paired with the
/// 1-based first physical line of each statement.
fn joined_statements(text: &str) -> Vec<(u32, String)> {
    let mut joined: Vec<(u32, String)> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        let number = (i + 1) as u32;
        match joined.last_mut() {
            Some((_, current)) if current.ends_with('\\') => {
                current.pop();
                current.push_str(line.trim_start());
            }
            _ => joined.push((number, line.to_string())),
        }
    }
    joined
}

/// Hints for loops with no exit bound: shell `while true` / `while :`,
/// C-like `while (true)` / `while (1)`, and Python `while True`, each
/// flagged only when the loop body contains no `break`.
fn unbounded_loop_hints(text: &str) -> Vec<(u32, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let line = raw.trim_end();
        let number = (i + 1) as u32;
        let message = || {
            "unbounded wait loop without `break`/bound; add a timeout or max-attempts bound (debug-execution: hard timeout)".to_string()
        };
        if let Some(body) = shell_loop_body(&lines, i) {
            if !body.iter().any(|l| contains_break(l)) {
                found.push((number, message()));
            }
        } else if is_python_unbounded_while(line) {
            if !python_loop_has_break(&lines, i) {
                found.push((number, message()));
            }
        } else if is_c_like_unbounded_while(line) && !brace_body_has_break(&lines, i) {
            found.push((number, message()));
        }
    }
    found
}

fn is_shell_unbounded_while(line: &str) -> bool {
    SHELL_UNBOUNDED_WHILE_RE.is_match(line)
}

fn is_python_unbounded_while(line: &str) -> bool {
    PYTHON_UNBOUNDED_WHILE_RE.is_match(line)
}

fn is_c_like_unbounded_while(line: &str) -> bool {
    C_LIKE_UNBOUNDED_WHILE_RE.is_match(line)
}

/// The physical lines strictly between a shell `while` line and its
/// matching `done` (loop nesting via `for`/`while`/`until` counted), or
/// `None` when the line is not an unbounded shell `while` or the `done` is
/// missing (a missing terminator is a syntax error, not a hint target).
fn shell_loop_body(lines: &[&str], start: usize) -> Option<Vec<String>> {
    if !is_shell_unbounded_while(lines[start].trim_end()) {
        return None;
    }
    let mut body = Vec::new();
    let mut depth = 0i32;
    // Index iteration instead of the iterator form: the AG-GATE-001
    // marker dot + skip-open-paren also matches Rust iterator calls.
    for (idx, raw) in lines.iter().enumerate() {
        if idx < start {
            continue;
        }
        let line = raw.trim_end();
        if LOOP_KEYWORD_RE.is_match(line) {
            depth += 1;
        }
        if DONE_RE.is_match(line) {
            depth -= 1;
            if depth == 0 {
                // `while true; do break; done`: the `break` can sit on the
                // terminator line, before `done`.
                let before_done = DONE_RE.find(line).map(|m| m.start()).unwrap_or(0);
                body.push(line[..before_done].to_string());
                return Some(body);
            }
        }
        body.push(line.to_string());
    }
    None
}

/// Whether the Python `while True:` loop at `start` (line index) has a
/// `break` in its indented body.
fn python_loop_has_break(lines: &[&str], start: usize) -> bool {
    let indent = lines[start].len() - lines[start].trim_start().len();
    for (idx, raw) in lines.iter().enumerate() {
        if idx <= start {
            continue;
        }
        let line = raw.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let current_indent = line.len() - line.trim_start().len();
        if current_indent <= indent {
            break;
        }
        if contains_break(line) {
            return true;
        }
    }
    false
}

/// Whether the brace-delimited body of the C-like `while` at `start` (line
/// index) contains `break`. The body may start on the condition line or on
/// a following line; only characters between the opening `{` and its
/// matching `}` (nesting counted) are evidence. A braceless
/// single-statement body cannot break and counts as unbounded.
fn brace_body_has_break(lines: &[&str], start: usize) -> bool {
    // Decide whether the body is brace-delimited: the first `{` may sit on
    // the condition line or on a later line; any other non-blank content
    // before a `{` means a braceless (single-statement) body.
    let mut depth = 0i32;
    let mut opened = false;
    let mut body = String::new();
    for (i, raw) in lines.iter().enumerate() {
        if i < start {
            continue;
        }
        let offset = i - start;
        let line = raw.trim_end();
        for c in line.chars() {
            match c {
                '{' => {
                    depth += 1;
                    opened = true;
                }
                '}' => {
                    depth -= 1;
                    if opened && depth == 0 {
                        return contains_break(&body);
                    }
                }
                _ => {
                    if opened {
                        body.push(c);
                    }
                }
            }
        }
        // Keep line boundaries in the collected body so tokens on
        // adjacent lines (`break` / `work()`) do not fuse into one token
        // (`breakwork()`), which would hide a real `break`.
        if opened {
            body.push('\n');
        }
        if !opened && offset > 0 {
            if line.trim().is_empty() {
                continue; // blank line before the body: keep scanning
            }
            // Non-blank content after the condition line without `{`:
            // braceless single-statement body.
            return false;
        }
    }
    // Unterminated body: evaluate what was collected.
    contains_break(&body)
}

/// Whole-word containment, so `breakpoint` does not satisfy a `break`.
fn contains_break(line: &str) -> bool {
    BREAK_RE.is_match(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn while_true_with_redirection_is_flagged() {
        let bad = "while true>/dev/null; do\n  sleep 1\ndone\n";
        let found = hints(bad);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].1.contains("unbounded wait loop"));
        // A bound in the body still satisfies the check.
        let bounded = "while true>/dev/null; do\n  sleep 1\n  [ -f ready ] && break\ndone\n";
        assert!(hints(bounded).is_empty(), "{:?}", hints(bounded));
    }

    #[test]
    fn body_line_boundaries_are_preserved() {
        // `break` on its own line terminates the loop even though the next
        // line's statement would fuse with it when the body is joined.
        let bounded = "while (true) {\nbreak\nwork()\n}\n";
        assert!(hints(bounded).is_empty(), "{:?}", hints(bounded));
        // Without the break the loop is still flagged.
        let unbounded = "while (true) {\nsleep(1)\nwork()\n}\n";
        assert_eq!(hints(unbounded).len(), 1);
    }

    #[test]
    fn while_colon_form_is_flagged_like_while_true() {
        let bad = "while :; do\n  sleep 1\ndone\n";
        let found = hints(bad);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].1.contains("unbounded wait loop"));
        // Same line, and the body's break still satisfies the check.
        let bounded = "while : ; do\n  sleep 1\n  [ -f ready ] && break\ndone\n";
        assert!(hints(bounded).is_empty(), "{:?}", hints(bounded));
        // `while true; do` keeps working.
        assert_eq!(hints("while true; do\n  sleep 1\ndone\n").len(), 1);
    }

    #[test]
    fn immediate_exit_loops_are_not_flagged() {
        // break on the terminator line (shell)
        assert!(
            hints("while true; do break; done\n").is_empty(),
            "{:?}",
            hints("while true; do break; done\n")
        );
        // break after the loop opening on the same line (C-like)
        assert!(
            hints("while (true) { break; }\n").is_empty(),
            "{:?}",
            hints("while (true) { break; }\n")
        );
        // a break outside the braces must not count as loop evidence
        assert_eq!(hints("while (true) {}\nbreak;\n").len(), 1);
    }

    #[test]
    fn brace_on_next_line_body_is_parsed() {
        let bounded = "while (true)\n{\n  if (ready()) break;\n  sleep(1);\n}\n";
        assert!(hints(bounded).is_empty(), "{:?}", hints(bounded));
        let unbounded = "while (true)\n{\n  sleep(1);\n}\n";
        assert_eq!(hints(unbounded).len(), 1);
    }

    #[test]
    fn scannable_paths_follow_the_registry_scope() {
        assert!(is_scannable("scripts/check.sh"));
        assert!(is_scannable("tests/e2e/wait.py"));
        assert!(is_scannable("bin/deploy.rb"));
        assert!(is_scannable("tools/wait.sh"));
        assert!(is_scannable(".github/workflows/ci.yml"));
        assert!(is_scannable("mise.toml"));
        assert!(!is_scannable("src/main.rs"));
        assert!(!is_scannable("docs/notes.md"));
        assert!(!is_scannable("package.json"));
        assert!(!is_scannable(".github/workflows/README.md"));
    }

    #[test]
    fn herdr_prompt_without_timeout_hints_and_with_timeout_passes() {
        let bad = "herdr agent prompt worker \"run checks\" --wait\n";
        assert_eq!(hints(bad).len(), 1);
        assert_eq!(hints(bad)[0].0, 1);
        assert!(hints(bad)[0].1.contains("--timeout"));

        let good = "herdr agent prompt worker \"run checks\" --wait --timeout 120000\n";
        assert!(hints(good).is_empty());
    }

    #[test]
    fn herdr_prompt_timeout_on_continuation_line_passes() {
        let text = "herdr agent prompt worker \\\n  \"run checks\" \\\n  --wait --timeout 30000\n";
        assert!(hints(text).is_empty(), "{:?}", hints(text));
    }

    #[test]
    fn unbounded_shell_loop_hints_and_bounded_loop_passes() {
        let bad = "while true; do\n  sleep 5\n  curl -sf http://localhost:8080 && break_placeholder\n done\n";
        // No `break` word in the body (`break_placeholder` is not a word).
        let found = hints(bad);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].1.contains("unbounded wait loop"));

        let good = "while true; do\n  sleep 5\n  curl -sf http://localhost:8080 && break\n done\n";
        assert!(hints(good).is_empty(), "{:?}", hints(good));
    }

    #[test]
    fn unbounded_python_loop_hints_and_break_passes() {
        let bad = "while True:\n    time.sleep(1)\n";
        let found = hints(bad);
        assert_eq!(found.len(), 1, "{found:?}");
        let good = "while True:\n    if ready():\n        break\n    time.sleep(1)\n";
        assert!(hints(good).is_empty(), "{:?}", hints(good));
    }

    #[test]
    fn gui_takeover_apis_hint() {
        let text = "osascript -e 'tell application \"Terminal\" to activate'\nxdotool key ctrl+l\nimport pyautogui\n";
        let found = hints(text);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found.iter().all(|(_, m)| m.contains("GUI takeover")));
        let lines: Vec<u32> = found.iter().map(|(l, _)| *l).collect();
        assert_eq!(lines, vec![1, 2, 3]);
    }

    #[test]
    fn osascript_without_activate_does_not_hint() {
        let text = "osascript -e 'display dialog \"done\"'\n";
        assert!(hints(text).is_empty(), "{:?}", hints(text));
    }
}
