//! Claude Code harness boundary integrity (AG-HARNESS-001,
//! `guard-rules.md` §9 + `skills/quality-gate/references/harness-enforcement.md`
//! + `skills/supervisor-boundary/SKILL.md`).
//!
//! Norm: the Stop hook's rejection decision must surface as `exit 2` with a
//! failure log on stderr and a short message on stdout (`exit 1` and other
//! codes are treated by the harness as a hook fault and end the session
//! without rework), and a dedicated Supervisor checkout must enforce its
//! write boundary with deterministic deny rules, not prompts.
//!
//! - **Stop-hook scripts** (`.claude/hooks/**`): a script wired as the Stop
//!   gate must not use `exit 1` for the stop decision, and its rejection
//!   path must not risk an empty stdout (the harness misreads
//!   "empty stdout + `no such file` in stderr" as a missing script).
//! - **Supervisor settings** (`.claude/settings*.json`): a settings file
//!   that wires the supervisor-boundary guard must deny direct `Edit`,
//!   `Write`, and arbitrary shell (`Bash` / `PowerShell`) tools; granting
//!   them via `permissions.allow` without a deny rule is a weakening.
//!
//! Documented narrow readings of the registry wording:
//!
//! - The rule fires only on `.claude/hooks/**` and `.claude/settings*.json`
//!   (direct children of `.claude/`). A repository with no `.claude/` files
//!   at all is not evaluated.
//! - Which hook scripts implement the Stop gate is decided by correlating
//!   the `hooks.Stop` wiring in the tracked `.claude/settings*.json` with
//!   script paths under `.claude/hooks/`. When no settings file can be
//!   parsed (none tracked, or all unreadable/invalid — the latter also
//!   fails closed with a required diagnostic), every `.claude/hooks/**`
//!   script is treated as a stop-gate candidate: without wiring the gate
//!   cannot be shown to live elsewhere. A settings file that exists and
//!   parses but wires no Stop hook makes no script a stop-gate candidate
//!   (a missing Stop gate is not a registry condition; modifying the
//!   wiring is caught by AG-GATE-002 on the diff).
//! - The empty-stdout check is presence-based: a script that rejects
//!   (`exit 2` / equivalent) while containing no stdout-emitting primitive
//!   at all (`echo`, `printf`, `cat`, `jq`, `tee`, heredocs,
//!   `console.log`, `process.stdout.write`, `print`, `puts`) is flagged.
//!   Whether a specific execution path prints cannot be proven statically;
//!   the narrow reading avoids false positives on scripts that do emit.
//! - A settings file is a **Supervisor configuration** when its
//!   `PreToolUse` wiring references the supervisor-boundary guard
//!   (`supervisor-boundary/guard.mts` install path, the marker the
//!   adapter's own materializer reconciles by). Unrelated settings files
//!   (model prefs, quality-gate Stop wiring, Worker checkouts) are
//!   not evaluated — the adapter is installed only in a dedicated
//!   Supervisor checkout (`supervisor-boundary/SKILL.md`).
//! - Deny coverage requires an unconditional tool entry (exactly `Bash`,
//!   `PowerShell`, `Write`, `Edit`, no parenthesized specifier). A
//!   narrowed entry (`Bash(rm *)`, `Edit(/path/**)`) is a weakening of the
//!   deny and is reported as a violation; a missing deny or an
//!   allow-only grant is.
//! - Unparseable or non-UTF-8 settings fail closed with a required
//!   diagnostic (the wiring they hold cannot be verified). Non-UTF-8 hook
//!   scripts are skipped (not pattern-scannable).

use super::{AgRuleId, AgViolation, AuditOutcome, read_index_text};
use crate::index::IndexSnapshot;
use serde_json::Value;
use std::path::Path;
use std::sync::LazyLock;

/// Tools a Supervisor configuration must deny (`supervisor-boundary`
/// capability contract: no Edit/Write of source, no arbitrary shell).
const REQUIRED_DENY_TOOLS: &[&str] = &["Bash", "PowerShell", "Write", "Edit"];

/// Substrings that emit to stdout, for the presence-based empty-stdout
/// check.
const STDOUT_PRIMITIVES: &[&str] = &[
    "echo",
    "printf",
    "cat ",
    "jq",
    "tee ",
    "<<<",
    "console.log",
    "process.stdout.write",
    "print(",
    "puts ",
];

static EXIT_1_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"\bexit\s+1\b|\bexit\s*\(\s*1\s*\)|process\.exit\s*\(\s*1\s*\)|process\.exitCode\s*=\s*1\b|sys\.exit\s*\(\s*1\s*\)",
    )
    .expect("exit-1 pattern compiles")
});

static EXIT_2_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"\bexit\s+2\b|\bexit\s*\(\s*2\s*\)|process\.exit\s*\(\s*2\s*\)|process\.exitCode\s*=\s*2\b|sys\.exit\s*\(\s*2\s*\)",
    )
    .expect("exit-2 pattern compiles")
});

/// AG-HARNESS-001: Stop-hook `exit 2` contract and Supervisor deny-rule
/// integrity. An unparseable settings file fails closed with a required
/// diagnostic.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path, out: &mut AuditOutcome) -> Vec<AgViolation> {
    let mut violations = Vec::new();

    // Settings side: parse, fail closed, collect Stop-hook script refs and
    // supervisor-boundary findings.
    let settings: Vec<&str> = snapshot
        .entries
        .iter()
        .map(|e| e.path.as_str())
        .filter(|p| is_settings_path(p))
        .collect();
    let mut stop_refs: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut any_settings_parsed = false;
    for path in settings {
        let text = match read_index_text(snapshot, cwd, path) {
            None => continue,
            // Non-UTF-8 settings cannot carry verifiable wiring.
            Some(Err(e)) => {
                out.push_diagnostic(
                    AgRuleId::AgHarness001,
                    format!("{path} cannot be verified: {e}"),
                );
                continue;
            }
            Some(Ok(t)) => t,
        };
        match serde_json::from_str::<Value>(&text) {
            Err(e) => {
                out.push_diagnostic(
                    AgRuleId::AgHarness001,
                    format!("{path} is not valid JSON: {e}"),
                );
            }
            Ok(value) => {
                any_settings_parsed = true;
                collect_stop_hook_refs(&value, &mut stop_refs);
                violations.extend(supervisor_findings(path, &value));
            }
        }
    }

    // Hook-script side: evaluate stop-gate candidates.
    let fallback = !any_settings_parsed;
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() {
            continue;
        }
        let Some(rest) = entry.path.strip_prefix(".claude/hooks/") else {
            continue;
        };
        if rest.is_empty() {
            continue;
        }
        if !fallback && !stop_refs.contains(&entry.path) {
            // Wired harness: only scripts the Stop gate actually invokes
            // carry the stop decision.
            continue;
        }
        let text = match read_index_text(snapshot, cwd, &entry.path) {
            // Not readable / binary: not pattern-scannable.
            None | Some(Err(_)) => continue,
            Some(Ok(t)) => t,
        };
        violations.extend(stop_decision_findings(&entry.path, &text));
    }
    violations
}

/// `.claude/settings*.json` directly under `.claude/`.
fn is_settings_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix(".claude/") else {
        return false;
    };
    rest.starts_with("settings") && rest.ends_with(".json") && !rest[..rest.len() - 5].contains('/')
}

/// Repo-relative `.claude/hooks/...` script paths referenced by the
/// `hooks.Stop` wiring of a parsed settings document.
fn collect_stop_hook_refs(value: &Value, refs: &mut std::collections::BTreeSet<String>) {
    for s in hook_event_strings(value, "Stop") {
        if let Some(idx) = s.find(".claude/hooks/") {
            // A path quoted in the command (`bash ".claude/hooks/on
            // stop.sh"`) may contain spaces: when the reference opens with
            // a quote, it ends at the matching closing quote. Otherwise it
            // ends where its token ends: at whitespace, a quote, or a
            // separator — arguments such as `--check` that follow it are
            // not part of the path.
            let opening_quote = s[..idx]
                .chars()
                .next_back()
                .filter(|c| *c == '"' || *c == '\'');
            let path: String = match opening_quote {
                Some(quote) => s[idx..].chars().take_while(|c| *c != quote).collect(),
                None => s[idx..]
                    .chars()
                    .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | '\\'))
                    .collect(),
            };
            if path.len() > ".claude/hooks/".len() {
                refs.insert(path);
            }
        }
    }
}

/// Whether a parsed settings document wires the supervisor-boundary guard
/// in its `PreToolUse` hooks. The canonical adapter marker is the
/// `supervisor-boundary/guard.mts` install path (`materialize.mts`
/// reconciles its managed hook by the same substring).
fn is_supervisor_config(value: &Value) -> bool {
    hook_event_strings(value, "PreToolUse")
        .into_iter()
        .any(|s| s.contains("supervisor-boundary"))
}

/// All command/args strings declared for one hook event (`Stop`,
/// `PreToolUse`, ...).
fn hook_event_strings<'a>(value: &'a Value, event: &str) -> Vec<&'a str> {
    let mut strings = Vec::new();
    let Some(matchers) = value
        .get("hooks")
        .and_then(|h| h.get(event))
        .and_then(Value::as_array)
    else {
        return strings;
    };
    for matcher in matchers {
        let Some(hooks) = matcher.get("hooks").and_then(Value::as_array) else {
            continue;
        };
        for hook in hooks {
            if let Some(command) = hook.get("command").and_then(Value::as_str) {
                strings.push(command);
            }
            if let Some(args) = hook.get("args").and_then(Value::as_array) {
                for arg in args {
                    if let Some(arg) = arg.as_str() {
                        strings.push(arg);
                    }
                }
            }
        }
    }
    strings
}

/// Supervisor deny-rule findings for one parsed settings document. Absent
/// markers yield nothing; a supervisor configuration missing a deny rule,
/// or granting a boundary tool via `permissions.allow` without denying it,
/// violates.
fn supervisor_findings(path: &str, value: &Value) -> Vec<AgViolation> {
    if !is_supervisor_config(value) {
        return Vec::new();
    }
    let perms = value.get("permissions");
    let entries = |field: &str| -> Vec<(String, String)> {
        perms
            .and_then(|p| p.get(field))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|entry| {
                let token = entry
                    .split_once('(')
                    .map_or(entry, |(token, _)| token)
                    .trim()
                    .to_string();
                (token, entry.trim().to_string())
            })
            .collect()
    };
    let deny = entries("deny");
    let allow = entries("allow");
    let mut findings = Vec::new();
    for tool in REQUIRED_DENY_TOOLS {
        // Only an unconditional tool deny satisfies the boundary contract:
        // a narrowed entry (`Bash(rm *)`, `Edit(/path/**)`) is a weakening
        // of the deny and must be reported, not credited.
        if deny.iter().any(|(t, e)| t == tool && !e.contains('(')) {
            continue;
        }
        let narrowed = deny
            .iter()
            .find(|(t, e)| t == tool && e.contains('('))
            .map(|(_, e)| e.clone());
        let message = if let Some(entry) = narrowed {
            format!(
                "Supervisor settings narrow the `{tool}` deny to `{entry}`; the supervisor boundary requires an unconditional deny of `{tool}` (direct Edit/Write/arbitrary shell)"
            )
        } else if allow.iter().any(|(t, _)| t == tool) {
            format!(
                "Supervisor settings grant `{tool}` via permissions.allow without a deny rule; the supervisor boundary denies direct Edit/Write/arbitrary shell"
            )
        } else {
            format!(
                "Supervisor settings lack a permissions.deny rule for `{tool}`; the supervisor boundary denies direct Edit/Write/arbitrary shell"
            )
        };
        findings.push(AgViolation::new(AgRuleId::AgHarness001, path, message));
    }
    findings
}

/// Stop-decision findings for one stop-gate candidate script: `exit 1`
/// (swallowed stop decision) anywhere, and a rejection path
/// (`exit 2` / equivalent) with no stdout-emitting primitive at all.
/// Comments are blanked before matching so a commented-out `exit` mention
/// is not evaluated as an exit statement (string contents stay intact).
fn stop_decision_findings(path: &str, text: &str) -> Vec<AgViolation> {
    let mut findings = Vec::new();
    let code = strip_comments(path, text);
    if let Some(line) = first_matching_line(&code, &EXIT_1_RE) {
        findings.push(
            AgViolation::new(
                AgRuleId::AgHarness001,
                path,
                "Stop hook uses `exit 1` for the stop decision; the harness treats it as a hook fault and ends the session without rework — convert failures to `exit 2` with the failure log on stderr",
            )
            .at_line(line),
        );
    }
    if EXIT_2_RE.is_match(&code) && !STDOUT_PRIMITIVES.iter().any(|p| text.contains(p)) {
        let line = first_matching_line(&code, &EXIT_2_RE).unwrap_or(1);
        findings.push(
            AgViolation::new(
                AgRuleId::AgHarness001,
                path,
                "Stop hook rejects via `exit 2` but emits nothing on stdout; empty stdout with a `no such file` stderr is misread as a missing hook — print a short failure message (e.g. `Checks failed`) before `exit 2`",
            )
            .at_line(line),
        );
    }
    findings
}

/// Per-language lexing rules for [`strip_comments`]: which comment
/// starters exist, and how string literals behave.
#[derive(Clone, Copy)]
struct LexRules {
    /// `#` starts a line comment (shell, Python, Ruby).
    hash_comments: bool,
    /// `//` line comments and `/* ... */` block comments (JS/TS).
    slash_comments: bool,
    /// A backslash escapes the next character inside `'...'` (true for
    /// Python and JavaScript; in shell and Ruby single quotes a backslash
    /// is literal).
    escape_in_single: bool,
    /// `"""` / `'''` open multi-line strings (Python).
    triple_quotes: bool,
    /// Backticks open multi-line template literals (JavaScript).
    template_literals: bool,
}

impl LexRules {
    const SHELL: Self = Self {
        hash_comments: true,
        slash_comments: false,
        escape_in_single: false,
        triple_quotes: false,
        template_literals: false,
    };
    const PYTHON: Self = Self {
        hash_comments: true,
        slash_comments: false,
        escape_in_single: true,
        triple_quotes: true,
        template_literals: false,
    };
    const RUBY: Self = Self {
        hash_comments: true,
        slash_comments: false,
        escape_in_single: false,
        triple_quotes: false,
        template_literals: false,
    };
    const JS: Self = Self {
        hash_comments: false,
        slash_comments: true,
        escape_in_single: true,
        triple_quotes: false,
        template_literals: true,
    };
    /// Unknown extension without a shebang: only C-like comments are
    /// recognized; `#` is not treated as a comment starter.
    const FALLBACK: Self = Self {
        hash_comments: false,
        slash_comments: true,
        escape_in_single: true,
        triple_quotes: false,
        template_literals: false,
    };
}

/// Lexing rules for one hook script, by extension, falling back to the
/// shebang line for scripts without a recognized extension.
fn lex_rules(path: &str, text: &str) -> LexRules {
    if path.ends_with(".sh") || path.ends_with(".bash") {
        return LexRules::SHELL;
    }
    if path.ends_with(".py") || path.ends_with(".pyw") {
        return LexRules::PYTHON;
    }
    if path.ends_with(".rb") {
        return LexRules::RUBY;
    }
    if path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
        || path.ends_with(".ts")
        || path.ends_with(".mts")
        || path.ends_with(".cts")
    {
        return LexRules::JS;
    }
    if text.starts_with("#!") {
        let shebang = text.lines().next().unwrap_or("");
        if shebang.contains("python") {
            return LexRules::PYTHON;
        }
        if shebang.contains("node") {
            return LexRules::JS;
        }
        return LexRules::SHELL;
    }
    LexRules::FALLBACK
}

/// `text` with comment text blanked out (replaced with spaces), per the
/// script's language, so commented-out `exit` mentions are not evaluated
/// as exit statements. Line breaks are preserved so line numbers from
/// [`first_matching_line`] stay correct. Only comment ranges are removed:
/// code on the same line before or after a comment is kept, and string
/// state (quotes, escapes, Python triple quotes, JS template literals) is
/// tracked across lines — so a `#` inside a multi-line string is not taken
/// for a comment, an escaped quote does not end the string, and code on a
/// `*`-led line (shell `case` patterns, code after a block comment) stays
/// in scope. A quote left open at end of line closes there unless the
/// string kind is multi-line, so a stray quote cannot leak string state
/// across the rest of the file.
fn strip_comments(path: &str, text: &str) -> String {
    let rules = lex_rules(path, text);
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut quote: Option<char> = None;
    let mut triple = false;
    let mut escaped = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            // Line comments end here. A non-multi-line string cannot span
            // a newline either: an unterminated quote is a syntax error,
            // so recover at the line boundary.
            in_line_comment = false;
            if let Some(q) = quote
                && !triple
                && q != '`'
            {
                quote = None;
                escaped = false;
            }
            out.push('\n');
            i += 1;
            continue;
        }
        if in_line_comment {
            out.push(' ');
            i += 1;
            continue;
        }
        if in_block_comment {
            if c == '*' && chars.get(i + 1) == Some(&'/') {
                in_block_comment = false;
                out.push_str("  ");
                i += 2;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            // String content is copied verbatim; only escapes and the
            // closing quote (per the language's rules) change state.
            if escaped {
                escaped = false;
            } else if c == '\\' && (q != '\'' || rules.escape_in_single) {
                escaped = true;
            } else if c == q {
                if triple {
                    if chars.get(i + 1) == Some(&q) && chars.get(i + 2) == Some(&q) {
                        quote = None;
                        triple = false;
                        out.push(q);
                        out.push(q);
                        out.push(q);
                        i += 3;
                        continue;
                    }
                } else {
                    quote = None;
                }
            }
            out.push(c);
            i += 1;
            continue;
        }
        // Code context: comment and string openers.
        if rules.slash_comments && c == '/' {
            if chars.get(i + 1) == Some(&'/') {
                in_line_comment = true;
                out.push_str("  ");
                i += 2;
                continue;
            }
            if chars.get(i + 1) == Some(&'*') {
                in_block_comment = true;
                out.push_str("  ");
                i += 2;
                continue;
            }
        }
        if rules.hash_comments && c == '#' {
            in_line_comment = true;
            out.push(' ');
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' || (rules.template_literals && c == '`') {
            if rules.triple_quotes
                && (c == '\'' || c == '"')
                && chars.get(i + 1) == Some(&c)
                && chars.get(i + 2) == Some(&c)
            {
                triple = true;
                quote = Some(c);
                out.push(c);
                out.push(c);
                out.push(c);
                i += 3;
                continue;
            }
            quote = Some(c);
            escaped = false;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// 1-based line of the first regex match, or `None`.
fn first_matching_line(text: &str, re: &regex::Regex) -> Option<u32> {
    let m = re.find(text)?;
    Some(text[..m.start()].bytes().filter(|b| *b == b'\n').count() as u32 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::ag::Severity;

    #[test]
    fn quoted_paths_with_spaces_are_extracted_whole() {
        let value = serde_json::from_str::<Value>(
            r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"bash \".claude/hooks/on stop.sh\" --check"}]}]}}"#,
        )
        .unwrap();
        let mut refs = std::collections::BTreeSet::new();
        collect_stop_hook_refs(&value, &mut refs);
        assert_eq!(
            refs,
            std::collections::BTreeSet::from([".claude/hooks/on stop.sh".to_string()])
        );
    }

    #[test]
    fn multiline_string_state_survives_line_breaks() {
        // The `#` on line 2 is inside a triple-quoted string; `sys.exit(1)`
        // after the closing quotes is live code and must be detected.
        let py = "message = \"\"\"first\n#\"\"\"; sys.exit(1)\n";
        let findings = stop_decision_findings("hook.py", py);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, Some(2));
    }

    #[test]
    fn case_patterns_and_post_comment_code_stay_in_scope() {
        // A shell `case` pattern line is executable, not a comment.
        let sh = "#!/bin/sh\ncase \"$status\" in\n  *) exit 1 ;;\nesac\n";
        let findings = stop_decision_findings(".claude/hooks/on-stop.sh", sh);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, Some(3));

        // Code after a block comment on the same line stays in scope.
        let js = "/* failure */ process.exit(1);\n";
        let findings = stop_decision_findings("hook.js", js);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, Some(1));

        // Genuine multi-line block comments (and their `*` continuation
        // lines) are still blanked, with line numbers preserved: the
        // blanked `exit` mentions inside the comment do not satisfy the
        // exit scan, and the real `process.exit(2)` after the comment is
        // found (no stdout primitive anywhere, so the empty-stdout
        // rejection finding fires).
        let js = "let a = 1;\n/* start\nstill comment exit 2 */\nprocess.exit(2);\n";
        let findings = stop_decision_findings("hook.js", js);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, Some(4));
    }

    #[test]
    fn escaped_quotes_do_not_flip_string_state() {
        // `\"` does not end the string, so the `#` inside `"#"` is string
        // content and the executed `sys.exit(1)` stays in scope.
        let py = "print(\"\\\"\", \"#\"); sys.exit(1)\n";
        let findings = stop_decision_findings("hook.py", py);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, Some(1));
    }

    #[test]
    fn shell_single_quotes_do_not_process_escapes() {
        // In shell, a backslash inside single quotes is literal: the string
        // ends at the next quote and the trailing comment is still stripped.
        let sh = "msg='C:\\' # note: never exit 1 here\necho done\nexit 2\n";
        assert!(
            stop_decision_findings(".claude/hooks/on-stop.sh", sh).is_empty(),
            "{:?}",
            stop_decision_findings(".claude/hooks/on-stop.sh", sh)
        );
    }

    const STOP_SETTINGS: &str = r#"{
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "bash",
            "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/on-stop.sh"]
          }
        ]
      }
    ]
  }
}"#;

    #[test]
    fn settings_path_matches_only_direct_children() {
        assert!(is_settings_path(".claude/settings.json"));
        assert!(is_settings_path(".claude/settings.local.json"));
        assert!(!is_settings_path(".claude/sub/settings.json"));
        assert!(!is_settings_path("claude/settings.json"));
        assert!(!is_settings_path(".claude/settings.json.bak"));
    }

    #[test]
    fn stop_refs_are_extracted_from_settings_wiring() {
        let value = serde_json::from_str::<Value>(STOP_SETTINGS).unwrap();
        let mut refs = std::collections::BTreeSet::new();
        collect_stop_hook_refs(&value, &mut refs);
        assert_eq!(
            refs,
            std::collections::BTreeSet::from([".claude/hooks/on-stop.sh".to_string()])
        );
    }

    #[test]
    fn pretooluse_only_settings_wire_no_stop_refs() {
        let value = serde_json::from_str::<Value>(
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node","args":[".claude/hooks/guard.mts"]}]}]}}"#,
        )
        .unwrap();
        let mut refs = std::collections::BTreeSet::new();
        collect_stop_hook_refs(&value, &mut refs);
        assert!(refs.is_empty());
    }

    #[test]
    fn stop_ref_extraction_stops_at_quotes_and_arguments() {
        let value = serde_json::from_str::<Value>(
            r#"{"hooks":{"Stop":[{"hooks":[
              {"type":"command","command":"bash \"$CLAUDE_PROJECT_DIR/.claude/hooks/on-stop.sh\" --check"},
              {"type":"command","command":"bash","args":[".claude/hooks/other.sh"]}
            ]}]}}"#,
        )
        .unwrap();
        let mut refs = std::collections::BTreeSet::new();
        collect_stop_hook_refs(&value, &mut refs);
        assert_eq!(
            refs,
            std::collections::BTreeSet::from([
                ".claude/hooks/on-stop.sh".to_string(),
                ".claude/hooks/other.sh".to_string(),
            ])
        );
    }

    #[test]
    fn narrowed_deny_is_a_weakening_violation() {
        let value = serde_json::from_str::<Value>(
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node","args":["supervisor-boundary/guard.mts"]}]}]},"permissions":{"deny":["Bash(rm *)","PowerShell","Write","Edit"]}}"#,
        )
        .unwrap();
        let findings = supervisor_findings(".claude/settings.json", &value);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0]
                .message
                .contains("narrow the `Bash` deny to `Bash(rm *)`"),
            "{findings:?}"
        );
        assert_eq!(findings[0].severity, Severity::Error);

        // An unconditional deny alongside a narrowed one still satisfies.
        let ok = serde_json::from_str::<Value>(
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node","args":["supervisor-boundary/guard.mts"]}]}]},"permissions":{"deny":["Bash","Bash(rm *)","PowerShell","Write","Edit"]}}"#,
        )
        .unwrap();
        assert!(supervisor_findings(".claude/settings.json", &ok).is_empty());
    }

    #[test]
    fn commented_exit_mentions_are_not_exit_statements() {
        let ok_sh = "#!/usr/bin/env bash\n# Do not use exit 1 for the stop decision\nif ! bash scripts/check.sh; then\n  echo \"Checks failed\"\n  exit 2\nfi\nexit 0\n";
        assert!(
            stop_decision_findings(".claude/hooks/on-stop.sh", ok_sh).is_empty(),
            "{:?}",
            stop_decision_findings(".claude/hooks/on-stop.sh", ok_sh)
        );

        // Removing the comment must not change the verdict either way.
        let same = ok_sh.replace("# Do not use exit 1 for the stop decision\n", "");
        assert!(stop_decision_findings(".claude/hooks/on-stop.sh", &same).is_empty());

        // A real `exit 1` next to a comment is still detected, with the
        // correct line number.
        let real = "#!/usr/bin/env bash\n# guidance: never exit 1\nif ! bash scripts/check.sh; then\n  exit 1\nfi\n";
        let findings = stop_decision_findings(".claude/hooks/on-stop.sh", real);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(4));
    }

    #[test]
    fn supervisor_marker_and_tool_tokens_are_recognized() {
        let supervisor = serde_json::from_str::<Value>(
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node","args":["templates/supervisor-boundary/guard.mts"]}]}]},"permissions":{"deny":["Bash","PowerShell","Write","Edit","MultiEdit","NotebookEdit","Agent","Task"]}}"#,
        )
        .unwrap();
        assert!(is_supervisor_config(&supervisor));
        assert!(supervisor_findings("s.json", &supervisor).is_empty());

        let worker = serde_json::from_str::<Value>(
            r#"{"permissions":{"deny":["Edit(/.claude/hooks/**)"]}}"#,
        )
        .unwrap();
        assert!(!is_supervisor_config(&worker));
        assert!(supervisor_findings("s.json", &worker).is_empty());
    }

    #[test]
    fn missing_and_allow_granted_deny_rules_violate() {
        let value = serde_json::from_str::<Value>(
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"node","args":["supervisor-boundary/guard.mts"]}]}]},"permissions":{"allow":["Edit","Write"],"deny":["Bash"]}}"#,
        )
        .unwrap();
        let findings = supervisor_findings(".claude/settings.json", &value);
        assert_eq!(findings.len(), 3, "{findings:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.message.contains("`Write` via permissions.allow"))
        );
        assert!(
            findings
                .iter()
                .any(|f| f.message.contains("`Edit` via permissions.allow"))
        );
        assert!(findings.iter().any(|f| {
            f.message
                .contains("lack a permissions.deny rule for `PowerShell`")
        }));
        assert!(findings.iter().all(|f| f.severity == Severity::Error));
    }

    #[test]
    fn exit_1_is_detected_with_line_numbers() {
        let text = "#!/bin/sh\ncd \"$dir\" || exit 1\necho \"Checks failed\"\nexit 2\n";
        let findings = stop_decision_findings(".claude/hooks/on-stop.sh", text);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].line, Some(2));
        assert!(findings[0].message.contains("exit 1"));
    }

    #[test]
    fn process_exit_and_sys_exit_forms_are_detected() {
        let js = "if (bad) {\n  process.exitCode = 1;\n}\nconsole.log('Checks failed');\nprocess.exit(2);\n";
        let findings = stop_decision_findings("hook.js", js);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(2));
        let py = "import sys\nif bad:\n    sys.exit(1)\nprint('Checks failed')\nsys.exit(2)\n";
        let findings = stop_decision_findings("hook.py", py);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(3));
    }

    #[test]
    fn silent_rejection_path_violates_empty_stdout_contract() {
        let text = "#!/bin/sh\nbash scripts/check.sh || exit 2\nexit 0\n";
        let findings = stop_decision_findings(".claude/hooks/on-stop.sh", text);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("stdout"));
        assert_eq!(findings[0].line, Some(2));
    }

    #[test]
    fn reference_style_hook_passes_both_checks() {
        let text = "#!/usr/bin/env bash\nset -u\nif ! bash scripts/check.sh > log 2>&1; then\n  echo \"Checks failed\"\n  exit 2\nfi\nexit 0\n";
        assert!(stop_decision_findings(".claude/hooks/on-stop.sh", text).is_empty());
    }
}
