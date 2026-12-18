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
//! - Deny coverage is per tool token (the prefix before `(` of a
//!   `permissions` entry): a deny entry for the tool in any form satisfies
//!   the contract. Narrowing a deny to specific paths cannot be
//!   distinguished from a full deny statically and is not flagged;
//!   a missing deny or an allow-only grant is.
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
            let path = s[idx..]
                .trim_end_matches(|c: char| {
                    c.is_whitespace() || c == '"' || c == '\'' || c == ',' || c == '\\'
                })
                .to_string();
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
    let tokens = |field: &str| -> Vec<String> {
        perms
            .and_then(|p| p.get(field))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|entry| {
                entry
                    .split_once('(')
                    .map_or(entry, |(token, _)| token)
                    .trim()
                    .to_string()
            })
            .collect()
    };
    let deny = tokens("deny");
    let allow = tokens("allow");
    let mut findings = Vec::new();
    for tool in REQUIRED_DENY_TOOLS {
        if deny.iter().any(|t| t == tool) {
            continue;
        }
        let message = if allow.iter().any(|t| t == tool) {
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
fn stop_decision_findings(path: &str, text: &str) -> Vec<AgViolation> {
    let mut findings = Vec::new();
    if let Some(line) = first_matching_line(text, &EXIT_1_RE) {
        findings.push(
            AgViolation::new(
                AgRuleId::AgHarness001,
                path,
                "Stop hook uses `exit 1` for the stop decision; the harness treats it as a hook fault and ends the session without rework — convert failures to `exit 2` with the failure log on stderr",
            )
            .at_line(line),
        );
    }
    if EXIT_2_RE.is_match(text) && !STDOUT_PRIMITIVES.iter().any(|p| text.contains(p)) {
        let line = first_matching_line(text, &EXIT_2_RE).unwrap_or(1);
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

/// 1-based line of the first regex match, or `None`.
fn first_matching_line(text: &str, re: &regex::Regex) -> Option<u32> {
    let m = re.find(text)?;
    Some(text[..m.start()].bytes().filter(|b| *b == b'\n').count() as u32 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::ag::Severity;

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
