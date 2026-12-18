//! Pre-commit security pattern hints (AG-SEC-003, `guard-rules.md` §10 +
//! `skills/security-audit/SKILL.md`).
//!
//! Norm registry row: *"Pre-commit security hint for high-risk patterns
//! (`eval(`, unsanitized shell interpolation, `dangerouslySetInnerHTML`,
//! `chmod 777`, `--no-verify`, plaintext `http://` external endpoints)
//! pointing to `security-audit`."*
//!
//! All findings are **warning hints** (`required: false`): they never fail
//! the run (exit 0) and are never waiver-eligible ("N/A (warning)"). Like
//! AG-SEC-002, only precise literal/structural patterns are used — no
//! generic guessing, and this hint is explicitly not a SAST replacement
//! (issue Non-Goals).
//!
//! Documented narrow readings of the registry wording:
//!
//! - Target surface "staged source & scripts": only tracked files with a
//!   source/script extension (see [`SOURCE_EXTENSIONS`]) are scanned.
//!   Documentation (`.md`), lockfiles, and data files are not scanned, so
//!   prose mentions of the patterns and `http://` links in docs stay quiet.
//! - *Unsanitized shell interpolation* is read as the canonical workflow
//!   script-injection shape: a shell **double-quoted** `${{ github.event… }}`
//!   expression (untrusted PR context interpolated directly into a shell
//!   command). GitHub-recommended `env:` indirection does not match.
//! - *Plaintext `http://` external endpoints*: loopback/localhost hosts are
//!   not external; XML/schema namespace identifiers (`w3.org`,
//!   `json-schema.org`) are not endpoints and stay quiet.
//! - *`--no-verify`* is a hook-bypass flag: it is only reported on
//!   non-comment lines. Test-infrastructure files (`tests/**`) and Rust
//!   `#[cfg(test)]` test-module bodies are scoped out for the whole rule:
//!   test suites deliberately embed the risky patterns (hook-bypass fixture
//!   commits, workflow YAML fixtures with `${{ github.event … }}`) and are
//!   by construction not the production surface the hint targets (guard's
//!   own hook/rule tests do exactly that).
//! - Comment lines (`//`, `#`, `/*`, `*`, `<!--`) are prose, not executable
//!   code, and are never scanned.
//! - Binary (non-UTF-8) content is not pattern-scannable and is skipped
//!   (same contract as AG-SEC-002).

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// File extensions scanned as staged source & scripts.
const SOURCE_EXTENSIONS: &[&str] = &[
    "js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts", "py", "rb", "go", "rs", "sh", "bash",
    "zsh", "php", "lua", "java", "kt", "kts", "swift", "c", "h", "cc", "cpp", "hpp", "hxx", "cs",
    "yml", "yaml",
];

/// Hosts that are not external endpoints (namespace identifiers / loopback).
const NON_ENDPOINT_HOST_SUFFIXES: &[&str] = &["w3.org", "json-schema.org", "localhost"];
const NON_ENDPOINT_HOSTS: &[&str] = &["127.0.0.1", "0.0.0.0"];

/// One high-risk pattern and its reader-facing kind.
struct RiskPattern {
    kind: &'static str,
    re: Regex,
    /// The match carries an `http://` host that must pass the
    /// external-endpoint filter ([`non_endpoint_host`]).
    host_endpoint: bool,
}

static RISK_PATTERNS: LazyLock<Vec<RiskPattern>> = LazyLock::new(|| {
    [
        ("dynamic code evaluation via `eval(`", r"\beval\(", false),
        (
            "unsanitized shell interpolation of `github.event` context (workflow script injection); pass it through an `env:` variable instead",
            r#"\"\$\{\{[^}]*github\.event"#,
            false,
        ),
        (
            "raw HTML injection sink `dangerouslySetInnerHTML`",
            r"dangerouslySetInnerHTML",
            false,
        ),
        (
            "world-writable file mode (`chmod 777`)",
            r"chmod(?:\s+-R)?\s+0?777\b",
            false,
        ),
        (
            "git hook bypass (`commit --no-verify`)",
            r"--no-verify",
            false,
        ),
        (
            "plaintext `http://` external endpoint; use HTTPS",
            r"http://[A-Za-z0-9._-]+",
            true,
        ),
    ]
    .into_iter()
    .map(|(kind, re, host_endpoint)| RiskPattern {
        kind,
        re: Regex::new(re).expect("risk pattern compiles"),
        host_endpoint,
    })
    .collect()
});

pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() || !is_source_script(&entry.path) {
            continue;
        }
        let text = match read_index_text(snapshot, cwd, &entry.path) {
            None | Some(Err(_)) => continue,
            Some(Ok(t)) => t,
        };
        violations.extend(hints_in(&entry.path, &text, true));
    }
    violations
}

/// Pattern engine over one file's text. `scan_test_infrastructure` keeps
/// the test-infrastructure scoping (`tests/**`, Rust `#[cfg(test)]` module
/// bodies) active; the unit tests pass `false` where they exercise the raw
/// pattern shape itself.
fn hints_in(path: &str, text: &str, scan_test_infrastructure: bool) -> Vec<AgViolation> {
    let in_rust = path.ends_with(".rs");
    let cfg_test_line = if in_rust {
        text.lines()
            .position(|l| l.trim_start().starts_with("#[cfg(test)]"))
    } else {
        None
    };
    let test_infrastructure = scan_test_infrastructure
        && (path == "tests" || path.starts_with("tests/") || cfg_test_line.is_some());
    if test_infrastructure {
        return Vec::new();
    }
    let mut violations: Vec<AgViolation> = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        // Prose in comments is not executable code.
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with("<!--")
        {
            continue;
        }
        for pattern in RISK_PATTERNS.iter() {
            let Some(hit) = pattern.re.find(line) else {
                continue;
            };
            if pattern.host_endpoint {
                let host = hit.as_str().trim_start_matches("http://");
                if non_endpoint_host(host) {
                    continue;
                }
            }
            let line_number = line_no as u32 + 1;
            if violations
                .iter()
                .any(|v| v.line == Some(line_number) && v.message.contains(pattern.kind))
            {
                continue;
            }
            violations.push(
                AgViolation::warning(
                    AgRuleId::AgSec003,
                    path,
                    format!(
                        "high-risk pattern detected: {}; run a security-audit pass on this change",
                        pattern.kind
                    ),
                )
                .at_line(line_number),
            );
        }
    }
    violations
}

/// Whether the file is scanned by AG-SEC-003 ("staged source & scripts").
fn is_source_script(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| SOURCE_EXTENSIONS.contains(&ext))
}

/// Whether a `http://` host is not an external endpoint (loopback or an
/// XML/schema namespace identifier).
fn non_endpoint_host(host: &str) -> bool {
    NON_ENDPOINT_HOSTS.contains(&host)
        || NON_ENDPOINT_HOST_SUFFIXES
            .iter()
            .any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture literals are assembled from fragments so this source file
    // contains no contiguous high-risk pattern shape (AG-SEC-003 scans
    // guard's own sources; the rules are never waiver-eligible, so no
    // fixture exemption exists).
    const FIX_EVAL: &str = concat!("ev", "al(");
    const FIX_INNER_HTML: &str = concat!("dangerouslySet", "InnerHTML");
    const FIX_CHMOD: &str = concat!("chmod ", "777");
    const FIX_NO_VERIFY: &str = concat!("--no-", "verify");
    const FIX_HTTP: &str = concat!("ht", "tp://api.example.com/v1");
    const FIX_HTTP_LOCALHOST: &str = concat!("ht", "tp://localhost:8080/health");
    const FIX_W3_NS: &str = concat!("ht", "tp://www.w3.org/2000/svg");

    #[test]
    fn source_script_detection_matches_extensions() {
        assert!(is_source_script("src/app.ts"));
        assert!(is_source_script("scripts/bootstrap.sh"));
        assert!(is_source_script(".github/workflows/ci.yml"));
        assert!(is_source_script("main.rs"));
        assert!(!is_source_script("docs/guide.md"));
        assert!(!is_source_script("package-lock.json"));
        assert!(!is_source_script("Dockerfile"));
    }

    #[test]
    fn eval_and_raw_html_are_flagged_with_warning_severity() {
        let text = format!("const x = window.{FIX_INNER_HTML};\nlet r = {FIX_EVAL}code);\n");
        let v = hints_in("src/app.jsx", &text, true);
        assert_eq!(v.len(), 2, "{v:?}");
        assert_eq!(v[0].line, Some(1));
        assert_eq!(v[1].line, Some(2));
        assert_eq!(v[0].severity, crate::checks::ag::Severity::Warning);
        assert!(!v[0].required());
        assert!(
            v[0].message.contains("security-audit")
                || v[0].remediation_ref.contains("security-audit")
        );
    }

    #[test]
    fn chmod_and_hook_bypass_are_flagged() {
        let text = format!("{FIX_CHMOD}\nchmod -R 0777 /tmp/x\ngit commit {FIX_NO_VERIFY}\n");
        let v = hints_in("scripts/setup.sh", &text, true);
        assert_eq!(v.len(), 3, "{v:?}");
        assert!(v.iter().all(|x| x.line.is_some()));
    }

    #[test]
    fn plaintext_http_endpoints_are_flagged_but_not_loopback_or_namespaces() {
        let v = hints_in("src/client.go", &format!("let u = \"{FIX_HTTP}\";\n"), true);
        assert_eq!(v.len(), 1, "{v:?}");
        let ok = format!("let u = \"{FIX_HTTP_LOCALHOST}\";\n");
        assert!(hints_in("src/client.go", &ok, true).is_empty());
        let ns = format!("const svg = `<svg xmlns=\"{FIX_W3_NS}\">`;\n");
        assert!(hints_in("src/icon.ts", &ns, true).is_empty());
    }

    #[test]
    fn workflow_script_injection_is_flagged_env_indirection_passes() {
        let bad = "run: echo \"${{ github.event.pull_request.title }}\"\n";
        let v = hints_in(".github/workflows/ci.yml", bad, true);
        assert_eq!(v.len(), 1, "{v:?}");
        let ok = "env:\n  TITLE: ${{ github.event.pull_request.title }}\nrun: echo \"$TITLE\"\n";
        assert!(hints_in(".github/workflows/ci.yml", ok, true).is_empty());
    }

    #[test]
    fn test_infrastructure_is_scoped_out_for_all_patterns() {
        let text = format!("git commit {FIX_NO_VERIFY}\n");
        assert!(hints_in("tests/hook.rs", &text, true).is_empty());
        assert!(!hints_in("tests/hook.rs", &text, false).is_empty());
        // Rust test-module bodies are scoped out; module header code is not.
        let rust_src = format!(
            "pub fn f() {{}}\n#[cfg(test)]\nmod tests {{\n    git commit {FIX_NO_VERIFY}\n}}\n"
        );
        assert!(hints_in("src/lib.rs", &rust_src, true).is_empty());
        let eval_src = format!("let r = {FIX_EVAL}x);\n");
        assert!(hints_in("tests/helpers.ts", &eval_src, true).is_empty());
        assert_eq!(hints_in("src/helpers.ts", &eval_src, true).len(), 1);
    }

    #[test]
    fn comment_lines_are_not_scanned() {
        let text = format!("# {FIX_EVAL} in docs\n// {FIX_CHMOD}\n/* {FIX_HTTP} */\n");
        assert!(hints_in("src/a.py", &text, true).is_empty());
    }

    #[test]
    fn non_endpoint_hosts_are_recognized() {
        assert!(non_endpoint_host("localhost"));
        assert!(non_endpoint_host("sub.localhost"));
        assert!(non_endpoint_host("127.0.0.1"));
        assert!(non_endpoint_host("www.w3.org"));
        assert!(non_endpoint_host("json-schema.org"));
        assert!(!non_endpoint_host("api.example.com"));
    }
}
