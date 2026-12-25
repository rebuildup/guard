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
//!   non-comment lines. Test-infrastructure paths (`test/`, `tests/`,
//!   `__tests__/`, colocated `*.test.*` / `*.spec.*`) and Rust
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
    /// A `$` sigil directly before the match makes it a member/helper
    /// call (`$$eval(` → `page.$$eval`), not the bare pattern — the
    /// exemption applies to this arm only (guard#158).
    dollar_member_exempt: bool,
}

static RISK_PATTERNS: LazyLock<Vec<RiskPattern>> = LazyLock::new(|| {
    [
        ("dynamic code evaluation via `eval(`", r"\beval\(", false, true),
        (
            "unsanitized shell interpolation of `github.event` context (workflow script injection); pass it through an `env:` variable instead",
            r#"\"\$\{\{[^}]*github\.event"#,
            false,
            false,
        ),
        (
            "raw HTML injection sink `dangerouslySetInnerHTML`",
            r"dangerouslySetInnerHTML",
            false,
            false,
        ),
        (
            "world-writable file mode (`chmod 777`)",
            r"chmod(?:\s+-R)?\s+0?777\b",
            false,
            false,
        ),
        (
            "git hook bypass (`commit --no-verify`)",
            r"--no-verify",
            false,
            false,
        ),
        (
            "plaintext `http://` external endpoint; use HTTPS",
            r"http://[A-Za-z0-9._-]+",
            true,
            false,
        ),
    ]
    .into_iter()
    .map(|(kind, re, host_endpoint, dollar_member_exempt)| RiskPattern {
        kind,
        re: Regex::new(re).expect("risk pattern compiles"),
        host_endpoint,
        dollar_member_exempt,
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

/// Per-line code-brace stats for Rust sources: `(net brace delta, a code
/// `{` occurred)`. Braces inside string literals, raw strings, char
/// literals, and comments do not count, so a fixture like
/// `const S: &str = "{"` cannot break the module span (round-2 thread 9).
/// `'` opens a char literal only before `\` or a closing `'` (otherwise
/// it is a lifetime such as `'static`); block comments nest.
fn rust_code_line_braces(text: &str) -> Vec<(i32, bool)> {
    #[derive(PartialEq)]
    enum St {
        Code,
        LineComment,
        BlockComment(usize),
        Str,
        RawStr(usize),
        Char,
    }
    let mut stats = vec![(0i32, false); text.lines().count().max(1)];
    let mut state = St::Code;
    let mut line = 0usize;
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            if state == St::LineComment {
                state = St::Code;
            }
            if line + 1 < stats.len() {
                line += 1;
            }
            i += 1;
            continue;
        }
        match state {
            St::Code => match c {
                '/' if chars.get(i + 1) == Some(&'/') => {
                    state = St::LineComment;
                    i += 2;
                }
                '/' if chars.get(i + 1) == Some(&'*') => {
                    state = St::BlockComment(1);
                    i += 2;
                }
                '"' => {
                    state = St::Str;
                    i += 1;
                }
                'r' => {
                    let mut hashes = 0usize;
                    let mut k = i + 1;
                    while chars.get(k) == Some(&'#') {
                        hashes += 1;
                        k += 1;
                    }
                    if chars.get(k) == Some(&'"') {
                        state = St::RawStr(hashes);
                        i = k + 1;
                    } else {
                        i += 1; // plain identifier starting with 'r'
                    }
                }
                '\'' => {
                    if chars.get(i + 1) == Some(&'\\') || chars.get(i + 2) == Some(&'\'') {
                        state = St::Char;
                    }
                    i += 1;
                }
                '{' => {
                    stats[line].0 += 1;
                    stats[line].1 = true;
                    i += 1;
                }
                '}' => {
                    stats[line].0 -= 1;
                    i += 1;
                }
                _ => i += 1,
            },
            St::LineComment => i += 1,
            St::BlockComment(d) => match c {
                '/' if chars.get(i + 1) == Some(&'*') => {
                    state = St::BlockComment(d + 1);
                    i += 2;
                }
                '*' if chars.get(i + 1) == Some(&'/') => {
                    state = if d == 1 {
                        St::Code
                    } else {
                        St::BlockComment(d - 1)
                    };
                    i += 2;
                }
                _ => i += 1,
            },
            St::Str => match c {
                '\\' => i += 2,
                '"' => {
                    state = St::Code;
                    i += 1;
                }
                _ => i += 1,
            },
            St::RawStr(h) => {
                if c == '"' {
                    let mut k = i + 1;
                    let mut seen = 0usize;
                    while chars.get(k) == Some(&'#') {
                        seen += 1;
                        k += 1;
                    }
                    if seen == h {
                        state = St::Code;
                        i = k;
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            St::Char => match c {
                '\\' => i += 2,
                '\'' => {
                    state = St::Code;
                    i += 1;
                }
                _ => i += 1,
            },
        }
    }
    stats
}

/// 0-based inclusive line spans of `#[cfg(test)] mod … { … }` bodies.
/// A `#[cfg(test)]` attribute counts only when a `mod <name> {` follows
/// (attributes/blank lines may sit between); the span ends where the
/// module's braces balance. Only *code* braces count: braces inside
/// string literals, raw strings, char literals, and comments are ignored
/// ([`rust_code_line_braces`]). Code outside the module stays scanned.
fn rust_cfg_test_module_spans(text: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    let braces = rust_code_line_braces(text);
    let mut spans = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim_start().starts_with("#[cfg(test)]") {
            let mut depth = 0i32;
            // `mod_seen`: declaration found. `opened`: its code `{` read.
            // They differ when `{` sits on a later line; setting `opened`
            // at the declaration ended the span there (round-2 thread 8).
            let mut mod_seen = false;
            let mut opened = false;
            let mut j = i + 1;
            let mut end = None;
            while j < lines.len() {
                let trimmed = lines[j].trim_start();
                if !mod_seen
                    && !trimmed.is_empty()
                    && !trimmed.starts_with("//")
                    && !trimmed.starts_with("#[")
                {
                    if trimmed.starts_with("mod ") {
                        mod_seen = true; // brace may be on this or a later line
                    } else {
                        break; // not a test module header after all
                    }
                }
                let (delta, has_open) = braces[j];
                depth += delta;
                if has_open {
                    opened = true;
                }
                if opened && depth <= 0 {
                    end = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(end) = end {
                spans.push((i, end));
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    spans
}

/// Test-infrastructure paths scoped out of every pattern (guard#158):
/// `test/`, `tests/`, `__tests__/` directories and colocated
/// `*.test.*` / `*.spec.*` files. Security fixtures legitimately need the
/// flagged shapes (e.g. `http://` downgrade-rejection cases).
fn is_test_infrastructure(path: &str) -> bool {
    if path == "test"
        || path.starts_with("test/")
        || path == "tests"
        || path.starts_with("tests/")
        || path == "__tests__"
        || path.starts_with("__tests__/")
    {
        return true;
    }
    let base = path.rsplit('/').next().unwrap_or(path);
    base.contains(".test.") || base.contains(".spec.")
}

/// Pattern engine over one file's text. `scan_test_infrastructure` keeps
/// the test-infrastructure scoping (`tests/**`, Rust `#[cfg(test)]` module
/// bodies) active; the unit tests pass `false` where they exercise the raw
/// pattern shape itself.
fn hints_in(path: &str, text: &str, scan_test_infrastructure: bool) -> Vec<AgViolation> {
    let in_rust = path.ends_with(".rs");
    let rust_test_spans = if in_rust && scan_test_infrastructure {
        rust_cfg_test_module_spans(text)
    } else {
        Vec::new()
    };
    let test_infrastructure = scan_test_infrastructure && is_test_infrastructure(path);
    if test_infrastructure {
        return Vec::new();
    }
    let mut violations: Vec<AgViolation> = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        if rust_test_spans
            .iter()
            .any(|(first, last)| line_no >= *first && line_no <= *last)
        {
            continue;
        }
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
            // Check every candidate: one excluded host must not hide a
            // later external endpoint on the same line.
            let flagged = if pattern.kind.contains("dangerouslySetInnerHTML") {
                pattern
                    .re
                    .find_iter(line)
                    .any(|hit| !inner_html_is_static(line, hit.start()))
            } else if pattern.host_endpoint {
                pattern.re.find_iter(line).any(|hit| {
                    let host = hit.as_str().trim_start_matches("http://");
                    !non_endpoint_host(host)
                })
            } else if pattern.dollar_member_exempt {
                pattern.re.find_iter(line).any(|hit| {
                    // A `$` sigil directly before the match makes it a
                    // member/helper call (`$$eval(`), not the bare
                    // pattern the rule targets (guard#158). This
                    // exemption is scoped to the eval arm; every other
                    // pattern keeps its previous semantics.
                    !line[..hit.start()].ends_with('$')
                })
            } else {
                pattern.re.is_match(line)
            };
            if !flagged {
                continue;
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

/// Whether a `http://` host is not an external endpoint (loopback, a
/// single-label internal/container-service name, or an XML/schema
/// namespace identifier).
fn non_endpoint_host(host: &str) -> bool {
    // Single-label names (no dot) are intranet/container DNS identities
    // such as `tastile-api`, never public internet endpoints.
    !host.contains('.')
        || NON_ENDPOINT_HOSTS.contains(&host)
        || NON_ENDPOINT_HOST_SUFFIXES
            .iter()
            .any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

/// Whether the `dangerouslySetInnerHTML` occurrence at `hit_start` in
/// `line` injects a provably static string: a quoted literal, a template
/// literal without interpolation, or a bare identifier (a named constant
/// whose definition is the audit surface, not this sink site).
/// Interpolated templates, member accesses, and computed expressions
/// stay flagged.
fn inner_html_is_static(line: &str, hit_start: usize) -> bool {
    let rest = &line[hit_start..];
    let Some(html_at) = rest.find("__html") else {
        return false;
    };
    let after = rest[html_at + "__html".len()..].trim_start();
    let Some(after) = after.strip_prefix(':') else {
        return false;
    };
    let after = after.trim_start();
    let mut chars = after.chars();
    match chars.next() {
        Some('"') | Some('\'') => true,
        Some('`') => {
            // Template literal: static iff no interpolation appears before
            // the closing backtick (or end of line for multi-line literals,
            // where only this line's segment is judged).
            let seg = after[1..].split('`').next().unwrap_or("");
            !seg.contains("${")
        }
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$' => {
            // Bare identifier only when the whole value is that identifier:
            // the next non-name char must terminate the expression.
            let name_len = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                .map(|c| c.len_utf8())
                .sum::<usize>();
            let tail = after[name_len..].trim_start();
            tail.starts_with(',') || tail.starts_with('}') || tail.is_empty()
        }
        _ => false,
    }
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
        // Colocated and singular-directory test conventions scope out too
        // (guard#158): `test/`, `__tests__/`, `*.test.*`, `*.spec.*`.
        let http_src = format!("const u = \"{FIX_HTTP}\";\n");
        for p in [
            "test/contract/edge/x.test.ts",
            "test/helpers.ts",
            "__tests__/unit/a.spec.ts",
            "src/legal/contract.test.ts",
            "scripts/check/foo.test.mjs",
            "e2e/login.spec.ts",
        ] {
            assert!(hints_in(p, &http_src, true).is_empty(), "{p}");
        }
        // Non-test files with similar names stay scanned.
        assert_eq!(hints_in("src/latest.ts", &http_src, true).len(), 1);
        assert_eq!(hints_in("src/testing/utils.ts", &http_src, true).len(), 1);
        // `$$eval(`-style helper calls are not bare `eval(` (guard#158).
        const FIX_DOLLAR_EVAL: &str = concat!("$$ev", "al(");
        let dollar_eval = format!("const v = await page.{FIX_DOLLAR_EVAL}'x');\n");
        assert!(hints_in("scripts/cap.mjs", &dollar_eval, true).is_empty());
        assert_eq!(hints_in("scripts/cap.mjs", &eval_src, true).len(), 1);
        // The `$` exemption is eval-only: other patterns still flag even
        // when a `$` sigil sits directly before the match (guard#158).
        let dollar_inner = format!("const el = ${FIX_INNER_HTML};\n");
        assert_eq!(hints_in("scripts/cap.mjs", &dollar_inner, true).len(), 1);
        let dollar_chmod = format!("run(${FIX_CHMOD} x);\n");
        assert_eq!(hints_in("scripts/cap.sh", &dollar_chmod, true).len(), 1);
    }

    #[test]
    fn comment_lines_are_not_scanned() {
        let text = format!("# {FIX_EVAL} in docs\n// {FIX_CHMOD}\n/* {FIX_HTTP} */\n");
        assert!(hints_in("src/a.py", &text, true).is_empty());
    }

    #[test]
    fn rust_cfg_test_module_brace_on_next_line_spans_whole_body() {
        // The declaration's `{` sits on its own line; the body must stay
        // excluded and code after the module stay scanned.
        let next_line_brace = format!(
            "let u = \"{FIX_HTTP}\";\n#[cfg(test)]\nmod tests\n{{\n    git commit {FIX_NO_VERIFY}\n}}\nlet w = \"{FIX_HTTP}\";\n"
        );
        let v = hints_in("src/lib.rs", &next_line_brace, true);
        assert_eq!(v.len(), 2, "{v:?}");
        assert_eq!(v[0].line, Some(1));
        assert_eq!(v[1].line, Some(7));
    }

    #[test]
    fn rust_cfg_test_module_spans_ignore_braces_in_strings_and_comments() {
        // A `{` inside a fixture string/raw string/comment is not a code
        // brace: the module span still covers the whole body, so the
        // fixture `http://` endpoint stays excluded.
        let fixture_braces = format!(
            "#[cfg(test)]\nmod tests {{\n    const JSON_PREFIX: &str = \"{{\";\n    const RAW: &str = r#\"braces {{ }} here\"#;\n    // }} stray comment brace\n    const URL: &str = \"{FIX_HTTP}\";\n}}\nlet u = \"{FIX_HTTP}\";\n"
        );
        let v = hints_in("src/lib.rs", &fixture_braces, true);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].line, Some(8));
    }

    #[test]
    fn rust_cfg_test_module_body_only_is_scoped_out() {
        // Production code before the test module must still be scanned.
        let rust_src = format!(
            "pub fn endpoint() -> &'static str {{ \"x\" }}\nlet u = \"{FIX_HTTP}\";\n#[cfg(test)]\nmod tests {{\n    git commit {FIX_NO_VERIFY}\n}}\n"
        );
        let v = hints_in("src/lib.rs", &rust_src, true);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].line, Some(2));

        // Non-module code after the attribute is not a module body: scanned.
        let no_mod = format!("#[cfg(test)]\npub const X: &str = \"y\";\nlet u = \"{FIX_HTTP}\";\n");
        let v = hints_in("src/lib.rs", &no_mod, true);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].line, Some(3));
    }

    #[test]
    fn external_endpoint_after_excluded_host_on_same_line_is_flagged() {
        let text = format!("const urls = [\"{FIX_HTTP_LOCALHOST}\", \"{FIX_HTTP}\"];\n");
        let v = hints_in("src/client.go", &text, true);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].line, Some(1));
        // Reversed order behaves the same; all-excluded stays quiet.
        let reversed = format!("const urls = [\"{FIX_HTTP}\", \"{FIX_HTTP_LOCALHOST}\"];\n");
        assert_eq!(hints_in("src/client.go", &reversed, true).len(), 1);
        let only_local = format!("const urls = [\"{FIX_HTTP_LOCALHOST}\", \"{FIX_W3_NS}\"];\n");
        assert!(hints_in("src/client.go", &only_local, true).is_empty());
    }

    #[test]
    fn single_label_internal_hosts_are_not_external_endpoints() {
        assert!(non_endpoint_host("tastile-api"));
        assert!(non_endpoint_host("postgres"));
        assert!(!non_endpoint_host("api.example.com"));
    }

    #[test]
    fn static_inner_html_sources_are_not_flagged() {
        // Quoted literal and bare-identifier (named constant) sources are
        // static by construction; interpolated / member-access sources
        // remain flagged.
        let lit = "return <div dangerouslySetInnerHTML={{ __html: \"<b>x</b>\" }} />;";
        assert!(inner_html_is_static(
            lit,
            lit.find("dangerouslySetInnerHTML").unwrap()
        ));
        let tpl = "return <div dangerouslySetInnerHTML={{ __html: `<b>x</b>` }} />;";
        assert!(inner_html_is_static(
            tpl,
            tpl.find("dangerouslySetInnerHTML").unwrap()
        ));
        let ident = "return <div dangerouslySetInnerHTML={{ __html: themeScript }} />;";
        assert!(inner_html_is_static(
            ident,
            ident.find("dangerouslySetInnerHTML").unwrap()
        ));
        let dyn_tpl = "return <div dangerouslySetInnerHTML={{ __html: `<b>${user}</b>` }} />;";
        assert!(!inner_html_is_static(
            dyn_tpl,
            dyn_tpl.find("dangerouslySetInnerHTML").unwrap()
        ));
        let member = "return <div dangerouslySetInnerHTML={{ __html: props.body }} />;";
        assert!(!inner_html_is_static(
            member,
            member.find("dangerouslySetInnerHTML").unwrap()
        ));
        let bare = "const x = window.dangerouslySetInnerHTML;";
        assert!(!inner_html_is_static(
            bare,
            bare.find("dangerouslySetInnerHTML").unwrap()
        ));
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
