//! Plaintext secret files and high-confidence secret tokens
//! (AG-SEC-001 / AG-SEC-002, `guard-rules.md` §4 + `skills/secrets-management/SKILL.md`).
//!
//! Norm: "Secret values live in the secret provider. Secret contracts live
//! in the repository." Plaintext secret materialization is allowed only
//! outside Git (`secrets-management` §6), so committed secret files and
//! hardcoded high-confidence secret tokens are never allowed.
//!
//! - **AG-SEC-001** (tracked files & `.gitignore`): a tracked/staged file
//!   whose name is a plaintext secret file (`.env`, `.env.local`,
//!   `.env.*.local`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`;
//!   excluding `.env.example` / `.env.schema` / `.env.template`) fails, and
//!   so does a `.gitignore` that does not ignore `.env`. Not waiver-eligible.
//! - **AG-SEC-002** (staged diff / tracked files): high-confidence secret
//!   tokens — private-key headers and major API token formats — in tracked
//!   file content fail. Only precise, high-confidence patterns are used; no
//!   entropy or generic guessing. Not waiver-eligible.
//!
//! Masking (issue FR-3): violations report the path, line, and token kind
//! only. The matched value itself is never included in any message.
//!
//! Documented narrow readings of the registry wording:
//!
//! - Secret-filename shapes are matched against the **basename at any
//!   index depth**, case-sensitively (Git on the supported platforms is
//!   case-sensitive; `sub/.env` is as committed as `.env`).
//! - The `.gitignore` contract is evaluated against the **root
//!   `.gitignore`** only: it must be tracked and contain at least one
//!   non-comment, non-negation pattern that would ignore `.env` (file or
//!   directory form). A missing/untracked `.gitignore` is a violation; an
//!   unreadable one fails closed with a required diagnostic.
//! - AG-SEC-002 skips binary (non-UTF-8) content and the AG-SEC-001
//!   allowlist files (placeholders by contract, `secrets-management` §2);
//!   files already denied by AG-SEC-001 by name are not content-scanned —
//!   they fail through AG-SEC-001 instead of producing duplicate findings.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use globset::Glob;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// Basenames exempt from both checks: secret *contracts* (placeholders only,
/// no real values) per `secrets-management` §2 and the issue FR-1.
const ALLOWED_BASENAMES: &[&str] = &[".env.example", ".env.schema", ".env.template"];

/// Denied basename shapes for AG-SEC-001 (`guard-rules.md` registry) with a
/// reader-facing kind description.
const DENIED_SHAPES: &[(&str, &str)] = &[
    (".env", "dotenv secrets file"),
    (".env.local", "dotenv secrets file"),
    (".env.*.local", "dotenv secrets file"),
    ("*.pem", "private key / certificate material"),
    ("*.key", "private key material"),
    ("id_rsa", "SSH private key"),
    ("credentials.json", "cloud credential file"),
];

/// AG-SEC-001: tracked plaintext secret files and the `.gitignore` contract.
/// An unreadable `.gitignore` fails closed with a required diagnostic.
pub fn check_files(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    out: &mut super::AuditOutcome,
) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() {
            continue;
        }
        let Some(basename) = entry.path.rsplit('/').next() else {
            continue;
        };
        if let Some(kind) = denied_kind(basename) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgSec001,
                    &entry.path,
                    format!(
                        "tracked plaintext secret file ({kind}); secret values live in the secret provider — remove the file from the index and ignore it in .gitignore"
                    ),
                ),
            );
        }
    }
    violations.extend(check_gitignore_contract(snapshot, cwd, out));
    violations
}

/// AG-SEC-002: high-confidence secret tokens in tracked file content.
pub fn check_tokens(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    out: &mut super::AuditOutcome,
) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() {
            continue;
        }
        let Some(basename) = entry.path.rsplit('/').next() else {
            continue;
        };
        // Name-denied files fail through AG-SEC-001; allowlist files hold
        // placeholders by contract. Neither is content-scanned.
        if denied_kind(basename).is_some() || ALLOWED_BASENAMES.contains(&basename) {
            continue;
        }
        let text = match super::super::read_index_blob(snapshot, cwd, &entry.path) {
            None => continue,
            // Blob fetch failure: the content cannot be scanned at all, so
            // AG-SEC-002 fails closed with a required diagnostic instead of
            // silently skipping a mandatory scan.
            Some(Err(e)) => {
                out.push_diagnostic(
                    AgRuleId::AgSec002,
                    format!(
                        "AG-SEC-002 could not read staged content of `{}`: {e}",
                        entry.path
                    ),
                );
                continue;
            }
            // Binary (non-UTF-8) content is not pattern-scannable; key
            // material there is caught by AG-SEC-001 filename shapes.
            Some(Ok(bytes)) => match String::from_utf8(bytes) {
                Ok(t) => t,
                Err(_) => continue,
            },
        };
        for (line, kind) in token_hits(&text) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgSec002,
                    &entry.path,
                    format!(
                        "high-confidence secret token detected ({kind}); the value is not shown — move it to the secret provider and rotate the credential"
                    ),
                )
                .at_line(line),
            );
        }
    }
    violations
}

/// The basename kind for AG-SEC-001, or `None` when the basename is not a
/// denied plaintext secret file shape.
fn denied_kind(basename: &str) -> Option<&'static str> {
    if ALLOWED_BASENAMES.contains(&basename) {
        return None;
    }
    static MATCHERS: LazyLock<Vec<(globset::GlobMatcher, &'static str)>> = LazyLock::new(|| {
        DENIED_SHAPES
            .iter()
            .map(|(pattern, kind)| {
                (
                    Glob::new(pattern)
                        .expect("denied shape compiles")
                        .compile_matcher(),
                    *kind,
                )
            })
            .collect()
    });
    MATCHERS
        .iter()
        .find(|(m, _)| m.is_match(basename))
        .map(|(_, kind)| *kind)
}

/// `.gitignore` contract: the root `.gitignore` must be tracked and contain
/// a pattern that would ignore `.env`. An unreadable `.gitignore` fails
/// closed with a required diagnostic.
fn check_gitignore_contract(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    out: &mut super::AuditOutcome,
) -> Vec<AgViolation> {
    let Some(text) = read_index_text(snapshot, cwd, ".gitignore") else {
        return vec![AgViolation::new(
            AgRuleId::AgSec001,
            ".gitignore",
            ".gitignore is not tracked; the `.env` ignore contract is missing — add a rule that ignores `.env`",
        )];
    };
    let text = match text {
        Ok(t) => t,
        Err(e) => {
            // Unreadable/undecodable contract file fails closed.
            out.push_diagnostic(
                AgRuleId::AgSec001,
                format!(".gitignore cannot be verified: {e}"),
            );
            return Vec::new();
        }
    };
    if ignores_dotenv(&text) {
        Vec::new()
    } else {
        vec![AgViolation::new(
            AgRuleId::AgSec001,
            ".gitignore",
            ".gitignore has no rule that ignores `.env`; plaintext `.env` materialization must stay outside Git",
        )]
    }
}

/// Whether any gitignore pattern in `text` would ignore the root path
/// `.env`. Git decides by the last matching pattern, so every rule is
/// evaluated in order (negations included) and the final decision is kept:
/// a later `!/.env` defeats an earlier `.env` rule. Blank lines and
/// comments never match. A directory-only pattern (trailing `/`) is still
/// accepted as expressing the ignore intent for `.env` (documented narrow
/// reading); an unparsable pattern cannot prove the contract and is
/// skipped, which fails closed.
fn ignores_dotenv(text: &str) -> bool {
    use globset::GlobBuilder;
    const TARGET: &str = ".env";
    let mut ignored: Option<bool> = None;
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negated, pattern) = match line.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        // Strip a directory-only marker and a root anchor: both still
        // express the ignore intent for the root path `.env`.
        let pattern = pattern.trim_end_matches('/').trim_start_matches('/');
        if pattern.is_empty() {
            continue;
        }
        // Git gitignore has no brace alternation: `.{env,example}` is a
        // literal name part, while globset would read `{...}` as
        // alternates and wrongly match `.env`. Escape the braces so the
        // match test follows Git syntax.
        let pattern = git_literal_braces(pattern);
        // For the single root-segment target, basename and full-path
        // matching coincide; `literal_separator` keeps `*` inside one path
        // segment, like Git.
        let Ok(matcher) = GlobBuilder::new(&pattern).literal_separator(true).build() else {
            continue;
        };
        if matcher.compile_matcher().is_match(TARGET) {
            ignored = Some(!negated);
        }
    }
    ignored == Some(true)
}

/// Escape `{` / `}` so globset matches them literally, like Git gitignore
/// does (Git has no brace alternation). Existing backslash escapes pass
/// through unchanged; a trailing lone `\` stays unparsable and fails the
/// glob build, which fails closed.
fn git_literal_braces(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut escaped = false;
    for c in pattern.chars() {
        match c {
            '\\' => {
                escaped = !escaped;
                out.push('\\');
            }
            '{' | '}' if !escaped => {
                out.push('\\');
                out.push(c);
            }
            _ => {
                escaped = false;
                out.push(c);
            }
        }
    }
    out
}

/// A high-confidence secret token pattern and its reader-facing kind.
struct TokenPattern {
    kind: &'static str,
    re: Regex,
}

/// High-confidence token patterns (`guard-rules.md`: "High-confidence
/// hardcoded secret tokens, API keys, or private-key headers"). Deliberately
/// precise: fixed provider-specific prefixes with exact shape requirements,
/// no entropy scoring and no generic keyword+value guessing.
static TOKEN_PATTERNS: LazyLock<Vec<TokenPattern>> =
    LazyLock::new(|| {
        [
        ("private key header", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        ("GitHub personal access token", r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
        (
            "GitHub fine-grained personal access token",
            r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b",
        ),
        (
            "AWS access key ID",
            r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA|ASIA)[A-Z0-9]{16}\b",
        ),
        (
            "AWS secret access key",
            r#"(?i)\baws_secret_access_key\b['"]?\s*[:=]\s*['"]?[A-Za-z0-9/+=]{40}"#,
        ),
        ("Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ("Stripe live secret key", r"\bsk_live_[A-Za-z0-9]{24,}\b"),
        ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
        ("OpenAI API key", r"\bsk-[A-Za-z0-9_-]{40,}\b"),
    ]
    .into_iter()
    .map(|(kind, re)| TokenPattern {
        kind,
        re: Regex::new(re).expect("token pattern compiles"),
    })
    .collect()
    });

/// All `(1-based line, kind)` token hits in `text`, deduplicated per line and
/// kind, in document order. Never returns the matched value.
fn token_hits(text: &str) -> Vec<(u32, &'static str)> {
    let mut hits: Vec<(u32, &'static str)> = Vec::new();
    for pattern in TOKEN_PATTERNS.iter() {
        for m in pattern.re.find_iter(text) {
            let line = text[..m.start()].bytes().filter(|b| *b == b'\n').count() as u32 + 1;
            let key = (line, pattern.kind);
            if !hits.contains(&key) {
                hits.push(key);
            }
        }
    }
    hits.sort_unstable();
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture literals are assembled from fragments at runtime so that this
    // source file itself contains no contiguous high-confidence token shape
    // (AG-SEC-002 scans guard's own sources too; the rules are not
    // waiver-eligible, so no fixture exemption exists).
    const FIX_GITHUB_PAT: &str = concat!("gh", "p_", "0123456789abcdefghijklmnopqrstuvwxyz");
    const FIX_AWS_KEY: &str = concat!("AKI", "AIOSFODNN7EXAMPLE");
    const FIX_AWS_KEY_2: &str = concat!("AKI", "AIABCDEFGHIJKLMNOP");
    const FIX_PEM_HEADER: &str = concat!("-----BEGIN OPEN", "SSH PRIVATE KEY", "-----");

    #[test]
    fn denied_shapes_match_registry_list() {
        assert_eq!(denied_kind(".env"), Some("dotenv secrets file"));
        assert_eq!(denied_kind(".env.local"), Some("dotenv secrets file"));
        assert_eq!(
            denied_kind(".env.production.local"),
            Some("dotenv secrets file")
        );
        assert_eq!(
            denied_kind("server.pem"),
            Some("private key / certificate material")
        );
        assert_eq!(denied_kind("server.key"), Some("private key material"));
        assert_eq!(denied_kind("id_rsa"), Some("SSH private key"));
        assert_eq!(
            denied_kind("credentials.json"),
            Some("cloud credential file")
        );
    }

    #[test]
    fn allowed_contract_files_are_exempt() {
        assert_eq!(denied_kind(".env.example"), None);
        assert_eq!(denied_kind(".env.schema"), None);
        assert_eq!(denied_kind(".env.template"), None);
        assert_eq!(denied_kind(".envrc"), None);
        assert_eq!(denied_kind("environment"), None);
        assert_eq!(denied_kind("keys.json"), None);
    }

    #[test]
    fn gitignore_contract_accepts_direct_and_wildcard_rules() {
        for ok in [
            ".env\n",
            ".env\n/vendor/\n",
            "target/\n.env*\n",
            "# secrets\n*.env\n",
            "/.env\n",
            "env.d/\n.env/\n",
            "!.env.example\n.env\n",
        ] {
            assert!(ignores_dotenv(ok), "should satisfy: {ok:?}");
        }
    }

    #[test]
    fn gitignore_contract_rejects_missing_negated_or_unrelated_rules() {
        for bad in [
            "",
            "# only comments\n",
            "target/\n*.log\n",
            "!.env\n.env.example\n",
            ".env.example\n",
            ".envrc\n",
            "sub/.env\n",       // anchored to sub/: does not ignore root .env
            ".{env,example}\n", // literal for Git; globset alternation must not satisfy
            "{.env,.envrc}\n",
        ] {
            assert!(!ignores_dotenv(bad), "should not satisfy: {bad:?}");
        }
    }

    #[test]
    fn token_hits_find_major_formats_with_lines() {
        let text =
            format!("token = {FIX_GITHUB_PAT}\naws key {FIX_AWS_KEY} here\n{FIX_PEM_HEADER}\n");
        let hits = token_hits(&text);
        assert_eq!(
            hits,
            vec![
                (1, "GitHub personal access token"),
                (2, "AWS access key ID"),
                (3, "private key header")
            ]
        );
    }

    #[test]
    fn token_hits_dedupe_per_line_and_kind() {
        let text = format!("{FIX_AWS_KEY} {FIX_AWS_KEY_2}\n");
        assert_eq!(token_hits(&text), vec![(1, "AWS access key ID")]);
    }

    #[test]
    fn token_hits_ignore_low_confidence_shapes() {
        let text = "password: hunter2\napi_key = short_token_value\n\
                    see https://example.com/docs#AKIA-section\n";
        assert!(token_hits(text).is_empty(), "{:?}", token_hits(text));
    }
}
