//! Machine/user-specific absolute path leakage (AG-PORT-001,
//! `onboarding/SKILL.md` §1 / `sandbox-runtime/SKILL.md` "Portability",
//! `guard-rules.md` registry §8).
//!
//! Norm: repositories must stay portable across a developer's Apple Silicon
//! local machine, x86_64 CI, WSL2, and remote sandboxes; personal
//! environment state does not belong in the repository. Hardcoded
//! machine/user-specific absolute paths leak local environment state and
//! fail closed. The three exact path shapes live in the `guard-rules.md`
//! registry §8 and in `docs/rule-catalog.md` (this source file must not
//! spell them out contiguously: AG-PORT-001 scans guard's own sources).
//! Waiver: allowed (issue + expiry), explicitly "for fixture strings".
//!
//! Documented narrow readings of the registry wording:
//!
//! - **Target surfaces**: the registry targets "Tracked source, configs,
//!   workflows, tests". Markdown prose documentation (`.md`) is out of
//!   scope: rule descriptions legitimately need to name the pattern shapes
//!   themselves (this repository's `docs/rule-catalog.md` is the worked
//!   example), and prose is not executable environment state.
//! - **Path shapes**: the three registry shapes with a non-empty user
//!   segment and the registry's trailing separator. Bare home roots,
//!   `Users` prose, system directories, or tilde paths do not match. A
//!   match must also start at an absolute-path boundary: a shape embedded
//!   in a longer repo-relative or nested path (a source tree whose
//!   directory happens to be named `home`, a home directory nested under
//!   another root, or a `./`-prefixed relative path) is not an absolute
//!   path and does not match (guard#150). URL path segments after
//!   `scheme://host` can still false-positive (a web route under a
//!   home-like segment); that is the accepted residual noise, covered by
//!   the fixture-string waiver channel rather than by heuristic URL
//!   parsing.
//! - **Masking**: like AG-SEC-002, violations report the path, line, and
//!   shape kind only — the matched path text is never echoed into the
//!   report.
//! - Binary (non-UTF-8) content and symlinks/gitlinks are not scanned.
//! - **Committed artifact classes are out of scope**: the registry targets
//!   "source, configs, workflows, tests". Committed evidence captures,
//!   vendored upstream trees, and design documents legitimately embed the
//!   capturing machine's paths, and rewriting them would falsify the
//!   record or violate the vendoring policy. The following path classes
//!   are therefore exempt (guard#146): `vendor/**` (vendored upstream
//!   content, immutable by repository policy); any path with an
//!   `evidence` directory segment (`docs/design/evidence/**`,
//!   `harness/story/evidence/**`, ...) — captured review / runner /
//!   session logs whose fidelity is the point of the file; and `*.pen`
//!   files (Pen design documents embedding absolute asset paths).
//!   Real source leaks under `src/`, `scripts/`, `server/`, `crates/` and
//!   friends are NOT exempt; residual fixture strings stay on the
//!   issue + expiry waiver channel named by the registry.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

// The pattern literals are assembled from fragments so that this source
// file contains no contiguous machine-specific path shape (AG-PORT-001
// scans guard's own sources too; see the fixture-splitting convention in
// `repo/secrets.rs`). Regex-level escapes: the Windows shape needs `\\` in
// the regex itself, written as raw fragments.
const POSIX_HOME_PATTERN: &str = concat!(r"/ho", r"me/", r#"[^/\s"']+"#, r"/");
const MACOS_USERS_PATTERN: &str = concat!(r"/Us", r"ers/", r#"[^/\s"']+"#, r"/");
const WINDOWS_PROFILE_PATTERN: &str = concat!(r"C:", r"\\Us", r"ers", r"\\", r#"[^/\s"']+"#, r"\\");

/// A path shape regex and its reader-facing kind (never the matched value).
struct PathPattern {
    kind: &'static str,
    re: Regex,
}

static PATH_PATTERNS: LazyLock<Vec<PathPattern>> = LazyLock::new(|| {
    [
        ("POSIX home directory path", POSIX_HOME_PATTERN),
        ("macOS Users directory path", MACOS_USERS_PATTERN),
        ("Windows user profile path", WINDOWS_PROFILE_PATTERN),
    ]
    .into_iter()
    .map(|(kind, re)| PathPattern {
        kind,
        re: Regex::new(re).expect("portability pattern compiles"),
    })
    .collect()
});

/// Markdown prose documentation is out of scope (registry targets source,
/// configs, workflows, tests; see the module doc).
fn is_markdown_doc(path: &str) -> bool {
    let basename = path.rsplit('/').next().unwrap_or(path);
    basename
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("md"))
}

/// Committed artifact classes outside the registry's "source, configs,
/// workflows, tests" target surface (see the module doc): vendored trees,
/// captured evidence, and Pen design documents.
fn is_artifact_path(path: &str) -> bool {
    let mut segments = path.split('/');
    if segments.next() == Some("vendor") {
        return true;
    }
    if path
        .split('/')
        .any(|segment| segment.eq_ignore_ascii_case("evidence"))
    {
        return true;
    }
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("pen"))
}

/// AG-PORT-001: machine/user-specific absolute paths in tracked content.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink()
            || entry.is_gitlink()
            || is_markdown_doc(&entry.path)
            || is_artifact_path(&entry.path)
        {
            continue;
        }
        let text = match read_index_text(snapshot, cwd, &entry.path) {
            None => continue,
            // Binary (non-UTF-8) content is not path-scannable.
            Some(Err(_)) => continue,
            Some(Ok(t)) => t,
        };
        for (line, kind) in path_hits(&text) {
            violations.push(
                AgViolation::new(
                    AgRuleId::AgPort001,
                    &entry.path,
                    format!(
                        "machine/user-specific absolute path detected ({kind}); personal environment state must not leak into tracked files — use repo-relative or environment-provided paths"
                    ),
                )
                .at_line(line),
            );
        }
    }
    violations
}

/// All `(1-based line, kind)` path hits in `text`, deduplicated per line and
/// kind, in document order. Never returns the matched path text.
fn path_hits(text: &str) -> Vec<(u32, &'static str)> {
    let mut hits: Vec<(u32, &'static str)> = Vec::new();
    for pattern in PATH_PATTERNS.iter() {
        for m in pattern.re.find_iter(text) {
            if has_path_prefix(text, m.start()) {
                continue;
            }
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

/// A shape match only counts at an absolute-path boundary: the character
/// before the match must not continue a repo-relative or nested path.
/// Without this, a source tree whose directory happens to be named `home`
/// (or a home directory nested under another root) false-positives even
/// though the registry targets absolute paths only (guard#150). Unicode
/// alphanumerics count as path characters so non-ASCII directory names
/// cannot smuggle a mid-path hit.
fn has_path_prefix(text: &str, start: usize) -> bool {
    text[..start]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '/' | '\\' | '-' | '~'))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture literals are assembled from fragments at runtime so that this
    // source file contains no contiguous machine-specific path shape
    // (AG-PORT-001 scans guard's own sources too, and the fixtures here are
    // exactly the strings the rule targets).
    const FIX_POSIX_HOME: &str = concat!("/ho", "me/");
    const FIX_MACOS_USERS: &str = concat!("/Us", "ers/");
    const FIX_WINDOWS_PROFILE: &str = concat!("C:", "\\Us", "ers", "\\");

    #[test]
    fn registry_path_shapes_match_with_user_segment() {
        let text = format!(
            "root = {FIX_POSIX_HOME}alice/dev\nmac = {FIX_MACOS_USERS}bob/work\nwin = {FIX_WINDOWS_PROFILE}carol\\\n"
        );
        assert_eq!(
            path_hits(&text),
            vec![
                (1, "POSIX home directory path"),
                (2, "macOS Users directory path"),
                (3, "Windows user profile path"),
            ]
        );
    }

    #[test]
    fn portable_and_system_paths_do_not_match() {
        let text = "bin = /usr/local/bin\nhome_alone = /home\nshrug = /homeless/shelter\n\
                    tilde = ~/notes\nopt = /opt/data\nanchor = /Users\n";
        assert!(path_hits(text).is_empty(), "{:?}", path_hits(text));
    }

    #[test]
    fn hits_dedupe_per_line_and_kind() {
        let text = format!("{FIX_POSIX_HOME}alice/a {FIX_POSIX_HOME}bob/b\n");
        assert_eq!(path_hits(&text), vec![(1, "POSIX home directory path")]);
    }

    #[test]
    fn mid_path_shapes_do_not_match() {
        // guard#150: a shape embedded in a repo-relative or nested path is
        // not an absolute path. Fixture literals stay fragmented so this
        // source contains no contiguous shape (AG-PORT-001 scans guard).
        let text = concat!(
            "src/",
            "/ho",
            "me/",
            "feed/contract.ts\n",
            "quoted = \"src/",
            "/ho",
            "me/",
            "status/x.ts\"\n",
            "nested = /usr/",
            "/ho",
            "me/",
            "alice/x\n",
            "relative = ./",
            "/ho",
            "me/",
            "bob/y\n",
            "users_tree = src/",
            "/Us",
            "ers/",
            "carol/z.rs\n",
        );
        assert!(path_hits(text).is_empty(), "{:?}", path_hits(text));
    }

    #[test]
    fn absolute_paths_after_delimiters_still_match() {
        let text = format!(
            "eq={FIX_POSIX_HOME}alice/x\nparen=({FIX_MACOS_USERS}bob/y)\nstart={}alice/z\n",
            FIX_POSIX_HOME
        );
        assert_eq!(
            path_hits(&text),
            vec![
                (1, "POSIX home directory path"),
                (2, "macOS Users directory path"),
                (3, "POSIX home directory path"),
            ]
        );
    }

    #[test]
    fn artifact_classes_are_exempt_but_source_is_not() {
        for p in [
            "vendor/cpui/src/lib.rs",
            "docs/design/evidence/review/run.log",
            "harness/story/evidence/web/ui/state.json",
            "docs/design/mockups/hoxay-shell.pen",
            "evidence/capture.txt",
            "deep/nested/evidence/out.json",
        ] {
            assert!(is_artifact_path(p), "{p} should be exempt");
        }
        for p in [
            "src/main.rs",
            "scripts/deploy.sh",
            "server/api.ts",
            "crates/ui/src/lib.rs",
            "docs/design/mockups/notes.txt",
            "docs/design/evidence-notes/run.log",
            "src/evidence_helper.rs",
            "perf-reports/frame.json",
        ] {
            assert!(!is_artifact_path(p), "{p} should still be scanned");
        }
    }
}
