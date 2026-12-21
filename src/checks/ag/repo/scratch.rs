//! Temporary evidence and `.tmp/` placement contract (AG-TMP-001,
//! `temporary-artifacts.md` + `evidence-and-media-lifecycle.md` §1).
//!
//! Fail conditions:
//!
//! - a tracked file under `.tmp/**` (temporary artifacts are never
//!   committed; `.tmp/runs/<attempt-id>/` is reclaimed at run end);
//! - a tracked file under an ad-hoc root scratch/evidence directory
//!   (`evidence/`, `verification/`, `logs/`, `smoke/`, `eval/`,
//!   `captures/`); durable proof is promoted to canonical locations
//!   (`docs/research/`, `docs/adr/`, `tests/`, ...) instead;
//! - a tracked root-level dated plan/sprint memo: the norm names the file
//!   class but no exact filename pattern, so guard flags root-level files
//!   whose base name mentions `plan` / `sprint` (case-insensitive) and
//!   carries a calendar date (`YYYY-MM-DD`, `YYYYMMDD`, `YYYY-MM`, or
//!   `YYYY-Www` / `YYYYww`). Undated memos and dated files outside the
//!   repository root (where durable promotion lands) are not flagged;
//! - the root `.gitignore` not being tracked, or not ignoring `.tmp/`
//!   (an anchored or glob-equivalent `.tmp/`, `.tmp`, or `.tmp/**` line;
//!   an optional leading `/` is accepted).
//!
//! Waivers are allowed (issue + expiry, AG-WAIVER-001) for release-scoped
//! exceptions; suppression is handled by the shared waiver pass.

use super::{AgRuleId, AgViolation, AuditOutcome, read_index_text};
use crate::index::IndexSnapshot;
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

const GITIGNORE_PATH: &str = ".gitignore";

/// Ad-hoc root scratch/evidence directories (`guard-rules.md` AG-TMP-001).
const ADHOC_ROOT_DIRS: &[&str] = &[
    "evidence",
    "verification",
    "logs",
    "smoke",
    "eval",
    "captures",
];

/// Dated plan/sprint memo base names: a plan/sprint keyword plus a calendar
/// date (`YYYY-MM-DD`, `YYYYMMDD`, `YYYY-MM`) or a sprint week
/// (`YYYY-Www` / `YYYYww`). See the module docs for the interpretation.
fn dated_memo_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(?:20\d{2}[-_.]?(?:0[1-9]|1[0-2])(?:[-_.]?(?:[0-2]\d|3[01]))?",
            r"|20\d{2}[-_.]?w(?:[0-4]\d|5[0-3]))"
        ))
        .unwrap()
    })
}

fn is_dated_plan_or_sprint_memo(path: &str) -> bool {
    // Root-level only: memo files sitting in a canonical directory (e.g.
    // `docs/`) are durable promotions, not ad-hoc scratch.
    if path.contains('/') {
        return false;
    }
    // Keyword matching is case-insensitive like the date pattern (the
    // module doc promises "case-insensitive"); ASCII lowercasing suffices
    // because the keywords are ASCII.
    let lower = path.to_ascii_lowercase();
    (lower.contains("plan") || lower.contains("sprint")) && dated_memo_pattern().is_match(path)
}

/// FR-3 contract over the staged root `.gitignore`: at least one accepted
/// positive `.tmp/` ignore line, and no later negation that could
/// re-include `.tmp` itself or a path under it. Git decides by the last
/// matching pattern, so e.g. `.tmp/**` + `!/.tmp/keep` leaves `.tmp/keep`
/// stageable without force; such a negation fails the contract closed.
///
/// Whether a negation can take effect depends on which positive shape was
/// accepted last (guard#146, verified against `git check-ignore`):
///
/// - `.tmp/` or `.tmp` excludes the `.tmp` *directory itself*, so Git
///   never descends into it and no negation can re-include anything
///   beneath — only a negation matching `.tmp` itself (e.g. `!.tmp`,
///   `!.*`) re-opens the whole subtree.
/// - `.tmp/**` excludes only the *contents*: the `.tmp` directory stays
///   traversable, so any negation matching a path beneath it
///   (`!/.tmp/keep`, `!*.log`, `!.env`) re-includes matching entries.
fn tmp_ignore_contract(text: &str) -> bool {
    // (line index, dir_excluded) of the last accepted positive `.tmp` rule.
    let mut last_accepted: Option<(usize, bool)> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let stripped = line.strip_prefix('/').unwrap_or(line);
        if !line.starts_with('!') && matches!(stripped, ".tmp/" | ".tmp" | ".tmp/**") {
            last_accepted = Some((i, stripped != ".tmp/**"));
        }
    }
    let Some((last_accepted, dir_excluded)) = last_accepted else {
        return false;
    };
    !text
        .lines()
        .enumerate()
        .any(|(i, raw)| i > last_accepted && negation_reaches_tmp(raw, dir_excluded))
}

/// Whether the negation line `raw` could re-include `.tmp` or a path under
/// it, given the last accepted positive shape (`dir_excluded` = `.tmp/` or
/// `.tmp`, which excludes the directory itself). Unparsable negations
/// fail closed.
fn negation_reaches_tmp(raw: &str, dir_excluded: bool) -> bool {
    use globset::GlobBuilder;
    let Some(pattern) = raw.trim().strip_prefix('!') else {
        return false;
    };
    let dir_only = pattern.ends_with('/');
    let core = pattern.trim_end_matches('/');
    // Keep the leading `/`: like any inner slash, it anchors the pattern
    // to this `.gitignore`'s directory.
    let anchored = core.contains('/');
    let body = core.trim_start_matches('/');
    if body.is_empty() {
        return false;
    }
    let matches_tmp = |candidate: &str| {
        GlobBuilder::new(candidate)
            .literal_separator(true)
            .build()
            .map(|g| g.compile_matcher().is_match(".tmp"))
            .unwrap_or(true)
    };
    if dir_excluded {
        // The `.tmp` directory itself is excluded, so Git never descends:
        // only a negation matching `.tmp` itself can re-include the whole
        // subtree. Descendant patterns (`!.tmp/keep`, `!*.log`) are
        // unreachable and harmless.
        return matches_tmp(body);
    }
    // `.tmp/**` leaves the directory traversable; Git applies later
    // negations to every path beneath it.
    if anchored {
        // Repo-relative pattern: it reaches under `.tmp/` only when its
        // first segment matches `.tmp` and further path follows (a bare
        // `.tmp` pattern matches the still-unignored directory itself).
        let mut segments = body.split('/');
        let first = segments.next().unwrap_or("");
        return segments.next().is_some() && matches_tmp(first);
    }
    // Non-anchored patterns match basenames at any depth, including under
    // `.tmp/`; a directory-only pattern can only re-include directories,
    // whose files stay ignored by `.tmp/**`, and a literal `.tmp` matches
    // only the directory itself.
    !dir_only && body != ".tmp"
}

/// AG-TMP-001: flag committed temporary artifacts and `.gitignore`
/// misalignment.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path, out: &mut AuditOutcome) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        // AG-TMP-001 constrains the tracked path itself: a symlink is
        // judged by the path it is tracked at, exactly like a regular
        // file, and the link target is never read. Gitlinks (submodule
        // mounts) are not this repository's file placement.
        if entry.is_gitlink() {
            continue;
        }
        let path = &entry.path;
        // Most specific cause first: one violation per file.
        if path.starts_with(".tmp/") || path == ".tmp" {
            violations.push(AgViolation::new(
                AgRuleId::AgTmp001,
                path,
                "temporary artifact committed under `.tmp/`; remove it from \
                 the index and keep `.tmp/` ignored (ephemeral evidence is \
                 reclaimed at run end, not committed)",
            ));
            continue;
        }
        let root_dir = path.split('/').next().unwrap_or(path);
        if path.contains('/') && ADHOC_ROOT_DIRS.contains(&root_dir) {
            violations.push(AgViolation::new(
                AgRuleId::AgTmp001,
                path,
                format!(
                    "file committed in ad-hoc root temporary directory \
                     `{root_dir}/`; keep temporary evidence under \
                     `.tmp/runs/<attempt-id>/` or promote durable proof to a \
                     canonical location (`docs/research/`, `docs/adr/`, \
                     `tests/`, ...) with its retention reason"
                ),
            ));
            continue;
        }
        if is_dated_plan_or_sprint_memo(path) {
            violations.push(AgViolation::new(
                AgRuleId::AgTmp001,
                path,
                "dated plan/sprint memo committed at the repository root; \
                 plan/sprint memos are temporary artifacts — place them under \
                 `.tmp/runs/<attempt-id>/` or promote them to a canonical \
                 durable location",
            ));
        }
    }

    // FR-3: the root `.gitignore` must ignore `.tmp/`.
    match read_index_text(snapshot, cwd, GITIGNORE_PATH) {
        Some(Ok(text)) => {
            if !tmp_ignore_contract(&text) {
                violations.push(AgViolation::new(
                    AgRuleId::AgTmp001,
                    GITIGNORE_PATH,
                    "root `.gitignore` does not ignore `.tmp/`; add a `.tmp/` \
                     line so temporary artifacts cannot be committed",
                ));
            }
        }
        Some(Err(e)) => {
            // Unreadable / non-UTF-8 `.gitignore`: the alignment cannot be
            // proven, so it fails closed.
            out.push_diagnostic(AgRuleId::AgTmp001, e);
        }
        None => {
            violations.push(AgViolation::new(
                AgRuleId::AgTmp001,
                GITIGNORE_PATH,
                "root `.gitignore` is not tracked; add it with a `.tmp/` line \
                 so temporary artifacts cannot be committed",
            ));
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dated_memo_pattern_matches_expected_shapes() {
        let r = dated_memo_pattern();
        assert!(r.is_match("plan-2026-01-05.md"));
        assert!(r.is_match("sprint-2026-01-05.md"));
        assert!(r.is_match("PLAN_20260105.md"));
        assert!(r.is_match("sprint-2026-w03.md"));
        assert!(r.is_match("sprint2026w03.md"));
        assert!(r.is_match("plan-2026-01.md"));
        // Undated or year-only names are not flagged (narrowest reading).
        assert!(!r.is_match("plan.md"));
        assert!(!r.is_match("sprint-notes.md"));
        assert!(!r.is_match("plan-2026.md"));
        assert!(!r.is_match("roadmap.md"));
        // Not a date shape guard: month must be 01..12.
        assert!(!r.is_match("plan-2026-13.md"));
        assert!(!r.is_match("plan-2026-00.md"));
    }

    #[test]
    fn memo_detection_is_root_level_and_keyword_scoped() {
        assert!(is_dated_plan_or_sprint_memo("plan-2026-01-05.md"));
        assert!(is_dated_plan_or_sprint_memo("sprint-2026-01-05.md"));
        assert!(!is_dated_plan_or_sprint_memo("docs/plan-2026-01-05.md"));
        assert!(!is_dated_plan_or_sprint_memo("README.md"));
        // Keyword matching is case-insensitive like the date pattern.
        assert!(is_dated_plan_or_sprint_memo("PLAN_20260105.md"));
        assert!(is_dated_plan_or_sprint_memo("Sprint-2026-W03.md"));
        assert!(!is_dated_plan_or_sprint_memo("PLAN.md"));
    }

    #[test]
    fn tmp_ignore_contract_accepts_canonical_and_unrelated_negations() {
        for ok in [
            ".tmp/\n",
            "/.tmp/\n.tmp\n",
            ".tmp/**\n",
            "!.tmp/keep\n.tmp/\n", // negation overridden by the later rule
            ".tmp/\n!/.github/workflows/bench.yml\n",
            ".tmp/**\n!/target/release/keep\n",
            ".tmp/**\n!/README.md\n",
            ".tmp/\n!/.github/README.md\n",
        ] {
            assert!(tmp_ignore_contract(ok), "should satisfy: {ok:?}");
        }
    }

    #[test]
    fn tmp_ignore_contract_unreachable_negations_pass() {
        // guard#146: with `.tmp/` the directory itself is excluded, so Git
        // never descends and descendant negations cannot re-include
        // anything — verified against `git check-ignore`.
        for ok in [
            ".tmp/\n!*.log\n",
            ".tmp/\n!.env.example\n",
            ".tmp/\n!.tmp/keep\n",
            ".tmp/\n!/.tmp/keep\n",
            ".tmp\n!*.log\n",
            // With `.tmp/**` the directory stays traversable, but a
            // negation matching only `.tmp` itself or directories cannot
            // re-include files beneath it.
            ".tmp/**\n!.tmp\n",
            ".tmp/**\n!.tmp/\n",
            ".tmp/**\n!keep/\n",
        ] {
            assert!(tmp_ignore_contract(ok), "should satisfy: {ok:?}");
        }
    }

    #[test]
    fn tmp_ignore_contract_negations_reopening_tmp_fail() {
        for bad in [
            // `.tmp/` excluded dir re-opened by a `.tmp`-matching negation.
            ".tmp/\n!.tmp\n",
            ".tmp/\n!/.tmp\n",
            ".tmp/\n!.tmp/\n",
            ".tmp/\n!.*\n",
            ".tmp/\n!.t*\n",
            // `.tmp/**` contents re-included by descendant negations.
            ".tmp/**\n!/.tmp/keep\n",
            ".tmp/**\n!.tmp/**\n",
            ".tmp/**\n!*.log\n",
            ".tmp/**\n!.env\n",
        ] {
            assert!(!tmp_ignore_contract(bad), "should not satisfy: {bad:?}");
        }
    }

    #[test]
    fn tmp_ignore_contract_rejects_missing_and_reincluding_negations() {
        for bad in [
            "",
            "target/\n",
            ".tmp/**\n!/.tmp/keep\n", // Git re-includes .tmp/keep
            ".tmp/\n!.tmp\n",         // dir itself re-included
            ".tmp/**\n!*.keep\n",     // non-anchored negation under .tmp/
            ".tmp/**\n!README.md\n",  // unanchored basename re-included by Git
            "!.tmp/keep\n.tmp/**\n!/.tmp/keep2\n",
        ] {
            assert!(!tmp_ignore_contract(bad), "should not satisfy: {bad:?}");
        }
    }
}
