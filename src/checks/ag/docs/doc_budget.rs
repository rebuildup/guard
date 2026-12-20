//! Always-on context-budget hints (AG-DOC-001, `policy-evaluation/SKILL.md`
//! §8 / ADR-0011 §6, `onboarding/SKILL.md` §2–3). Advisory (`required:
//! false, hint`): findings keep exit code 0 and are not waiver-eligible.
//!
//! Norm: progressive disclosure is monitored not only by structure but by
//! the always-loaded context volume. ADR-0011 §6 and `policy-evaluation` §8
//! mandate **no universal token ceiling**; their quantitative regression
//! model is byte growth: a surface fails when its byte growth exceeds
//! **max(10% of the baseline, 512 bytes)**. ADR-0011 additionally lists the
//! "word/byte/token estimate" as inspection quantities and notes that
//! word/token measurements are provider-dependent estimates, while the
//! executable gate is byte-based. `onboarding` §3 forbids a hand-maintained
//! index of all files in README (`全fileの手書きindexは禁止`), and §2 keeps
//! `AGENTS.md` at "pointer to the contract + approved diffs" only.
//!
//! Guard-side reading (no per-repo TSV baseline mechanism exists): the
//! **HEAD commit is the baseline** for the always-on root contract files —
//!
//! - **Budget hint**: for each of `AGENTS.md`, `CLAUDE.md`,
//!   `.github/copilot-instructions.md` present in the index, the staged
//!   byte size is compared against its `HEAD` blob size (0 when the file is
//!   not tracked at HEAD, including on a repository's first commit). A hint
//!   fires when growth exceeds max(10% of baseline, 512 bytes) — exactly
//!   the norm's regression formula; any newly added always-on context
//!   therefore asks for the norm-mandated review ("always-on context が増え
//!   た場合は…reviewし、conditional workflow / reference / Skill へ移せない
//!   か検討する"). Shrinking or unchanged files never hint.
//! - **File-index hint**: a run of >= 5 consecutive Markdown list items that
//!   each reference a repo-relative file path (`dir/file.ext` shape) is a
//!   hand-maintained file-index sign. Fenced code blocks are ignored and
//!   URLs are stripped before matching; table rows are deliberately not
//!   counted (a capability → Skill mapping table is a legitimate pointer
//!   structure, not a file index).
//!
//! Documented narrow readings: the gating unit is **bytes** (the norm's
//! executable gate; word/token estimates are provider-dependent per
//! ADR-0011), no absolute size ceiling is enforced ("固定token上限を全
//! projectへ強制しない"), and non-UTF-8 always-on files are skipped by the
//! index-sign arm (nothing meaningful to inspect) while their byte size
//! still feeds the budget arm.

use super::{AgRuleId, AgViolation};
use crate::index::IndexSnapshot;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// Always-loaded root contract files (registry §8 target list).
const ALWAYS_ON_FILES: &[&str] = &["AGENTS.md", "CLAUDE.md", ".github/copilot-instructions.md"];

/// Minimum growth quantum from the norm (`policy-evaluation` §8): byte
/// growth fails the budget when it exceeds max(10% of baseline, 512 bytes).
const MIN_HINT_GROWTH_BYTES: u64 = 512;
const GROWTH_FRACTION_PERCENT: u64 = 10;

/// Consecutive file-path list items that constitute a hand-maintained
/// file-index sign. Five is deliberately above incidental reference lists
/// (a pointer-style contract file names canonical docs one or two at a
/// time) and far below a full-repo enumeration.
const INDEX_RUN_ITEMS: usize = 5;

/// Repo-relative file-path reference inside a list item: one or more
/// path segments containing a `/` and ending in a file extension. URLs are
/// stripped before matching; `README.md` alone (no `/`) does not count.
static PATH_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+\.[A-Za-z0-9]{1,12}")
        .expect("path reference pattern compiles")
});

/// URL text to strip before path matching.
static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"https?://\S+").expect("URL pattern compiles"));

/// Markdown list item: `- `, `* `, `+ `, or an ordered `1. ` / `1) ` item.
static LIST_ITEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:[-*+]|\d+[.)])\s+").expect("list item pattern compiles"));

/// AG-DOC-001: advisory context-budget hints over the tracked index.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    let mut violations = Vec::new();
    for &path in ALWAYS_ON_FILES {
        let Some(entry) = snapshot
            .entries
            .iter()
            .find(|e| e.path == *path && !e.is_symlink() && !e.is_gitlink())
        else {
            continue;
        };
        let bytes = match crate::index::read_blob(Path::new(&snapshot.root), &entry.oid) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let size = bytes.len() as u64;
        let baseline = head_blob_size(cwd, path);
        let growth = size.saturating_sub(baseline);
        let threshold = std::cmp::max(
            baseline * GROWTH_FRACTION_PERCENT / 100,
            MIN_HINT_GROWTH_BYTES,
        );
        if growth > threshold {
            violations.push(AgViolation::warning(
                AgRuleId::AgDoc001,
                path,
                format!(
                    "always-on context budget hint: `{path}` grew from {baseline} to {size} bytes vs HEAD (+{growth} bytes; hint threshold {threshold} bytes = max(10% of baseline, 512 bytes)) — review whether the addition is truly always-on and move conditional content into Skill / reference surfaces"
                ),
            ));
        }
        // Index-sign arm: only meaningful for decodable text content.
        if let Ok(text) = std::str::from_utf8(&bytes)
            && let Some(line) = index_sign_run(text)
        {
            violations.push(
                AgViolation::warning(
                    AgRuleId::AgDoc001,
                    path,
                    format!(
                        "always-on context budget hint: `{path}` contains a hand-maintained file-index section (>= {INDEX_RUN_ITEMS} consecutive list items referencing repo paths) — keep root contract files pointer-style and link the canonical documents instead (onboarding §3)"
                    ),
                )
                .at_line(line),
            );
        }
    }
    violations
}

/// Byte size of `path` in the HEAD commit, or 0 when the file is not
/// tracked at HEAD (including on a repository without any commit).
fn head_blob_size(cwd: &Path, path: &str) -> u64 {
    let Ok(output) = std::process::Command::new("git")
        .args(["cat-file", "-s", &format!("HEAD:{path}")])
        .current_dir(cwd)
        .output()
    else {
        return 0;
    };
    if !output.status.success() {
        return 0;
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

/// `(fence character, length)` when a trimmed line is a fence line: a run
/// of one fence character at least 3 long.
fn fence_run(trimmed: &str) -> Option<(char, usize)> {
    let ch = trimmed.chars().next()?;
    if ch != '`' && ch != '~' {
        return None;
    }
    let len = trimmed.chars().take_while(|&c| c == ch).count();
    if len < 3 {
        return None;
    }
    Some((ch, len))
}

/// The 1-based line of the first item of a run of >= [`INDEX_RUN_ITEMS`]
/// consecutive list items that each reference a repo-relative file path,
/// or `None`. Blank lines do not break a run; any other line does. Fenced
/// code blocks are skipped entirely (closed only by a matching,
/// at-least-as-long, bare fence line).
fn index_sign_run(text: &str) -> Option<u32> {
    // Open fence: (character, length). Per CommonMark, a closing fence uses
    // the same character, is at least as long as the opening fence, and has
    // nothing but whitespace after it; opening fences may carry an info
    // string. A shorter or differently-charactered fence line inside is
    // content, not a close.
    let mut fence: Option<(char, usize)> = None;
    let mut run: Option<(u32, usize)> = None; // (start line, items so far)
    for (i, raw) in text.lines().enumerate() {
        let line_no = (i + 1) as u32;
        let trimmed = raw.trim();
        if let Some((ch, len)) = fence_run(trimmed) {
            match fence {
                None => {
                    // Per CommonMark the info string of a backtick fence may
                    // not contain a backtick; a line like ```code``` is an
                    // inline code span (ordinary content), not a fence
                    // opener, and must not hide the lines after it.
                    let info_has_backtick = ch == '`' && trimmed[len..].contains('`');
                    if !info_has_backtick {
                        fence = Some((ch, len));
                    }
                }
                Some((open_ch, open_len)) => {
                    if ch == open_ch && len >= open_len && trimmed[len..].trim().is_empty() {
                        fence = None;
                    }
                }
            }
            run = None;
            continue;
        }
        if fence.is_some() {
            continue;
        }
        if trimmed.is_empty() {
            continue; // blank lines do not break a Markdown list run
        }
        if LIST_ITEM.is_match(trimmed) && PATH_REF.is_match(&URL.replace_all(trimmed, "")) {
            let (_, count) = run.get_or_insert((line_no, 0));
            *count += 1;
            if *count >= INDEX_RUN_ITEMS {
                return Some(run.unwrap().0);
            }
        } else {
            run = None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_sign_requires_consecutive_path_items() {
        let items = (0..6)
            .map(|i| format!("- docs/topic{i}/guide.md\n"))
            .collect::<String>();
        assert_eq!(index_sign_run(&items), Some(1));
        // Four items: below the run threshold.
        let four = items.lines().take(4).collect::<Vec<_>>().join("\n");
        assert_eq!(index_sign_run(&four), None);
    }

    #[test]
    fn index_sign_inline_code_spans_are_not_fences() {
        // ```code``` lines carry backticks in their would-be info string, so
        // per CommonMark they are inline code spans, not fences; the list
        // following them is still scanned.
        let text = "```a.md```\n```b.md```\n- docs/c.md\n- docs/d.md\n- docs/e.md\n- docs/f.md\n- docs/g.md\n";
        assert_eq!(index_sign_run(text), Some(3));
    }

    #[test]
    fn index_sign_ignores_tables_fences_and_plain_prose() {
        // guard's own capability -> Skill mapping table must not hint.
        let table = "| delivery | `.agents/skills/github-delivery/SKILL.md` | Issue |\n".repeat(6);
        assert_eq!(index_sign_run(&table), None);
        // Fenced code blocks are not documentation indexes.
        let fenced =
            "```sh\n- docs/a.md\n- docs/b.md\n- docs/c.md\n- docs/d.md\n- docs/e.md\n```\n";
        assert_eq!(index_sign_run(fenced), None);
        // Scattered single references do not accumulate.
        let scattered = "- see `docs/a.md`\n\nprose paragraph\n\n- see `docs/b.md`\n\nprose\n\n- see `docs/c.md`\n";
        assert_eq!(index_sign_run(scattered), None);
    }

    #[test]
    fn index_sign_urls_are_stripped_before_matching() {
        // The URL is stripped; the remaining `docs/b.md` reference keeps the
        // first item counting, so the run of five still starts at line 1.
        let items = "- https://example.com/docs/a.md and docs/b.md\n- docs/c.md\n- docs/d.md\n- docs/e.md\n- docs/f.md\n";
        assert_eq!(index_sign_run(items), Some(1));
        // A URL-only item carries no repo path reference and breaks nothing:
        // five URL items are not a file index.
        let urls = "- https://example.com/docs/a.md\n- https://example.com/docs/b.md\n- https://example.com/docs/c.md\n- https://example.com/docs/d.md\n- https://example.com/docs/e.md\n";
        assert_eq!(index_sign_run(urls), None);
        // A lone root filename without a directory segment is not an index.
        let lone = "- README.md\n- LICENSE\n- Cargo.toml\n- mise.toml\n- AGENTS.md\n";
        assert_eq!(index_sign_run(lone), None);
    }
}
