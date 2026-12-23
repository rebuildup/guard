//! Protected gate-defining surface detection on the `base..HEAD` diff
//! (AG-GATE-002, `guard-rules.md` + `harness-enforcement.md` /
//! `review-policy.md`).
//!
//! Any change (added, modified, deleted, renamed, copied) to a protected
//! gate-defining surface on the `base..HEAD` diff is a violation unless the
//! change is authorized through one of the two base-bound routes below
//! (guard#149). The rule is intentionally surface-level: "what changed on a
//! gate-defining file" is decidable from the diff alone, while "was this
//! specific change approved" must be decided from a record the candidate
//! diff itself cannot issue. There is no inline-justification escape here —
//! unlike AG-GATE-001, a commit-message or comment claim cannot authorize
//! touching the gate definition itself.
//!
//! Authorization routes (both read only the *base* side of the diff):
//!
//! 1. **Base-recorded change-bound approval.** The base commit's
//!    `quality-profile.yaml` carries a valid AG-GATE-002 waiver whose
//!    `paths:` scope matches the changed protected path and whose
//!    `approved_change_sha256:` equals the SHA-256 of the approved
//!    *change* itself: the exact path plus its before/after tokens
//!    across the diff, where a token is `absent`, or
//!    `<git-mode>:oid:<blob oid>` (for `quality-profile.yaml`, whose
//!    approval record lives inside the file it describes, the token is
//!    `<git-mode>:sha256:<SHA-256 of the content with the `waivers:`
//!    block stripped>`). Binding the before side, the exact path, and
//!    the mode/type makes the approval unusable for a different
//!    before-content, a different path with identical bytes, a later
//!    re-application, or a mode/type flip carrying approved bytes. The
//!    owner lands the approval on the base branch first — that is the
//!    boundary a candidate cannot forge — and only the change the hash
//!    names passes; anything else stays a violation. A waiver the
//!    candidate diff adds, edits, or re-dates is never an authorization
//!    (self-approval), however well-formed its fields are. Creation
//!    (`absent` before), deletion (`absent` after), and each side of a
//!    rename are ordinary changes under this route: a rename needs a
//!    binding approval for the origin path and one for the destination.
//! 2. **Shrink-only waiver withdrawal.** A `quality-profile.yaml` change
//!    whose only semantic effect is removing `waivers:` entries (mode
//!    unchanged, every other key unchanged, the candidate waiver set a
//!    subset of the base set) monotonically shrinks the exemption
//!    surface, so it needs no approval: an expired, unapproved, or broad
//!    waiver can be withdrawn through a normal PR instead of deadlocking
//!    on its own removal. Any simultaneous non-waiver change (lane edits
//!    included) or mode/type change leaves the violation in place.
//!
//! The two profile concerns are validated independently: a content
//! approval of the profile's non-waiver part never also approves a
//! candidate waiver addition/edit/reissue in the same diff (the
//! candidate waiver set must be semantically identical to the base set
//! for the approval route to apply), and a withdrawal never approves a
//! non-waiver change. Combined approval+withdrawal diffs fail closed
//! under both routes.
//!
//! Protected surfaces (`guard-rules.md` registry, verbatim):
//!
//! - `.github/workflows/**`
//! - `quality-profile.yaml`
//! - `REVIEW.md`
//! - `.claude/settings*.json`
//! - `CODEOWNERS` (root, `.github/`, or `docs/` — the three locations Git
//!   and GitHub recognize)
//!
//! The diff is computed with Git between the caller-provided base ref and
//! `HEAD`, the same `base..HEAD` surface AG-GATE-001 audits; staged but
//! uncommitted content is out of its view.

use super::{AgRuleId, AgViolation};
use crate::checks::ag::waiver::{IsoDate, Waiver};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Command;

pub fn check(
    cwd: &Path,
    base: &str,
    strict: bool,
    today: IsoDate,
) -> (Vec<AgViolation>, Vec<crate::checks::CheckDiagnostic>) {
    let mut diagnostics = Vec::new();
    let Some(base_commit) =
        super::resolve_base(cwd, base, strict, AgRuleId::AgGate002, &mut diagnostics)
    else {
        return (Vec::new(), diagnostics);
    };
    let name_status = match crate::checks::ag::gate_diff::git_out(
        cwd,
        &[
            "diff",
            "--name-status",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            &base_commit,
            "HEAD",
        ],
    ) {
        Ok(out) => out,
        Err(e) => {
            diagnostics.push(crate::checks::CheckDiagnostic {
                rule_id: AgRuleId::AgGate002.as_str().to_string(),
                message: format!(
                    "failed to retrieve the base..HEAD name-status; AG-GATE-002 scan NOT_RUN: {e}"
                ),
                required: true,
            });
            return (Vec::new(), diagnostics);
        }
    };
    // Audit both sides of a rename/copy: the origin was a protected (or
    // formerly protected) path and is gone or moved, the destination is the
    // protected path now. Only single-path records carry `orig_path: None`.
    let mut paths = std::collections::BTreeSet::new();
    for entry in crate::checks::ag::gate_diff::parse_name_status(&name_status) {
        if entry.status.is_empty() {
            continue;
        }
        if let Some(orig) = entry.orig_path {
            paths.insert(orig);
        }
        paths.insert(entry.path);
    }
    // Authorization is decided from the base side only (guard#149): the
    // base profile's content-bound AG-GATE-002 approvals, plus the
    // shrink-only withdrawal route for the profile itself. A profile that
    // does not exist at the base yields no approvals and no withdrawal —
    // every protected change then stays a violation, which fails closed.
    let base_profile = git_show_bytes(cwd, &base_commit, "quality-profile.yaml");
    let base_approvals = base_profile
        .as_deref()
        .map(|bytes| base_gate_approvals(bytes, today))
        .unwrap_or_default();
    let violations = paths
        .iter()
        .filter(|path| is_protected(path))
        .filter(|path| {
            !is_authorized(
                cwd,
                &base_commit,
                path,
                base_profile.as_deref(),
                &base_approvals,
            )
        })
        .map(|path| {
            AgViolation::new(
                AgRuleId::AgGate002,
                path,
                "protected gate-defining surface modified on the base..HEAD diff without explicit authorization; agent-initiated `waivers:` additions to bypass a block are prohibited — obtain explicit user-approved authorization recorded on the base branch as a path-scoped, content-bound AG-GATE-002 waiver (`paths:` + `approved_change_sha256:` with Issue and expiry) before re-applying it, or fix the underlying violation instead",
            )
        })
        .collect();
    (violations, diagnostics)
}

/// Whether the protected change at `path` is authorized from the base side:
/// a shrink-only waiver withdrawal (profile only), or a base-recorded
/// AG-GATE-002 waiver whose `paths:` scope matches `path` and whose
/// `approved_change_sha256:` names this exact change (path + before/after
/// mode and object). The profile's waiver set is validated independently
/// of its non-waiver content approval: the approval route requires the
/// candidate waiver entries to be semantically identical to the base
/// entries, so an approved non-waiver change can never carry a candidate
/// waiver addition, edit, or reissue (guard#149 supervisor audit).
fn is_authorized(
    cwd: &Path,
    base_commit: &str,
    path: &str,
    base_profile: Option<&[u8]>,
    base_approvals: &[Waiver],
) -> bool {
    let is_profile = path == "quality-profile.yaml";
    let head_profile = if is_profile {
        git_show_bytes(cwd, "HEAD", path)
    } else {
        None
    };
    if is_profile
        && let (Some(base), Some(head)) = (base_profile, head_profile.as_deref())
        && same_tree_mode(cwd, base_commit, path)
        && is_shrink_only_withdrawal(base, head)
    {
        return true;
    }
    let digest = approval_digest(
        path,
        &side_token(cwd, base_commit, path),
        &side_token(cwd, "HEAD", path),
    );
    let waiver_ok = base_approvals.iter().any(|w| {
        w.approved_change_sha256.as_deref() == Some(digest.as_str())
            && w.path_matcher().is_some_and(|set| set.is_match(path))
    });
    if !waiver_ok {
        return false;
    }
    if is_profile {
        return match (base_profile, head_profile.as_deref()) {
            (Some(base), Some(head)) => waiver_entries_equal(base, head),
            _ => false,
        };
    }
    true
}

/// Whether `path` has the same git mode at the base commit and at `HEAD`
/// (both sides present). Mode/type flips are never part of a withdrawal.
fn same_tree_mode(cwd: &Path, base_commit: &str, path: &str) -> bool {
    match (
        ls_tree_entry(cwd, base_commit, path),
        ls_tree_entry(cwd, "HEAD", path),
    ) {
        (Some(base), Some(head)) => base.mode == head.mode,
        _ => false,
    }
}

/// One `git ls-tree` record for a path: its mode and object id.
struct TreeEntry {
    mode: String,
    oid: String,
}

fn ls_tree_entry(cwd: &Path, rev: &str, path: &str) -> Option<TreeEntry> {
    let out =
        crate::checks::ag::gate_diff::git_out(cwd, &["ls-tree", "-z", rev, "--", path]).ok()?;
    let record = out.split('\0').next()?;
    let (meta, _tabbed_path) = record.split_once('\t')?;
    let mut fields = meta.split_whitespace();
    let mode = fields.next()?.to_string();
    let _type = fields.next()?;
    let oid = fields.next()?.to_string();
    Some(TreeEntry { mode, oid })
}

/// The before/after token one side of the diff contributes to an approval
/// digest: `absent` when the path does not exist at that revision,
/// `<mode>:oid:<oid>` for ordinary paths, and
/// `<mode>:sha256:<hash of the waivers-stripped content>` for the profile
/// (its approval record lives in the profile itself, so the git oid of
/// the whole file can never be named from inside it).
fn side_token(cwd: &Path, rev: &str, path: &str) -> String {
    let Some(entry) = ls_tree_entry(cwd, rev, path) else {
        return "absent".to_string();
    };
    if path == "quality-profile.yaml" {
        return match git_show_bytes(cwd, rev, path) {
            Some(bytes) => format!("{}:sha256:{}", entry.mode, profile_content_sha256(&bytes)),
            None => format!("{}:unreadable", entry.mode),
        };
    }
    format!("{}:oid:{}", entry.mode, entry.oid)
}

/// The digest an owner records as `approved_change_sha256:` for one exact
/// change, and the digest `is_authorized` recomputes from the diff:
/// SHA-256 over a domain-separated tuple of path and before/after tokens.
/// Owner procedure: take the before token from
/// `git ls-tree <base> -- <path>`, the after token from the intended
/// content's `git hash-object` oid and intended mode (`absent` for a
/// deletion), then hash the tuple as here. For the profile, token hashes
/// are over the content with the `waivers:` block stripped.
fn approval_digest(path: &str, from_token: &str, to_token: &str) -> String {
    let mut input = Vec::new();
    for part in ["guard-ag-gate-002-approval:v1", path, from_token, to_token] {
        input.extend_from_slice(part.as_bytes());
        input.push(0);
    }
    sha256_hex(&input)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of the profile content with the `waivers:` block stripped, so
/// an approval recorded *in* that block can name the rest of the profile
/// without a self-reference.
fn profile_content_sha256(bytes: &[u8]) -> String {
    sha256_hex(strip_waivers_block(&String::from_utf8_lossy(bytes)).as_bytes())
}

/// Valid AG-GATE-002 approvals recorded in the base profile. Loading goes
/// through the same validation as the candidate profile (issue reference,
/// unexpired `expires`, `paths:` + `approved_change_sha256:` binding), into a
/// throwaway outcome: base-side findings were already reported when that
/// profile was the candidate, and an invalid base entry simply approves
/// nothing (fail closed).
fn base_gate_approvals(profile_bytes: &[u8], today: IsoDate) -> Vec<Waiver> {
    let Ok(text) = std::str::from_utf8(profile_bytes) else {
        return Vec::new();
    };
    let mut sink = super::super::AuditOutcome::empty();
    crate::checks::ag::waiver::load_waivers(text, today, &mut sink)
        .into_iter()
        .filter(|w| w.rule_id == Some(AgRuleId::AgGate002))
        .collect()
}

/// Remove the top-level `waivers:` block: from its key line up to (but not
/// including) the next non-empty line at an indent less than or equal to
/// the key's. Everything else is kept byte-for-byte, so the result is
/// reproducible with plain text tools.
fn strip_waivers_block(text: &str) -> String {
    let mut out = String::new();
    let mut in_waivers = false;
    let mut waivers_indent = 0usize;
    for line in text.split_inclusive('\n') {
        let content = line.trim_end_matches(['\r', '\n']);
        let indent = content.len() - content.trim_start().len();
        let non_empty = !content.trim().is_empty();
        if in_waivers && non_empty && indent <= waivers_indent {
            in_waivers = false;
        }
        if !in_waivers && content.trim_start().starts_with("waivers:") && indent == 0 {
            in_waivers = true;
            waivers_indent = indent;
            continue;
        }
        if !in_waivers {
            out.push_str(line);
        }
    }
    out
}

/// Split a profile document into its non-`waivers` remainder and its
/// waiver entries, or `None` when either side is not a mapping with a
/// sequence (or absent) `waivers:` value. The two halves are validated
/// independently by the authorization routes: neither route may approve
/// a change to the other half.
fn profile_semantics(bytes: &[u8]) -> Option<(serde_yml::Value, Vec<serde_yml::Value>)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut value: serde_yml::Value = serde_yml::from_str(text).ok()?;
    let map = value.as_mapping_mut()?;
    let waivers = map.remove("waivers");
    let entries = match waivers {
        None => Vec::new(),
        Some(v) => v.as_sequence()?.as_slice().to_vec(),
    };
    Some((value, entries))
}

/// Multiset containment with consumption: every entry of `subset` must
/// match a distinct entry of `superset` semantically.
fn entries_subset(superset: &[serde_yml::Value], subset: &[serde_yml::Value]) -> bool {
    let mut pool: Vec<&serde_yml::Value> = superset.iter().collect();
    for entry in subset {
        match pool.iter().position(|candidate| *candidate == entry) {
            Some(index) => {
                pool.remove(index);
            }
            None => return false,
        }
    }
    true
}

/// Whether the candidate profile's waiver entries are semantically the
/// same multiset as the base entries (order and formatting may differ;
/// any addition, edit, reissue, or removal may not).
fn waiver_entries_equal(base: &[u8], head: &[u8]) -> bool {
    match (profile_semantics(base), profile_semantics(head)) {
        (Some((_, base_entries)), Some((_, head_entries))) => {
            base_entries.len() == head_entries.len() && entries_subset(&base_entries, &head_entries)
        }
        _ => false,
    }
}

/// Whether the base→HEAD profile change only shrinks the exemption
/// surface: both documents parse as mappings, every non-`waivers` key is
/// semantically identical, and each candidate waiver entry already
/// existed verbatim at the base (subset — removals only, never additions
/// or edits). Comments and formatting may differ freely; they change no
/// enforcement. Mode equality is checked by the caller.
fn is_shrink_only_withdrawal(base: &[u8], head: &[u8]) -> bool {
    match (profile_semantics(base), profile_semantics(head)) {
        (Some((base_rest, base_entries)), Some((head_rest, head_entries))) => {
            base_rest == head_rest && entries_subset(&base_entries, &head_entries)
        }
        _ => false,
    }
}

/// Raw bytes of `path` at `rev`, or `None` when the path does not exist
/// there (or git cannot produce it — callers treat both as "no content",
/// which approves nothing).
fn git_show_bytes(cwd: &Path, rev: &str, path: &str) -> Option<Vec<u8>> {
    let spec = format!("{rev}:{path}");
    let output = Command::new("git")
        .args(["show", "--no-textconv", &spec])
        .current_dir(cwd)
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

/// Whether a repo-relative path is one of the protected gate-defining
/// surfaces from the `guard-rules.md` registry.
pub(crate) fn is_protected(path: &str) -> bool {
    if path == "quality-profile.yaml" || path == "REVIEW.md" {
        return true;
    }
    if path.starts_with(".github/workflows/") {
        return true;
    }
    // `.claude/settings*.json` is not a recursive glob: `*` must not match
    // `/`, so only files directly under `.claude/` are protected (same
    // semantics as `supervisor/harness.rs::is_settings_path`).
    if path
        .strip_prefix(".claude/settings")
        .is_some_and(|rest| !rest.contains('/') && rest.ends_with(".json"))
    {
        return true;
    }
    matches!(
        path,
        "CODEOWNERS" | ".github/CODEOWNERS" | "docs/CODEOWNERS"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn protected_surfaces_match_the_registry() {
        for path in [
            ".github/workflows/ci.yml",
            ".github/workflows/ci-router.yml",
            ".github/workflows/sub/dir.yml",
            "quality-profile.yaml",
            "REVIEW.md",
            ".claude/settings.json",
            ".claude/settings.local.json",
            "CODEOWNERS",
            ".github/CODEOWNERS",
            "docs/CODEOWNERS",
        ] {
            assert!(is_protected(path), "{path}");
        }
    }

    #[test]
    fn unprotected_paths_are_not_matched() {
        for path in [
            "src/main.rs",
            "quality-profile.yml",
            "review.md",
            ".github/workflow/x.yml",
            ".claude/settings.yaml",
            ".claude/settings.local.json5",
            ".claude/settings-old/sample.json",
            "scripts/CODEOWNERS",
            "sub/CODEOWNERS",
        ] {
            assert!(!is_protected(path), "{path}");
        }
    }

    #[test]
    fn temp_repo_gate_surface_end_to_end() {
        let dir = std::env::temp_dir().join(format!("guard-gate-surface-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        std::fs::write(dir.join("README.md"), "hi\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = crate::checks::ag::gate_diff::git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        std::fs::write(dir.join("REVIEW.md"), "# weakened\n").unwrap();
        std::fs::write(dir.join("src.rs"), "fn main() {}\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "change"]);
        let (violations, diagnostics) = check(&dir, &base, true, test_today());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].file, "REVIEW.md");
        assert_eq!(violations[0].rule_id, AgRuleId::AgGate002);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_today() -> IsoDate {
        IsoDate::parse("2026-12-18").unwrap()
    }

    /// A temp repo with `review` content + profile at base, then `head_files`
    /// written and committed. Returns (dir, base_commit).
    fn repo_with(
        name: &str,
        base_files: &[(&str, &str)],
        head_files: &[(&str, &str)],
    ) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("guard-gate149-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        for (path, content) in base_files {
            let p = dir.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, content).unwrap();
        }
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = crate::checks::ag::gate_diff::git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        for (path, content) in head_files {
            let p = dir.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, content).unwrap();
        }
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "candidate"]);
        (dir, base)
    }

    fn gate002_violations(dir: &Path, base: &str) -> Vec<AgViolation> {
        let (violations, diagnostics) = check(dir, base, true, test_today());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        violations
    }

    const PROFILE_NO_WAIVERS: &str = "lanes:\n  fast: \"mise run validate:fast\"\n  integration: \"mise run validate:integration\"\n";

    fn profile_with_approval(hash: &str) -> String {
        profile_with_approval_for(hash, "REVIEW.md")
    }

    fn profile_with_approval_for(hash: &str, approved_path: &str) -> String {
        format!(
            "{PROFILE_NO_WAIVERS}waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: owner approved this exact protected-surface change\n    issue: \"o/r#149\"\n    expires: \"2027-03-31\"\n    paths:\n      - \"{approved_path}\"\n    approved_change_sha256: \"{hash}\"\n"
        )
    }

    fn init_repo(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("guard-gate149-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        dir
    }

    fn commit_files(dir: &Path, files: &[(&str, &str)], message: &str) -> String {
        for (path, content) in files {
            let p = dir.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, content).unwrap();
        }
        git(dir, &["add", "-A"]);
        git(dir, &["commit", "-q", "-m", message]);
        crate::checks::ag::gate_diff::git_out(dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string()
    }

    /// Git blob oid of intended content, computed the way an owner would
    /// before landing the approval on the base branch.
    fn blob_oid(dir: &Path, content: &str) -> String {
        let scratch = dir.join(".oid-scratch");
        std::fs::write(&scratch, content).unwrap();
        let oid =
            crate::checks::ag::gate_diff::git_out(dir, &["hash-object", "--", ".oid-scratch"])
                .unwrap()
                .trim()
                .to_string();
        let _ = std::fs::remove_file(&scratch);
        oid
    }

    fn oid_token(mode: &str, oid: &str) -> String {
        format!("{mode}:oid:{oid}")
    }

    #[test]
    fn base_approval_passes_only_the_exact_approved_change() {
        // ② approved change only: the base already records an approval
        // naming this exact REVIEW.md change (before → after); the
        // candidate applies precisely it.
        let before = "# Review criteria\n";
        let approved = "# Review criteria, owner approved\n";
        let dir0 = init_repo("approved-pre");
        let hash = approval_digest(
            "REVIEW.md",
            &oid_token("100644", &blob_oid(&dir0, before)),
            &oid_token("100644", &blob_oid(&dir0, approved)),
        );
        let _ = std::fs::remove_dir_all(&dir0);
        let (dir, base) = repo_with(
            "approved",
            &[
                ("REVIEW.md", before),
                ("quality-profile.yaml", &profile_with_approval(&hash)),
            ],
            &[("REVIEW.md", approved)],
        );
        assert!(gate002_violations(&dir, &base).is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // ③ same path, unapproved further change: the after side differs
        // from the hash the base approval names, so it must still violate.
        let (dir, base) = repo_with(
            "approved-plus",
            &[
                ("REVIEW.md", before),
                ("quality-profile.yaml", &profile_with_approval(&hash)),
            ],
            &[("REVIEW.md", "# Review criteria, weakened beyond approval\n")],
        );
        let v = gate002_violations(&dir, &base);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].file, "REVIEW.md");
        let _ = std::fs::remove_dir_all(&dir);

        // Different before side, same after bytes: the approval names a
        // change, not a destination content, so it cannot be reused.
        let (dir, base) = repo_with(
            "approved-other-before",
            &[
                ("REVIEW.md", "# Some other starting criteria\n"),
                ("quality-profile.yaml", &profile_with_approval(&hash)),
            ],
            &[("REVIEW.md", approved)],
        );
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "REVIEW.md"),
            "approval for a different before-content must not authorize: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Identical before/after bytes at a different protected path:
        // the digest binds the exact path, so the REVIEW.md approval
        // cannot authorize the same bytes landing in CODEOWNERS.
        let (dir, base) = repo_with(
            "approved-other-path",
            &[
                ("CODEOWNERS", before),
                (
                    "quality-profile.yaml",
                    &profile_with_approval_for(&hash, "CODEOWNERS"),
                ),
            ],
            &[("CODEOWNERS", approved)],
        );
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "CODEOWNERS"),
            "approval bound to REVIEW.md must not authorize CODEOWNERS: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidate_issued_approval_never_authorizes() {
        // ① self-approval: no approval at base; the candidate adds both
        // the protected change and a well-formed bound waiver for it.
        let weakened = "# Review criteria, weakened\n";
        // Well-formed but candidate-issued: the digest value is
        // irrelevant because base approvals are the only ones consulted.
        let hash = "a".repeat(64);
        let (dir, base) = repo_with(
            "self-approve",
            &[
                ("REVIEW.md", "# Review criteria\n"),
                ("quality-profile.yaml", PROFILE_NO_WAIVERS),
            ],
            &[
                ("REVIEW.md", weakened),
                ("quality-profile.yaml", &profile_with_approval(&hash)),
            ],
        );
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "REVIEW.md"),
            "self-issued approval must not authorize REVIEW.md: {v:?}"
        );
        assert!(
            v.iter().any(|x| x.file == "quality-profile.yaml"),
            "adding the waiver itself is a protected change: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shrink_only_withdrawal_passes_and_mixed_weakening_fails() {
        let legacy = "waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: legacy broad waiver\n    issue: \"o/r#1\"\n    expires: \"2026-12-17\"\n";
        let base_profile = format!("{PROFILE_NO_WAIVERS}{legacy}");

        // ④ withdrawal only — even of an expired waiver: the profile
        // change is exactly the removal in `head`, nothing else moves.
        let (dir, base) = repo_with(
            "withdraw",
            &[("quality-profile.yaml", &base_profile)],
            &[("quality-profile.yaml", PROFILE_NO_WAIVERS)],
        );
        assert!(gate002_violations(&dir, &base).is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // ⑤ withdrawal mixed with a lane weakening: the non-waiver part
        // of the profile changed, so the withdrawal route must not apply.
        let weakened_profile = "lanes:\n  fast: \"mise run validate:fast --relaxed\"\n  integration: \"mise run validate:integration\"\n";
        let (dir, base) = repo_with(
            "withdraw-plus",
            &[("quality-profile.yaml", &base_profile)],
            &[("quality-profile.yaml", weakened_profile)],
        );
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "quality-profile.yaml"),
            "withdrawal mixed with lane change must violate: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn withdrawal_helper_rejects_additions_and_edits() {
        let base = format!(
            "{PROFILE_NO_WAIVERS}waivers:\n  - rule_id: \"AG-CI-001\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n"
        );
        // Pure removal passes.
        assert!(is_shrink_only_withdrawal(
            base.as_bytes(),
            PROFILE_NO_WAIVERS.as_bytes()
        ));
        // Identical waivers pass (formatting-only change).
        assert!(is_shrink_only_withdrawal(base.as_bytes(), base.as_bytes()));
        // Editing a remaining waiver (expiry extension) is not a removal.
        let extended = base.replace("2027-01-01", "2028-01-01");
        assert!(!is_shrink_only_withdrawal(
            base.as_bytes(),
            extended.as_bytes()
        ));
        // Adding a waiver is not a withdrawal.
        let added = format!(
            "{base}  - rule_id: \"AG-CI-003\"\n    reason: r\n    issue: \"o/r#2\"\n    expires: \"2027-01-01\"\n"
        );
        assert!(!is_shrink_only_withdrawal(
            base.as_bytes(),
            added.as_bytes()
        ));
        // No base profile content to withdraw from.
        assert!(!is_shrink_only_withdrawal(
            b"",
            PROFILE_NO_WAIVERS.as_bytes()
        ));
    }

    #[test]
    fn profile_hash_ignores_the_waivers_block() {
        // The approval hash for quality-profile.yaml itself must not
        // change when only waivers: entries change — otherwise an
        // approval recorded inside the block could never name the
        // profile it lives in.
        let with_waiver =
            format!("{PROFILE_NO_WAIVERS}waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: r\n");
        let other_waiver = format!(
            "{PROFILE_NO_WAIVERS}waivers:\n  - rule_id: \"AG-CI-001\"\n    reason: different\n"
        );
        let h1 = profile_content_sha256(with_waiver.as_bytes());
        let h2 = profile_content_sha256(other_waiver.as_bytes());
        let h3 = profile_content_sha256(PROFILE_NO_WAIVERS.as_bytes());
        assert_eq!(h1, h2);
        assert_eq!(h1, h3);
        // ...but a lane change does move the hash.
        let lane_changed = with_waiver.replace("validate:fast\"", "validate:fast --x\"");
        assert_ne!(h1, profile_content_sha256(lane_changed.as_bytes()));
    }

    #[test]
    fn profile_approval_never_carries_candidate_waiver_changes() {
        // Supervisor audit (guard#149): a base approval of the profile's
        // non-waiver change must not also approve a waiver addition,
        // edit, or reissue riding in the same candidate diff. The waiver
        // set is validated independently of the non-waiver digest.
        let rest_before = PROFILE_NO_WAIVERS;
        let rest_after = "lanes:\n  fast: \"mise run validate:fast --owner-approved\"\n  integration: \"mise run validate:integration\"\n";
        let digest = approval_digest(
            "quality-profile.yaml",
            &format!(
                "100644:sha256:{}",
                profile_content_sha256(rest_before.as_bytes())
            ),
            &format!(
                "100644:sha256:{}",
                profile_content_sha256(rest_after.as_bytes())
            ),
        );
        let ci_entry = "  - rule_id: \"AG-CI-001\"\n    reason: unrelated existing waiver\n    issue: \"o/r#7\"\n    expires: \"2027-01-01\"\n";
        let gate_entry = format!(
            "  - rule_id: \"AG-GATE-002\"\n    reason: owner approved this exact profile change\n    issue: \"o/r#149\"\n    expires: \"2027-03-31\"\n    paths:\n      - \"quality-profile.yaml\"\n    approved_change_sha256: \"{digest}\"\n"
        );
        let base_profile = format!("{rest_before}waivers:\n{ci_entry}{gate_entry}");

        // Approved non-waiver diff alone, waiver set untouched: passes.
        let dir = init_repo("profile-approved");
        let base = commit_files(&dir, &[("quality-profile.yaml", &base_profile)], "base");
        let candidate = format!("{rest_after}waivers:\n{ci_entry}{gate_entry}");
        commit_files(&dir, &[("quality-profile.yaml", &candidate)], "candidate");
        assert!(
            gate002_violations(&dir, &base)
                .iter()
                .all(|v| v.file != "quality-profile.yaml"),
            "approved profile diff alone must pass"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Same approved diff + a newly added waiver: must fail — the
        // stripped-content digest alone would have waved this through.
        let dir = init_repo("profile-approved-plus-waiver");
        let base = commit_files(&dir, &[("quality-profile.yaml", &base_profile)], "base");
        let smuggled = format!(
            "{rest_after}waivers:\n{ci_entry}{gate_entry}  - rule_id: \"AG-CI-003\"\n    reason: self issued in candidate\n    issue: \"o/r#8\"\n    expires: \"2027-01-01\"\n"
        );
        commit_files(&dir, &[("quality-profile.yaml", &smuggled)], "candidate");
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "quality-profile.yaml"),
            "approved diff + added waiver must violate: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Same approved diff + an edited existing waiver: must fail.
        let dir = init_repo("profile-approved-edit-waiver");
        let base = commit_files(&dir, &[("quality-profile.yaml", &base_profile)], "base");
        let edited = format!(
            "{rest_after}waivers:\n{}  - rule_id: \"AG-CI-001\"\n    reason: unrelated existing waiver\n    issue: \"o/r#7\"\n    expires: \"2028-01-01\"\n{gate_entry}",
            ""
        );
        commit_files(&dir, &[("quality-profile.yaml", &edited)], "candidate");
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "quality-profile.yaml"),
            "approved diff + waiver edit must violate: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Same approved diff + withdrawal of the approval entry itself:
        // routes do not combine, so this also fails closed.
        let dir = init_repo("profile-approved-minus-waiver");
        let base = commit_files(&dir, &[("quality-profile.yaml", &base_profile)], "base");
        let shrunk = format!("{rest_after}waivers:\n{ci_entry}");
        commit_files(&dir, &[("quality-profile.yaml", &shrunk)], "candidate");
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "quality-profile.yaml"),
            "approved diff + waiver removal must violate: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn creation_deletion_and_rename_need_exact_bindings() {
        let content = "* @owner\n";
        // Creation bound from `absent` passes.
        let dir0 = init_repo("create-pre");
        let create_hash = approval_digest(
            "CODEOWNERS",
            "absent",
            &oid_token("100644", &blob_oid(&dir0, content)),
        );
        let _ = std::fs::remove_dir_all(&dir0);
        let (dir, base) = repo_with(
            "create-approved",
            &[(
                "quality-profile.yaml",
                &profile_with_approval_for(&create_hash, "CODEOWNERS"),
            )],
            &[("CODEOWNERS", content)],
        );
        assert!(gate002_violations(&dir, &base).is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // Deletion without a binding fails closed.
        let dir = init_repo("delete-unapproved");
        let base = commit_files(
            &dir,
            &[
                ("CODEOWNERS", content),
                ("quality-profile.yaml", PROFILE_NO_WAIVERS),
            ],
            "base",
        );
        std::fs::remove_file(dir.join("CODEOWNERS")).unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "delete codeowners"]);
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "CODEOWNERS"),
            "unapproved deletion must violate: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Deletion bound to `absent` after passes.
        let dir0 = init_repo("delete-pre");
        let delete_hash = approval_digest(
            "CODEOWNERS",
            &oid_token("100644", &blob_oid(&dir0, content)),
            "absent",
        );
        let _ = std::fs::remove_dir_all(&dir0);
        let dir = init_repo("delete-approved");
        let base = commit_files(
            &dir,
            &[
                ("CODEOWNERS", content),
                (
                    "quality-profile.yaml",
                    &profile_with_approval_for(&delete_hash, "CODEOWNERS"),
                ),
            ],
            "base",
        );
        std::fs::remove_file(dir.join("CODEOWNERS")).unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "delete codeowners"]);
        assert!(gate002_violations(&dir, &base).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_between_protected_paths_needs_both_bindings() {
        let content = "# Review criteria\n";
        // Only the destination approval: the origin deletion must remain
        // a violation.
        let dir0 = init_repo("rename-pre");
        let oid = blob_oid(&dir0, content);
        let _ = std::fs::remove_dir_all(&dir0);
        let dest_hash = approval_digest("CODEOWNERS", "absent", &oid_token("100644", &oid));
        let orig_hash = approval_digest("REVIEW.md", &oid_token("100644", &oid), "absent");
        let entry = |path: &str, hash: &str| {
            format!(
                "  - rule_id: \"AG-GATE-002\"\n    reason: owner approved this rename side\n    issue: \"o/r#149\"\n    expires: \"2027-03-31\"\n    paths:\n      - \"{path}\"\n    approved_change_sha256: \"{hash}\"\n"
            )
        };

        let dir = init_repo("rename-dest-only");
        let base_profile = format!(
            "{PROFILE_NO_WAIVERS}waivers:\n{}",
            entry("CODEOWNERS", &dest_hash)
        );
        let base = commit_files(
            &dir,
            &[
                ("REVIEW.md", content),
                ("quality-profile.yaml", &base_profile),
            ],
            "base",
        );
        git(&dir, &["mv", "REVIEW.md", "CODEOWNERS"]);
        git(&dir, &["commit", "-q", "-m", "rename"]);
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "REVIEW.md"),
            "origin side without its own binding must violate: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Both bindings recorded: the rename passes.
        let dir = init_repo("rename-both");
        let base_profile = format!(
            "{PROFILE_NO_WAIVERS}waivers:\n{}{}",
            entry("REVIEW.md", &orig_hash),
            entry("CODEOWNERS", &dest_hash)
        );
        let base = commit_files(
            &dir,
            &[
                ("REVIEW.md", content),
                ("quality-profile.yaml", &base_profile),
            ],
            "base",
        );
        git(&dir, &["mv", "REVIEW.md", "CODEOWNERS"]);
        git(&dir, &["commit", "-q", "-m", "rename"]);
        assert!(
            gate002_violations(&dir, &base).is_empty(),
            "rename with both bindings must pass"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn mode_and_type_flips_are_not_approved_by_bytes() {
        use std::os::unix::fs::PermissionsExt;
        let before = "# Review criteria\n";
        let after = "# Review criteria, owner approved\n";

        // Executable-bit flip carrying exactly the approved bytes.
        let dir0 = init_repo("mode-pre");
        let hash = approval_digest(
            "REVIEW.md",
            &oid_token("100644", &blob_oid(&dir0, before)),
            &oid_token("100644", &blob_oid(&dir0, after)),
        );
        let _ = std::fs::remove_dir_all(&dir0);
        let dir = init_repo("mode-flip");
        let base = commit_files(
            &dir,
            &[
                ("REVIEW.md", before),
                ("quality-profile.yaml", &profile_with_approval(&hash)),
            ],
            "base",
        );
        std::fs::write(dir.join("REVIEW.md"), after).unwrap();
        std::fs::set_permissions(
            dir.join("REVIEW.md"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "candidate"]);
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "REVIEW.md"),
            "mode flip must not ride an approval bound to 100644: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Regular file replaced by a symlink whose target text equals
        // the approved bytes.
        let dir0 = init_repo("type-pre");
        let target = "approved-target";
        let hash = approval_digest(
            "REVIEW.md",
            &oid_token("100644", &blob_oid(&dir0, before)),
            &oid_token("100644", &blob_oid(&dir0, target)),
        );
        let _ = std::fs::remove_dir_all(&dir0);
        let dir = init_repo("type-flip");
        let base = commit_files(
            &dir,
            &[
                ("REVIEW.md", before),
                ("quality-profile.yaml", &profile_with_approval(&hash)),
            ],
            "base",
        );
        std::fs::remove_file(dir.join("REVIEW.md")).unwrap();
        std::os::unix::fs::symlink(target, dir.join("REVIEW.md")).unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "candidate"]);
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "REVIEW.md"),
            "type flip must not ride a regular-file approval: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Withdrawal combined with a profile mode flip is not a
        // shrink-only withdrawal.
        let legacy = "waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: legacy broad waiver\n    issue: \"o/r#1\"\n    expires: \"2026-12-17\"\n";
        let base_profile = format!("{PROFILE_NO_WAIVERS}{legacy}");
        let dir = init_repo("withdraw-mode");
        let base = commit_files(&dir, &[("quality-profile.yaml", &base_profile)], "base");
        std::fs::write(dir.join("quality-profile.yaml"), PROFILE_NO_WAIVERS).unwrap();
        std::fs::set_permissions(
            dir.join("quality-profile.yaml"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "candidate"]);
        let v = gate002_violations(&dir, &base);
        assert!(
            v.iter().any(|x| x.file == "quality-profile.yaml"),
            "withdrawal with mode flip must violate: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn git(dir: &Path, args: &[&str]) {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(dir)
                .env(
                    "GIT_CONFIG_GLOBAL",
                    std::env::temp_dir().join("guard-test-gitconfig")
                )
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn temp_repo_renamed_protected_surface_is_caught_by_destination() {
        let dir = std::env::temp_dir().join(format!("guard-gate-rename-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        std::fs::write(dir.join("notes.md"), "hi\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = crate::checks::ag::gate_diff::git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        // Rename onto a protected destination; rename detection must
        // surface `REVIEW.md` as the changed protected path.
        std::fs::rename(dir.join("notes.md"), dir.join("REVIEW.md")).unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "rename"]);
        let (violations, diagnostics) = check(&dir, &base, true, test_today());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == AgRuleId::AgGate002 && v.file == "REVIEW.md"),
            "{violations:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_retrieval_failure_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("guard-gate-surface-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "base"]);
        let base = crate::checks::ag::gate_diff::git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();
        std::fs::write(dir.join("file.txt"), "x\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "head"]);
        // A broken diff config makes `git diff` fail; the scan must fail
        // closed with a required diagnostic, never pass as empty.
        git(
            &dir,
            &["config", "diff.orderFile", "/nonexistent/orderfile"],
        );
        let (violations, diagnostics) = check(&dir, &base, true, test_today());
        assert!(violations.is_empty(), "{violations:?}");
        assert!(
            diagnostics
                .iter()
                .any(|d| d.required && d.message.contains("NOT_RUN")),
            "{diagnostics:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
