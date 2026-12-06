//! Git index snapshot: the single inspection target (ADR-0001).
//!
//! Reads `git ls-files --stage -z` so paths, modes, and blob identities come
//! from the index, never from the working tree. Unstaged content is not an
//! input. Unmerged (conflicted) entries and non-UTF-8 paths are hard errors:
//! they are never silently ignored.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One index entry. `path` is a normalized `/`-separated repo-relative path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    /// Git file mode as octal string, e.g. `100644`, `120000`, `160000`.
    pub mode: String,
    /// Index blob (or commit, for gitlinks) object id.
    pub oid: String,
    /// Stage number; nonzero indicates an unmerged path.
    pub stage: u32,
    pub path: String,
}

impl IndexEntry {
    pub fn is_symlink(&self) -> bool {
        self.mode == "120000"
    }

    pub fn is_gitlink(&self) -> bool {
        self.mode == "160000"
    }
}

/// The index snapshot for one repository.
#[derive(Debug)]
pub struct IndexSnapshot {
    pub root: String,
    pub entries: Vec<IndexEntry>,
}

impl IndexSnapshot {
    pub fn paths(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.path.clone()).collect()
    }
}

/// Absolute path of the worktree's git dir: `.git` for the main worktree,
/// `.git/worktrees/<name>` for linked worktrees. Machine-local state such as
/// the conformance cache belongs here, never in the working tree.
pub fn git_dir(cwd: &Path) -> Result<PathBuf, String> {
    let out = git(cwd, &["rev-parse", "--absolute-git-dir"])?;
    Ok(PathBuf::from(out.trim()))
}

/// Load the index snapshot for the repository containing `cwd`.
pub fn load_snapshot(cwd: &Path) -> Result<IndexSnapshot, String> {
    let (root, _) = repo_layout(cwd)?;
    let raw = git_bytes(cwd, &["ls-files", "--stage", "-z"])?;
    parse_ls_files(&raw, root)
}

/// Worktree root and absolute git dir. The common case — a `.git` directory
/// or `gitdir:` pointer file found by walking parents — is resolved without
/// spawning git; anything ambiguous falls back to `git rev-parse`. On the
/// pre-commit path every spawned process counts.
pub fn repo_layout(cwd: &Path) -> Result<(String, PathBuf), String> {
    if let Some(layout) = discover_layout(cwd) {
        return Ok(layout);
    }
    let out = git(cwd, &["rev-parse", "--show-toplevel", "--absolute-git-dir"])?;
    let mut lines = out.lines();
    let root = lines.next().unwrap_or_default().trim_end().to_string();
    let git_dir = lines.next().unwrap_or_default().trim();
    if root.is_empty() || git_dir.is_empty() {
        return Err("git rev-parse returned incomplete repository layout".to_string());
    }
    Ok((root, PathBuf::from(git_dir)))
}

/// Locate the enclosing worktree's `.git` without git. Returns
/// `(worktree_root, git_dir)` matching `git rev-parse --show-toplevel
/// --absolute-git-dir`, or `None` when the layout needs git to resolve
/// (bare repos, `GIT_DIR` overrides, malformed pointers).
fn discover_layout(cwd: &Path) -> Option<(String, PathBuf)> {
    // Explicit git environment overrides change resolution semantics;
    // defer to git rather than second-guess them.
    if std::env::var_os("GIT_DIR").is_some() || std::env::var_os("GIT_WORK_TREE").is_some() {
        return None;
    }
    let mut dir = canon_path(cwd)?;
    loop {
        let dotgit = dir.join(".git");
        if dotgit.is_dir() {
            let git_dir = canon_path(&dotgit)?;
            return Some((dir.to_string_lossy().into_owned(), git_dir));
        }
        if dotgit.is_file() {
            // Linked worktree or submodule: `.git` is a file containing
            // `gitdir: <path>` relative to the worktree root.
            let text = std::fs::read_to_string(&dotgit).ok()?;
            let target = text.trim().strip_prefix("gitdir:")?.trim();
            if target.is_empty() {
                return None;
            }
            let raw = Path::new(target);
            let git_dir = if raw.is_absolute() {
                raw.to_path_buf()
            } else {
                dir.join(raw)
            };
            let git_dir = canon_path(&git_dir)?;
            return Some((dir.to_string_lossy().into_owned(), git_dir));
        }
        dir = dir.parent()?.to_path_buf();
    }
}

/// `canonicalize` without the Windows `\\?\` verbatim prefix, matching the
/// plain paths `git rev-parse` reports. UNC paths keep the prefix.
fn canon_path(path: &Path) -> Option<PathBuf> {
    let p = path.canonicalize().ok()?;
    #[cfg(windows)]
    {
        if let Some(s) = p.to_str()
            && let Some(rest) = s.strip_prefix(r"\\?\")
            && !rest.starts_with(r"UNC\")
        {
            return Some(PathBuf::from(rest));
        }
    }
    Some(p)
}

/// Snapshot plus git dir — the pair `check` always needs. The layout comes
/// from `repo_layout` (usually spawn-free); only `ls-files` requires git.
pub fn load_snapshot_and_git_dir(cwd: &Path) -> Result<(IndexSnapshot, PathBuf), String> {
    let (root, git_dir) = repo_layout(cwd)?;
    let raw = git_bytes(cwd, &["ls-files", "--stage", "-z"])?;
    let snapshot = parse_ls_files(&raw, root)?;
    Ok((snapshot, git_dir))
}

fn git(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout)
        .map_err(|_| format!("git {} produced non-UTF-8 output", args.join(" ")))
}

fn git_bytes(cwd: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {}: {e}", args.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

fn parse_ls_files(raw: &[u8], root: String) -> Result<IndexSnapshot, String> {
    let mut entries = Vec::new();
    for record in raw.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| "malformed ls-files record: missing tab".to_string())?;
        let meta = std::str::from_utf8(&record[..tab])
            .map_err(|_| "malformed ls-files record: non-UTF-8 metadata".to_string())?;
        let mut parts = meta.split(' ');
        let mode = parts.next().unwrap_or("").to_string();
        let oid = parts.next().unwrap_or("").to_string();
        let stage: u32 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("malformed ls-files record: {meta}"))?;
        let path_bytes = &record[tab + 1..];
        #[cfg(unix)]
        let path_os = {
            use std::os::unix::ffi::OsStrExt;
            OsStr::from_bytes(path_bytes)
        };
        #[cfg(not(unix))]
        let path_os = OsStr::new(
            std::str::from_utf8(path_bytes)
                .map_err(|_| "index contains a non-UTF-8 path".to_string())?,
        );
        let path_str = path_os
            .to_str()
            .ok_or_else(|| "index contains a non-UTF-8 path".to_string())?
            .replace('\\', "/");
        entries.push(IndexEntry {
            mode,
            oid,
            stage,
            path: path_str,
        });
    }
    let unmerged = entries.iter().filter(|e| e.stage != 0).count();
    if unmerged > 0 {
        return Err(format!(
            "index has {unmerged} unmerged (conflicted) entries; resolve the merge before checking"
        ));
    }
    Ok(IndexSnapshot { root, entries })
}

/// Write all index blobs into `dest` via `git checkout-index`. The result
/// contains exactly what the index tracks: unstaged worktree edits, untracked
/// files, and `.git` metadata are absent. `dest` is created if needed and must
/// be empty or non-existent; callers own its lifetime.
pub fn materialize_index_into(repo_root: &Path, dest: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dest).map_err(|e| {
        format!(
            "failed to create materialization dir {}: {e}",
            dest.display()
        )
    })?;
    let prefix = format!("{}/", dest.display());
    let result = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["checkout-index", "-a", "-f", "--prefix"])
        .arg(&prefix)
        .output()
        .map_err(|e| format!("failed to run git checkout-index: {e}"))?;
    if !result.status.success() {
        return Err(format!(
            "git checkout-index failed: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        ));
    }
    Ok(())
}

/// Read a blob's content from the object store by oid.
#[allow(dead_code)]
pub fn read_blob(cwd: &Path, oid: &str) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(["cat-file", "blob", oid])
        .output()
        .map_err(|e| format!("failed to run git cat-file: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git cat-file blob {oid} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}
