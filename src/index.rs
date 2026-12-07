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
    load_snapshot_and_git_dir(cwd).map(|(snapshot, _)| snapshot)
}

/// Git, not a filesystem heuristic, defines the effective repository layout.
/// Include the index and object-store paths in the same invocation so moving
/// subsequent Git operations to the worktree root cannot change their inputs.
#[derive(Debug, PartialEq, Eq)]
struct GitLayout {
    root: String,
    git_dir: PathBuf,
    index: PathBuf,
    common_dir: PathBuf,
    objects: PathBuf,
}

fn resolve_layout(cwd: &Path) -> Result<GitLayout, String> {
    let out = git(
        cwd,
        &[
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--absolute-git-dir",
            "--git-path",
            "index",
            "--git-common-dir",
            "--git-path",
            "objects",
        ],
    )?;
    let lines: Vec<_> = out.lines().collect();
    let [root, git_dir, index, common_dir, objects] = lines.as_slice() else {
        return Err("git rev-parse returned an ambiguous repository layout".to_string());
    };
    if lines.iter().any(|path| !Path::new(*path).is_absolute()) {
        return Err("git rev-parse returned a non-absolute repository layout".to_string());
    }
    Ok(GitLayout {
        root: (*root).to_string(),
        git_dir: PathBuf::from(*git_dir),
        index: PathBuf::from(*index),
        common_dir: PathBuf::from(*common_dir),
        objects: PathBuf::from(*objects),
    })
}

/// Worktree root and absolute git dir as reported by Git.
pub fn repo_layout(cwd: &Path) -> Result<(String, PathBuf), String> {
    let layout = resolve_layout(cwd)?;
    Ok((layout.root, layout.git_dir))
}

/// Snapshot plus git dir. Later blob reads and materialization use the
/// reported worktree root. Refuse an unusual layout if that root cannot
/// reopen the same effective index and object store.
pub fn load_snapshot_and_git_dir(cwd: &Path) -> Result<(IndexSnapshot, PathBuf), String> {
    let layout = resolve_layout(cwd)?;
    let root = Path::new(&layout.root);
    let canonical = |path: &Path| {
        path.canonicalize()
            .map_err(|e| format!("cannot resolve {}: {e}", path.display()))
    };
    if canonical(cwd)? != canonical(root)? {
        let reopened = resolve_layout(root)
            .map_err(|e| format!("cannot reopen the resolved worktree root: {e}"))?;
        if reopened != layout {
            return Err(
                "resolved worktree root changes the effective Git index or object store"
                    .to_string(),
            );
        }
    }
    let raw = git_bytes(
        root,
        &["ls-files", "--stage", "-z", "--full-name", "--", ":/"],
    )?;
    let snapshot = parse_ls_files(&raw, layout.root)?;
    Ok((snapshot, layout.git_dir))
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
