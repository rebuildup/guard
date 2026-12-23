//! Git index snapshot: the single inspection target (ADR-0001).
//!
//! Reads `git ls-files --stage -z` so paths, modes, and blob identities come
//! from the index, never from the working tree. Unstaged content is not an
//! input. Unmerged (conflicted) entries and non-UTF-8 paths are hard errors:
//! they are never silently ignored.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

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
    /// Stat identity of the index file captured when the snapshot was read.
    /// `None` only for snapshots not produced by `load_snapshot*`.
    pub index_stamp: Option<IndexStamp>,
}

impl IndexSnapshot {
    pub fn paths(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.path.clone()).collect()
    }

    /// Whether the on-disk index still matches the stamp captured at load
    /// time. Git replaces the index via lock+rename, so an unchanged stamp
    /// proves the index did not move; a changed stamp only proves it *may*
    /// have moved (stat-only refreshes rewrite the file too), so callers
    /// needing certainty must re-read the index.
    pub fn index_unchanged(&self) -> bool {
        self.index_stamp.as_ref().is_some_and(IndexStamp::unchanged)
    }
}

/// Filesystem identity of the git index file: path, size, mtime, and a
/// per-file discriminator (inode on Unix, creation time on Windows). Any
/// index rewrite — real change or stat-only refresh — produces a different
/// stamp.
#[derive(Debug, PartialEq, Eq)]
pub struct IndexStamp {
    path: PathBuf,
    len: u64,
    modified_ns: u128,
    file_index: u64,
}

impl IndexStamp {
    fn capture(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        let modified_ns = meta
            .modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_nanos();
        Some(Self {
            path: path.to_path_buf(),
            len: meta.len(),
            modified_ns,
            file_index: file_index(&meta),
        })
    }

    fn unchanged(&self) -> bool {
        let Ok(meta) = fs::metadata(&self.path) else {
            return false;
        };
        meta.len() == self.len
            && file_index(&meta) == self.file_index
            && meta
                .modified()
                .ok()
                .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                == Some(self.modified_ns)
    }
}

#[cfg(unix)]
fn file_index(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(windows)]
fn file_index(meta: &fs::Metadata) -> u64 {
    use std::os::windows::fs::MetadataExt;
    // Creation time (100ns units) changes on every lock+rename index rewrite.
    meta.creation_time()
}

#[cfg(not(any(unix, windows)))]
fn file_index(_meta: &fs::Metadata) -> u64 {
    0
}

/// Absolute path of the worktree's git dir: `.git` for the main worktree,
/// `.git/worktrees/<name>` for linked worktrees. Machine-local state such as
/// the conformance cache belongs here, never in the working tree.
pub fn git_dir(cwd: &Path) -> Result<PathBuf, String> {
    let out = git(cwd, OsStr::new("git"), &["rev-parse", "--absolute-git-dir"])?;
    Ok(PathBuf::from(out.trim()))
}

/// Absolute path of the repository's common git dir — the main worktree's
/// `.git`, shared by every linked worktree (`git rev-parse
/// --git-common-dir`). Machine-local state that all of a repo's worktrees
/// may share — e.g. the clippy build cache (issue #115) — belongs here,
/// never in the working tree.
pub fn common_dir(cwd: &Path) -> Result<PathBuf, String> {
    let out = git(
        cwd,
        OsStr::new("git"),
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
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

fn resolve_layout(cwd: &Path, prog: &OsStr) -> Result<GitLayout, String> {
    let out = git(
        cwd,
        prog,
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
    let layout = resolve_layout(cwd, OsStr::new("git"))?;
    Ok((layout.root, layout.git_dir))
}

/// Snapshot plus git dir. Later blob reads and materialization use the
/// reported worktree root. Refuse an unusual layout if that root cannot
/// reopen the same effective index and object store.
pub fn load_snapshot_and_git_dir(cwd: &Path) -> Result<(IndexSnapshot, PathBuf), String> {
    load_snapshot_and_git_dir_with_prog(cwd, OsStr::new("git"))
}

/// `load_snapshot_and_git_dir` with an explicit git executable; tests
/// substitute a shim that interleaves an index update with `ls-files`.
fn load_snapshot_and_git_dir_with_prog(
    cwd: &Path,
    prog: &OsStr,
) -> Result<(IndexSnapshot, PathBuf), String> {
    // The stamp must describe the same index Git read: capture it before
    // `ls-files` runs and again after it exits. Equal stamps prove the
    // index file did not move while Git listed it, so the parsed entries
    // and the stamp refer to one index. A moved stamp means the listing
    // may be torn across two indexes — retry, and fail closed if the
    // index keeps churning.
    const MAX_ATTEMPTS: u32 = 3;
    for _ in 0..MAX_ATTEMPTS {
        let Some((layout, raw, before)) = read_index_bracketed(cwd, prog)? else {
            continue;
        };
        let root = Path::new(&layout.root);
        let canonical = |path: &Path| {
            path.canonicalize()
                .map_err(|e| format!("cannot resolve {}: {e}", path.display()))
        };
        if canonical(cwd)? != canonical(root)? {
            let reopened = resolve_layout(root, prog)
                .map_err(|e| format!("cannot reopen the resolved worktree root: {e}"))?;
            if reopened != layout {
                return Err(
                    "resolved worktree root changes the effective Git index or object store"
                        .to_string(),
                );
            }
        }
        let mut snapshot = parse_ls_files(&raw, layout.root)?;
        snapshot.index_stamp = before;
        return Ok((snapshot, layout.git_dir));
    }
    Err("git index kept changing while it was being read; retry the check".to_string())
}

type BracketedRead = (GitLayout, Vec<u8>, Option<IndexStamp>);

/// One bracketed index read. `Ok(None)` means the index moved while
/// `ls-files` ran and the caller should retry; `Err` is a Git or IO
/// failure. When the index path is cheaply predictable the layout
/// resolution and `ls-files` still run concurrently; Git's own
/// `--git-path index` result stays authoritative, and a wrong guess
/// falls back to the sequential read.
fn read_index_bracketed(cwd: &Path, prog: &OsStr) -> Result<Option<BracketedRead>, String> {
    const LS_FILES: &[&str] = &["ls-files", "--stage", "-z", "--full-name", "--", ":/"];
    let speculative = guess_index_file(cwd)
        .and_then(|candidate| IndexStamp::capture(&candidate).map(|stamp| (candidate, stamp)));
    if let Some((candidate, before)) = speculative {
        // Layout resolution and the index listing are independent Git
        // invocations; `ls-files --full-name -- :/` anchors at the
        // worktree root regardless of the starting directory, so both
        // can run concurrently and overlap their process-spawn cost.
        // Layout errors keep precedence.
        let (layout, raw) = std::thread::scope(|s| {
            let layout = s.spawn(|| resolve_layout(cwd, prog));
            let raw = s.spawn(|| git_bytes(cwd, prog, LS_FILES));
            (layout.join().unwrap(), raw.join().unwrap())
        });
        let layout = layout?;
        let raw = raw?;
        if same_file(&candidate, &layout.index) {
            if IndexStamp::capture(&candidate).as_ref() != Some(&before) {
                return Ok(None);
            }
            return Ok(Some((layout, raw, Some(before))));
        }
    }
    let layout = resolve_layout(cwd, prog)?;
    let before = IndexStamp::capture(&layout.index);
    let raw = git_bytes(cwd, prog, LS_FILES)?;
    if IndexStamp::capture(&layout.index).as_ref() != before.as_ref() {
        return Ok(None);
    }
    Ok(Some((layout, raw, before)))
}

/// Speculative index path for the common case: a `.git` directory at or
/// above `cwd`. `.git` files (linked worktrees, submodules) and misses
/// return `None`; callers then rely on Git's own layout resolution.
fn guess_index_file(cwd: &Path) -> Option<PathBuf> {
    let mut dir = Some(cwd);
    while let Some(d) = dir {
        let dotgit = d.join(".git");
        if dotgit.is_dir() {
            return Some(dotgit.join("index"));
        }
        if dotgit.symlink_metadata().is_ok() {
            return None;
        }
        dir = d.parent();
    }
    None
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn git(cwd: &Path, prog: &OsStr, args: &[&str]) -> Result<String, String> {
    let out = Command::new(prog)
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

fn git_bytes(cwd: &Path, prog: &OsStr, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new(prog)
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
    Ok(IndexSnapshot {
        root,
        entries,
        index_stamp: None,
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "guard-index-test-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn real_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            // Fixture repos are not audit targets: keep ambient git config
            // (e.g. a globally installed core.hooksPath) from firing hooks
            // inside them (issue #157).
            .env("GIT_CONFIG_GLOBAL", dir.join("guard-test-empty-gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Repo with `a.txt` and `b.txt` staged (index A).
    fn staged_repo(tag: &str) -> (TempDir, PathBuf) {
        let t = TempDir::new(tag);
        let repo = t.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        real_git(&repo, &["init", "-q"]);
        real_git(&repo, &["config", "user.email", "t@t"]);
        real_git(&repo, &["config", "user.name", "t"]);
        std::fs::write(repo.join("a.txt"), "a\n").unwrap();
        std::fs::write(repo.join("b.txt"), "b\n").unwrap();
        real_git(&repo, &["add", "a.txt", "b.txt"]);
        (t, repo)
    }

    fn has_path(snapshot: &IndexSnapshot, path: &str) -> bool {
        snapshot.entries.iter().any(|e| e.path == path)
    }

    /// Git shim: serves real `ls-files` output, then — once — removes
    /// `a.txt` from the index, so the on-disk index becomes B while the
    /// listing still describes A. Other subcommands pass through.
    fn write_once_mutating_shim(dir: &Path, repo: &Path, marker: &Path) -> PathBuf {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join("git-shim");
            let body = format!(
                "#!/bin/sh\n\
                 is_ls=0\n\
                 for a in \"$@\"; do [ \"$a\" = \"ls-files\" ] && is_ls=1; done\n\
                 if [ \"$is_ls\" = \"1\" ]; then\n\
                 \x20 tmp=\"$(mktemp)\"\n\
                 \x20 git \"$@\" > \"$tmp\"\n\
                 \x20 if [ ! -f \"{marker}\" ]; then\n\
                 \x20   : > \"{marker}\"\n\
                 \x20   git -C \"{repo}\" update-index --force-remove -- a.txt >/dev/null 2>&1\n\
                 \x20 fi\n\
                 \x20 cat \"$tmp\"; rm -f \"$tmp\"\n\
                 \x20 exit 0\n\
                 fi\n\
                 exec git \"$@\"\n",
                marker = marker.display(),
                repo = repo.display(),
            );
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        }
        #[cfg(windows)]
        {
            let p = dir.join("git-shim.cmd");
            let marker_fwd = marker.to_string_lossy().replace('\\', "/");
            let repo_fwd = repo.to_string_lossy().replace('\\', "/");
            let body = format!(
                "@echo off\r\n\
                 if /i \"%~3\"==\"ls-files\" goto lsfiles\r\n\
                 git %*\r\n\
                 exit /b %ERRORLEVEL%\r\n\
                 :lsfiles\r\n\
                 set \"GS_TMP=%~dp0gs-%RANDOM%.out\"\r\n\
                 git %* > \"%GS_TMP%\"\r\n\
                 if not exist \"{marker_fwd}\" (\r\n\
                 \x20   echo.>\"{marker_fwd}\"\r\n\
                 \x20   git -C \"{repo_fwd}\" update-index --force-remove -- a.txt >nul 2>&1\r\n\
                 )\r\n\
                 powershell -NoProfile -NonInteractive -Command \"$b=[IO.File]::ReadAllBytes('%GS_TMP%');[Console]::OpenStandardOutput().Write($b,0,$b.Length)\"\r\n\
                 del \"%GS_TMP%\" >nul 2>&1\r\n\
                 exit /b 0\r\n",
            );
            std::fs::write(&p, body).unwrap();
            p
        }
        #[cfg(not(any(unix, windows)))]
        {
            panic!("no shim support on this platform")
        }
    }

    /// Issue #104: `ls-files` output must be paired with a stamp captured
    /// around the same index read. A shim that rewrites the index after
    /// serving the listing must not produce a snapshot whose entries (A)
    /// disagree with the stamp (B): the loader retries and returns B.
    #[test]
    fn snapshot_stamp_brackets_the_ls_files_read() {
        let (t, repo) = staged_repo("bracket");
        let shim_dir = t.path().join("shim");
        std::fs::create_dir_all(&shim_dir).unwrap();
        let marker = t.path().join("mutated.once");
        let shim = write_once_mutating_shim(&shim_dir, &repo, &marker);

        let (snapshot, _git_dir) =
            load_snapshot_and_git_dir_with_prog(&repo, shim.as_os_str()).unwrap();
        // Index B (a.txt removed) is what the snapshot must describe.
        assert!(!has_path(&snapshot, "a.txt"));
        assert!(has_path(&snapshot, "b.txt"));
        assert!(snapshot.index_unchanged());
    }

    /// Issue #115: `common_dir` resolves the git dir shared by every
    /// linked worktree, while `git_dir` stays per-worktree. The clippy
    /// build cache keys off the common dir so N worktrees share one
    /// cargo target dir instead of N private copies.
    #[test]
    fn common_dir_is_shared_across_linked_worktrees() {
        let (t, repo) = staged_repo("common-dir");
        real_git(&repo, &["commit", "-qm", "init"]);
        let linked = t.path().join("linked");
        real_git(
            &repo,
            &["worktree", "add", "--detach", linked.to_str().unwrap()],
        );
        // For the main worktree the common dir is the git dir itself;
        // for a linked worktree it is the main worktree's `.git`. Git
        // resolves both to physical paths, so compare git outputs rather
        // than joining onto the (possibly symlinked) tempdir path.
        assert_eq!(common_dir(&repo).unwrap(), git_dir(&repo).unwrap());
        assert_eq!(common_dir(&linked).unwrap(), git_dir(&repo).unwrap());
        // The per-worktree git dir must still differ — common_dir is not
        // a substitute for it.
        assert_ne!(git_dir(&linked).unwrap(), git_dir(&repo).unwrap());
    }

    /// An index that keeps changing during every read exhausts the retry
    /// bound and fails closed instead of returning a torn snapshot.
    #[test]
    fn snapshot_fails_closed_on_churning_index() {
        let (t, repo) = staged_repo("churn");
        let shim_dir = t.path().join("shim");
        std::fs::create_dir_all(&shim_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = shim_dir.join("git-shim");
            let body = format!(
                "#!/bin/sh\n\
                 is_ls=0\n\
                 for a in \"$@\"; do [ \"$a\" = \"ls-files\" ] && is_ls=1; done\n\
                 if [ \"$is_ls\" = \"1\" ]; then\n\
                 \x20 tmp=\"$(mktemp)\"\n\
                 \x20 git \"$@\" > \"$tmp\"\n\
                 \x20 echo churn >> \"{repo}/a.txt\"\n\
                 \x20 git -C \"{repo}\" add a.txt >/dev/null 2>&1\n\
                 \x20 cat \"$tmp\"; rm -f \"$tmp\"\n\
                 \x20 exit 0\n\
                 fi\n\
                 exec git \"$@\"\n",
                repo = repo.display(),
            );
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        {
            let p = shim_dir.join("git-shim.cmd");
            let repo_fwd = repo.to_string_lossy().replace('\\', "/");
            std::fs::write(
                &p,
                format!(
                    "@echo off\r\n\
                     if /i \"%~3\"==\"ls-files\" goto lsfiles\r\n\
                     git %*\r\n\
                     exit /b %ERRORLEVEL%\r\n\
                     :lsfiles\r\n\
                     set \"GS_TMP=%~dp0gs-%RANDOM%.out\"\r\n\
                     git %* > \"%GS_TMP%\"\r\n\
                     echo churn>> \"{repo_fwd}/a.txt\"\r\n\
                     git -C \"{repo_fwd}\" add a.txt >nul 2>&1\r\n\
                     powershell -NoProfile -NonInteractive -Command \"$b=[IO.File]::ReadAllBytes('%GS_TMP%');[Console]::OpenStandardOutput().Write($b,0,$b.Length)\"\r\n\
                     del \"%GS_TMP%\" >nul 2>&1\r\n\
                     exit /b 0\r\n",
                ),
            )
            .unwrap();
        }
        #[cfg(not(any(unix, windows)))]
        panic!("no shim support on this platform");

        let result = load_snapshot_and_git_dir_with_prog(
            &repo,
            shim_dir
                .join(if cfg!(windows) {
                    "git-shim.cmd"
                } else {
                    "git-shim"
                })
                .as_os_str(),
        );
        assert!(result.is_err());
    }
}
