//! `tree.child-count`: reject exact child counts or counts above a limit.
//!
//! The implied directory tree is rebuilt from the whole index. Only immediate
//! children count. The repository root is opt-in.

use super::names;
use super::{RuleContext, Violation};
use crate::index::{self, IndexEntry, IndexSnapshot};
use crate::rule::model::ChildCountConfig;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

#[derive(Default)]
struct Children {
    files: BTreeSet<String>,
    dirs: BTreeSet<String>,
}

/// Deepest symlink chain followed while resolving a link target. Longer
/// chains are treated as files, matching the pre-resolution behavior.
const MAX_LINK_DEPTH: u32 = 8;

pub fn run(
    config: &ChildCountConfig,
    ctx: &RuleContext,
    snapshot: &IndexSnapshot,
) -> Vec<Violation> {
    let count_files = config.count_files.unwrap_or(true);
    let count_dirs = config.count_directories.unwrap_or(true);
    // A leaf's file/dir classification only moves the count when exactly one
    // bucket is enabled; with both or neither, resolving symlinks is wasted work.
    let classify_links = count_files != count_dirs;

    let mut children: BTreeMap<String, Children> = BTreeMap::new();
    if config.include_root {
        children.entry(String::new()).or_default();
    }
    let mut index_dirs: BTreeSet<String> = BTreeSet::new();
    let mut leaves: BTreeMap<&str, &IndexEntry> = BTreeMap::new();
    let mut pending_links: Vec<(String, String, &IndexEntry)> = Vec::new();
    for entry in &snapshot.entries {
        let segs = names::segments(&entry.path);
        if classify_links {
            leaves.insert(entry.path.as_str(), entry);
            for j in 1..segs.len() {
                index_dirs.insert(segs[..j].join("/"));
            }
        }
        for k in 0..segs.len() {
            let dir = segs[..k].join("/");
            if dir.is_empty() && !config.include_root {
                continue;
            }
            let child = segs[k].to_string();
            let child_is_dir = k < segs.len() - 1;
            if !child_is_dir && classify_links && entry.is_symlink() {
                children.entry(dir.clone()).or_default();
                pending_links.push((dir, child, entry));
                continue;
            }
            // Preserve the existing classification: tracked leaves, including
            // gitlinks, count once as files. Symlinks are reclassified below.
            let slot = children.entry(dir).or_default();
            if child_is_dir {
                slot.dirs.insert(child);
            } else {
                slot.files.insert(child);
            }
        }
    }
    if !pending_links.is_empty() {
        let mut blobs: HashMap<String, Option<String>> = HashMap::new();
        for (dir, child, entry) in pending_links {
            let is_dir = link_resolves_to_dir(entry, snapshot, &index_dirs, &leaves, &mut blobs, 0);
            if let Some(slot) = children.get_mut(&dir) {
                if is_dir {
                    slot.dirs.insert(child);
                } else {
                    slot.files.insert(child);
                }
            }
        }
    }

    let mut out = Vec::new();
    for (dir, ch) in &children {
        let scope_path = if dir.is_empty() { "." } else { dir.as_str() };
        if !ctx.scope.matches(scope_path) {
            continue;
        }
        let count = (if count_files { ch.files.len() } else { 0 })
            + (if count_dirs { ch.dirs.len() } else { 0 });
        let (condition, suggestion) = if let Some(max) = config.max_children {
            if count <= max {
                continue;
            }
            let kind = match (count_files, count_dirs) {
                (true, false) => "files",
                (false, true) => "directories",
                _ => "child entries",
            };
            (
                format!("directory has {count} direct {kind}; maximum is {max}"),
                "group entries by actual responsibility or remove redundant entries",
            )
        } else if config.child_count == Some(count) {
            (
                format!("directory has exactly {count} child entries"),
                "collapse the redundant level or restore sibling structure",
            )
        } else {
            continue;
        };
        let pseudo = format!("{scope_path}/");
        out.push(Violation {
            required: ctx.rule.file.required,
            rule_id: ctx.rule.id.clone(),
            rule_title: ctx.rule.file.title.clone(),
            check: "tree.child-count".to_string(),
            path: pseudo.clone(),
            condition,
            message: ctx.rule.file.message.replace("{path}", &pseudo),
            suggestion: Some(suggestion.to_string()),
            ..Default::default()
        });
    }
    out
}

/// Whether a symlink leaf resolves to a directory. The index records only the
/// link target text, so resolution stays inside the object store and the index
/// itself: the target is normalized against the link's parent, then classified
/// by whether the result is an index directory, an index leaf (re-entering
/// resolution for further symlinks, bounded by `MAX_LINK_DEPTH`), or absent —
/// absent and unresolvable targets count as files, preserving the previous
/// classification for anything the index cannot prove is a directory.
fn link_resolves_to_dir(
    entry: &IndexEntry,
    snapshot: &IndexSnapshot,
    index_dirs: &BTreeSet<String>,
    leaves: &BTreeMap<&str, &IndexEntry>,
    blobs: &mut HashMap<String, Option<String>>,
    depth: u32,
) -> bool {
    if depth >= MAX_LINK_DEPTH {
        return false;
    }
    let target = match blobs.entry(entry.oid.clone()) {
        std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
        std::collections::hash_map::Entry::Vacant(v) => {
            v.insert(read_link_target(snapshot, &entry.oid))
        }
    };
    let Some(target) = target.as_deref() else {
        return false;
    };
    let parent = entry.path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let Some(resolved) = resolve_link_path(parent, target, &snapshot.root) else {
        return false;
    };
    // A link that resolves to the repository root itself names a directory.
    if resolved.is_empty() {
        return true;
    }
    if index_dirs.contains(&resolved) {
        return true;
    }
    match leaves.get(resolved.as_str()) {
        Some(next) if next.is_symlink() => {
            link_resolves_to_dir(next, snapshot, index_dirs, leaves, blobs, depth + 1)
        }
        Some(next) if next.is_gitlink() => true,
        _ => false,
    }
}

/// The symlink target text stored as the entry's blob.
fn read_link_target(snapshot: &IndexSnapshot, oid: &str) -> Option<String> {
    let bytes = index::read_blob(Path::new(&snapshot.root), oid).ok()?;
    String::from_utf8(bytes).ok()
}

/// Normalize a link target against its parent directory into a repo-relative
/// path. Absolute targets resolve only when they land inside the worktree.
/// Returns `None` when the result escapes the repository.
fn resolve_link_path(link_dir: &str, target: &str, root: &str) -> Option<String> {
    let target = target.replace('\\', "/");
    let root = root.replace('\\', "/");
    let root = root.trim_end_matches('/');
    let joined = if target.starts_with('/') || is_drive_absolute(&target) {
        // Absolute targets resolve only inside the worktree. Drive-letter
        // paths compare case-insensitively, matching Windows semantics;
        // POSIX paths keep case-sensitive comparison.
        let prefix = format!("{root}/");
        let insensitive = is_drive_absolute(root);
        let bare_root = target.trim_end_matches('/') == root
            || (insensitive && target.trim_end_matches('/').eq_ignore_ascii_case(root));
        if bare_root {
            return Some(String::new());
        }
        let inside = target.len() > prefix.len()
            && if insensitive {
                target[..prefix.len()].eq_ignore_ascii_case(&prefix)
            } else {
                target.starts_with(&prefix)
            };
        if !inside {
            return None;
        }
        target[prefix.len()..].to_string()
    } else if link_dir.is_empty() {
        target.to_string()
    } else {
        format!("{link_dir}/{target}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for component in joined.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            name => parts.push(name),
        }
    }
    Some(parts.join("/"))
}

/// Whether `path` is a Windows drive-absolute path such as `C:/repo` or
/// `D:\repo`. POSIX-absolute paths are handled separately by the caller.
fn is_drive_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}
