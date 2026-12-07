//! `tree.child-count`: reject exact child counts or counts above a limit.
//!
//! The implied directory tree is rebuilt from the whole index. Only immediate
//! children count. The repository root is opt-in.

use super::names;
use super::{RuleContext, Violation};
use crate::index::IndexSnapshot;
use crate::rule::model::ChildCountConfig;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Children {
    files: BTreeSet<String>,
    dirs: BTreeSet<String>,
}

pub fn run(
    config: &ChildCountConfig,
    ctx: &RuleContext,
    snapshot: &IndexSnapshot,
) -> Vec<Violation> {
    let count_files = config.count_files.unwrap_or(true);
    let count_dirs = config.count_directories.unwrap_or(true);

    let mut children: BTreeMap<String, Children> = BTreeMap::new();
    if config.include_root {
        children.entry(String::new()).or_default();
    }
    for entry in &snapshot.entries {
        let segs = names::segments(&entry.path);
        for k in 0..segs.len() {
            let dir = segs[..k].join("/");
            if dir.is_empty() && !config.include_root {
                continue;
            }
            let child = segs[k].to_string();
            // Preserve the existing classification: tracked leaves, including
            // symlinks and gitlinks, count once as files.
            let child_is_dir = k < segs.len() - 1;
            let slot = children.entry(dir).or_default();
            if child_is_dir {
                slot.dirs.insert(child);
            } else {
                slot.files.insert(child);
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
        });
    }
    out
}
