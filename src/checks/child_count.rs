//! `tree.child-count`: reject directories with a configured child count.
//!
//! The implied directory tree is rebuilt from the whole index on every run, so
//! deletions that reduce a directory to a single child are detected even though
//! the directory itself has no index entry. The repository root is never
//! evaluated.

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

    // parent dir path -> immediate child names, split by kind.
    let mut children: BTreeMap<String, Children> = BTreeMap::new();
    for entry in &snapshot.entries {
        let segs = names::segments(&entry.path);
        for k in 0..segs.len() {
            let dir = segs[..k].join("/");
            if dir.is_empty() {
                continue; // repository root is never evaluated
            }
            let child = segs[k].to_string();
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
        if !ctx.scope.matches(dir) {
            continue;
        }
        let count = (if count_files { ch.files.len() } else { 0 })
            + (if count_dirs { ch.dirs.len() } else { 0 });
        if count == config.child_count {
            let pseudo = format!("{dir}/");
            out.push(Violation {
                required: ctx.rule.file.required,
                rule_id: ctx.rule.id.clone(),
                rule_title: ctx.rule.file.title.clone(),
                check: "tree.child-count".to_string(),
                path: pseudo.clone(),
                condition: format!("directory has exactly {} child entries", config.child_count),
                message: ctx.rule.file.message.replace("{path}", &pseudo),
                suggestion: Some(
                    "collapse the redundant level or restore sibling structure".to_string(),
                ),
            });
        }
    }
    out
}
