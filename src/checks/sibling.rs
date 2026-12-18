//! `path.sibling`: reject siblings that collide after alias normalization.

use super::names;
use super::{RuleContext, Violation, group_by_parent};
use crate::index::IndexSnapshot;
use crate::rule::model::SiblingConfig;
use std::collections::{BTreeMap, BTreeSet};

pub fn run(config: &SiblingConfig, ctx: &RuleContext, snapshot: &IndexSnapshot) -> Vec<Violation> {
    let aliases: BTreeMap<String, String> = config
        .aliases
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k.to_lowercase(), v))
        .collect();

    let scoped: Vec<&str> = snapshot
        .entries
        .iter()
        .map(|e| e.path.as_str())
        .filter(|p| ctx.scope.matches(p))
        .collect();
    let by_parent = group_by_parent(scoped.iter().copied());
    // Exceptions suppress violations on their own paths only; they must not
    // remove a directory from collision comparison, or non-excepted
    // siblings would silently lose their violations. Generated violations
    // on excepted paths are filtered by the caller's `is_excepted` retain.
    let mut dirs = BTreeSet::new();
    for entry in &snapshot.entries {
        let mut parent = names::parent(&entry.path);
        while !parent.is_empty() {
            if ctx.scope.matches(parent) {
                dirs.insert(parent);
            }
            parent = names::parent(parent);
        }
    }
    let directory_groups = group_by_parent(dirs.iter().copied());

    let mut out = Vec::new();
    for (groups, is_directory) in [(by_parent, false), (directory_groups, true)] {
        for paths in groups.into_values() {
            check_group(&paths, &aliases, ctx, is_directory, &mut out);
            if is_directory && config.numbered_directories {
                check_numbered(&paths, &aliases, ctx, &mut out);
            }
        }
    }
    out
}

fn check_group(
    paths: &[String],
    aliases: &BTreeMap<String, String>,
    ctx: &RuleContext,
    is_directory: bool,
    out: &mut Vec<Violation>,
) {
    if paths.len() < 2 {
        return;
    }
    // signature -> member paths
    let mut groups: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
    for p in paths {
        let sig = signature(names::basename(p), aliases);
        groups.entry(sig).or_default().push(p.clone());
    }
    for (_sig, members) in groups {
        if members.len() < 2 {
            continue;
        }
        for member in &members {
            let others = members
                .iter()
                .filter(|m| *m != member)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let path = if is_directory {
                format!("{member}/")
            } else {
                member.clone()
            };
            out.push(Violation {
                required: ctx.rule.file.required,
                rule_id: ctx.rule.id.clone(),
                rule_title: ctx.rule.file.title.clone(),
                check: "path.sibling".to_string(),
                path: path.clone(),
                condition: format!(
                    "name collides after alias normalization with sibling(s): {others}"
                ),
                message: ctx.rule.file.message.replace("{path}", &path),
                suggestion: Some(
                    "keep a single canonical name and remove or rename the alias variant"
                        .to_string(),
                ),
                ..Default::default()
            });
        }
    }
}

fn check_numbered(
    paths: &[String],
    aliases: &BTreeMap<String, String>,
    ctx: &RuleContext,
    out: &mut Vec<Violation>,
) {
    let bases: BTreeMap<Vec<String>, &str> = paths
        .iter()
        .filter(|p| {
            !names::basename(p)
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_digit)
        })
        .map(|p| (signature(names::basename(p), aliases), p.as_str()))
        .collect();
    for member in paths {
        let name = names::basename(member);
        let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
        if stem == name || stem.is_empty() {
            continue;
        }
        let stem = stem.trim_end_matches(['-', '_']);
        if let Some(base) = bases.get(&signature(stem, aliases)) {
            let path = format!("{member}/");
            out.push(Violation {
                required: ctx.rule.file.required,
                rule_id: ctx.rule.id.clone(),
                rule_title: ctx.rule.file.title.clone(),
                check: "path.sibling".to_string(),
                path: path.clone(),
                condition: format!("numbered directory repeats sibling {base}/"),
                message: ctx.rule.file.message.replace("{path}", &path),
                suggestion: Some(
                    "merge into the existing sibling or name the actual distinction".into(),
                ),
                ..Default::default()
            });
        }
    }
}

/// Token signature of a basename after alias normalization and lowercasing.
fn signature(basename: &str, aliases: &BTreeMap<String, String>) -> Vec<String> {
    names::tokenize(basename)
        .into_iter()
        .map(|t| aliases.get(&t).cloned().unwrap_or(t))
        .collect()
}
