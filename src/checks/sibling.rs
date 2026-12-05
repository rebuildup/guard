//! `path.sibling`: reject siblings that collide after alias normalization.

use super::names;
use super::{RuleContext, Violation, group_by_parent};
use crate::index::IndexSnapshot;
use crate::rule::model::SiblingConfig;
use std::collections::BTreeMap;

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

    let mut out = Vec::new();
    for (_dir, paths) in by_parent {
        if paths.len() < 2 {
            continue;
        }
        // signature -> member paths
        let mut groups: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
        for p in paths {
            let sig = signature(names::basename(&p), &aliases);
            groups.entry(sig).or_default().push(p);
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
                out.push(Violation {
                    required: ctx.rule.file.required,
                    rule_id: ctx.rule.id.clone(),
                    rule_title: ctx.rule.file.title.clone(),
                    check: "path.sibling".to_string(),
                    path: member.clone(),
                    condition: format!(
                        "name collides after alias normalization with sibling(s): {others}"
                    ),
                    message: ctx.rule.file.message.replace("{path}", member),
                    suggestion: Some(
                        "keep a single canonical name and remove or rename the alias variant"
                            .to_string(),
                    ),
                });
            }
        }
    }
    out
}

/// Token signature of a basename after alias normalization and lowercasing.
fn signature(basename: &str, aliases: &BTreeMap<String, String>) -> Vec<String> {
    names::tokenize(basename)
        .into_iter()
        .map(|t| aliases.get(&t).cloned().unwrap_or(t))
        .collect()
}
