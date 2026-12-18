//! `path.hierarchy`: reject parent/child names that share a token.

use super::names;
use super::{RuleContext, Violation};
use crate::index::IndexSnapshot;
use crate::rule::model::HierarchyConfig;
use std::collections::BTreeSet;

pub fn run(
    config: &HierarchyConfig,
    ctx: &RuleContext,
    snapshot: &IndexSnapshot,
) -> Vec<Violation> {
    let _ = config; // only one relation exists in v1
    let mut out = Vec::new();
    for entry in &snapshot.entries {
        let path = entry.path.as_str();
        if !ctx.scope.matches(path) {
            continue;
        }
        let segs = names::segments(path);
        if segs.len() < 2 {
            continue;
        }
        for i in 1..segs.len() {
            let parent = segs[i - 1];
            let child = segs[i];
            // The leaf file name is compared without its extension.
            let child_name = if i == segs.len() - 1 {
                names::stem(child)
            } else {
                child
            };
            let parent_tokens: BTreeSet<String> = names::tokenize(parent).into_iter().collect();
            let shared: Vec<String> = names::tokenize(child_name)
                .into_iter()
                .filter(|t| parent_tokens.contains(t))
                .collect();
            if !shared.is_empty() {
                out.push(Violation {
                    required: ctx.rule.file.required,
                    rule_id: ctx.rule.id.clone(),
                    rule_title: ctx.rule.file.title.clone(),
                    check: "path.hierarchy".to_string(),
                    path: path.to_string(),
                    condition: format!(
                        "`{child_name}` repeats token(s) {} already carried by parent `{parent}`",
                        shared
                            .iter()
                            .map(|t| format!("`{t}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    message: ctx.rule.file.message.replace("{path}", path),
                    suggestion: Some(format!(
                        "rename `{child_name}` so it does not repeat the `{parent}` token"
                    )),
                    ..Default::default()
                });
            }
        }
    }
    out
}
