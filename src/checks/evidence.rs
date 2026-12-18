//! `tree.evidence`: require machine-readable evidence for scoped paths.
//!
//! v1 supports glob evidence only: every scoped path must have a sibling entry
//! in the same directory whose name matches the evidence glob. Frontmatter-key
//! evidence forms are rejected at load time as unsupported.

use super::names;
use super::{RuleContext, Violation, group_by_parent};
use crate::index::IndexSnapshot;
use crate::rule::model::EvidenceConfig;
use std::collections::HashMap;

pub fn run(config: &EvidenceConfig, ctx: &RuleContext, snapshot: &IndexSnapshot) -> Vec<Violation> {
    // Loader guarantees the glob compiles; `*` must not cross `/`.
    let evidence_glob = globset::GlobBuilder::new(&config.evidence)
        .literal_separator(true)
        .build()
        .expect("evidence glob validated at load");
    let matcher = evidence_glob.compile_matcher();
    let has_slash = config.evidence.contains('/');

    let scoped: Vec<&str> = snapshot
        .entries
        .iter()
        .map(|e| e.path.as_str())
        .filter(|p| ctx.scope.matches(p))
        .collect();
    let all_paths: Vec<&str> = snapshot.entries.iter().map(|e| e.path.as_str()).collect();
    let by_parent = group_by_parent(all_paths.iter().copied());

    // The evidence lookup depends only on the parent directory, so memoize
    // it: a directory with many scoped paths otherwise rescans the same
    // sibling list once per path.
    let mut found_by_dir: HashMap<String, bool> = HashMap::new();
    let mut out = Vec::new();
    for path in scoped {
        let dir = names::parent(path).to_string();
        let found = *found_by_dir.entry(dir.clone()).or_insert_with(|| {
            by_parent
                .get(&dir)
                .map(|members| {
                    members.iter().any(|m| {
                        if has_slash {
                            matcher.is_match(m)
                        } else {
                            matcher.is_match(names::basename(m))
                        }
                    })
                })
                .unwrap_or(false)
        });
        if !found {
            out.push(Violation {
                required: ctx.rule.file.required,
                rule_id: ctx.rule.id.clone(),
                rule_title: ctx.rule.file.title.clone(),
                check: "tree.evidence".to_string(),
                path: path.to_string(),
                condition: format!(
                    "no sibling evidence matching `{}` in `{}`",
                    config.evidence,
                    if dir.is_empty() { "." } else { &dir }
                ),
                message: ctx.rule.file.message.replace("{path}", path),
                suggestion: Some(format!(
                    "add a `{}` evidence file next to the artifact or remove the artifact",
                    config.evidence
                )),
                ..Default::default()
            });
        }
    }
    out
}
