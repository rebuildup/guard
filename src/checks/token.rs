//! `path.token`: deny registered tokens in path names.

use super::names;
use super::{RuleContext, Violation};
use crate::index::IndexSnapshot;
use crate::rule::model::{MatchScope, TokenConfig};
use std::collections::BTreeMap;

pub fn run(config: &TokenConfig, ctx: &RuleContext, snapshot: &IndexSnapshot) -> Vec<Violation> {
    // Normalize the dictionary once: lowercase keys, keep the canonical hint.
    let map: BTreeMap<String, String> = config
        .map
        .iter()
        .map(|(k, v)| (k.to_lowercase(), v.clone()))
        .collect();
    let scope = config.match_scope.unwrap_or(MatchScope::AnySegment);

    let mut out = Vec::new();
    for entry in &snapshot.entries {
        let path = entry.path.as_str();
        if !ctx.scope.matches(path) {
            continue;
        }
        let segs = names::segments(path);
        let check_segs: &[&str] = match scope {
            MatchScope::Basename => &segs[segs.len() - 1..],
            MatchScope::AnySegment => &segs[..],
        };
        for seg in check_segs {
            for token in names::tokenize(seg) {
                if let Some(canonical) = map.get(&token) {
                    out.push(Violation {
                required: ctx.rule.file.required,
                        rule_id: ctx.rule.id.clone(),
                        rule_title: ctx.rule.file.title.clone(),
                        check: "path.token".to_string(),
                        path: path.to_string(),
                        condition: format!(
                            "token `{token}` in segment `{seg}` is denied; canonical form is `{canonical}`"
                        ),
                        message: ctx.rule.file.message.replace("{path}", path),
                        suggestion: Some(format!("use `{canonical}` instead of `{token}`")),
                ..Default::default()
                    });
                    break; // one violation per segment is enough
                }
            }
        }
    }
    out
}
