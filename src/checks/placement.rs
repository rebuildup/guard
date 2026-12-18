//! `path.placement`: require prefixes or forbid tracking for path patterns.
//! Globs are validated at load time; compilation here cannot fail.

use super::{RuleContext, Violation};
use crate::index::IndexSnapshot;
use crate::rule::model::PlacementConfig;
use globset::GlobSetBuilder;

struct CompiledRule {
    globs: globset::GlobSet,
    require_prefix: Option<String>,
    forbid_tracked: bool,
}

pub fn run(
    config: &PlacementConfig,
    ctx: &RuleContext,
    snapshot: &IndexSnapshot,
) -> Vec<Violation> {
    let compiled = compile_rules(config);
    let mut out = Vec::new();
    for entry in &snapshot.entries {
        let path = entry.path.as_str();
        if !ctx.scope.matches(path) {
            continue;
        }
        for rule in &compiled {
            if !rule.globs.is_match(path) {
                continue;
            }
            if rule.forbid_tracked {
                out.push(violation(
                    ctx,
                    path,
                    "path must not be tracked in the Git index",
                ));
            } else if let Some(prefix) = &rule.require_prefix {
                let prefix = prefix.trim_end_matches('/');
                let ok = path == prefix || path.starts_with(&format!("{prefix}/"));
                if !ok {
                    out.push(violation(
                        ctx,
                        path,
                        &format!("path must live under `{prefix}/`"),
                    ));
                }
            }
        }
    }
    out
}

fn compile_rules(config: &PlacementConfig) -> Vec<CompiledRule> {
    config
        .rules
        .iter()
        .map(|r| {
            let mut b = GlobSetBuilder::new();
            for p in &r.paths {
                // Loader guarantees every pattern compiles.
                b.add(
                    globset::GlobBuilder::new(p)
                        .literal_separator(true)
                        .build()
                        .expect("placement glob validated at load"),
                );
            }
            CompiledRule {
                globs: b.build().expect("placement glob set validated at load"),
                require_prefix: r.require_prefix.clone(),
                forbid_tracked: r.forbid_tracked.unwrap_or(false),
            }
        })
        .collect()
}

fn violation(ctx: &RuleContext, path: &str, condition: &str) -> Violation {
    Violation {
        required: ctx.rule.file.required,
        rule_id: ctx.rule.id.clone(),
        rule_title: ctx.rule.file.title.clone(),
        check: "path.placement".to_string(),
        path: path.to_string(),
        condition: condition.to_string(),
        message: ctx.rule.file.message.replace("{path}", path),
        suggestion: Some("move the entry to the required location or untrack it".to_string()),
        ..Default::default()
    }
}
