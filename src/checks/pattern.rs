//! `path.pattern`: explicit regex over basename, full path, or any segment.
//! The pattern is validated at load time; an invalid regex is a load failure.

use super::names;
use super::{RuleContext, Violation};
use crate::index::IndexSnapshot;
use crate::rule::model::{MatchTarget, PatternConfig};

pub fn run(config: &PatternConfig, ctx: &RuleContext, snapshot: &IndexSnapshot) -> Vec<Violation> {
    // Loader guarantees the pattern compiles.
    let re = regex::Regex::new(&config.pattern).expect("pattern validated at load");
    let target = config.target.unwrap_or(MatchTarget::Basename);

    let mut out = Vec::new();
    for entry in &snapshot.entries {
        let path = entry.path.as_str();
        if !ctx.scope.matches(path) {
            continue;
        }
        let hit = match target {
            MatchTarget::Basename => re.is_match(names::basename(path)),
            MatchTarget::Path => re.is_match(path),
            MatchTarget::AnySegment => names::segments(path).iter().any(|s| re.is_match(s)),
        };
        if hit {
            out.push(Violation {
                required: ctx.rule.file.required,
                rule_id: ctx.rule.id.clone(),
                rule_title: ctx.rule.file.title.clone(),
                check: "path.pattern".to_string(),
                path: path.to_string(),
                condition: format!("path matches forbidden pattern `{}`", config.pattern),
                message: ctx.rule.file.message.replace("{path}", path),
                suggestion: None,
                ..Default::default()
            });
        }
    }
    out
}
