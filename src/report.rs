//! Reporter: renders violations and diagnostics, decides the exit status.
//! Required rules that could not run are failures, never silent passes.
//! Advisory (`required: false`) rules render as warnings and do not fail
//! the run unless `--all` escalates them.
//!
//! Structured output contract (`guard-rules.md`): every violation carries
//! `rule_id`, `severity`, `file`, `line`, `message`, and `remediation_ref`.
//! The text report keeps the human-readable line format; `--format json`
//! emits the same findings as a minimal machine-readable JSON document.

use crate::checks::{CheckDiagnostic, Violation};
use serde_json::json;

pub struct Report {
    pub violations: Vec<Violation>,
    pub diagnostics: Vec<CheckDiagnostic>,
    pub format: Format,
}

/// Output format for `guard check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    #[default]
    Text,
    Json,
}

/// Severity of one finding: required rules are `error`, advisory rules are
/// `warning` (and do not fail the run without `--all`).
pub fn severity(required: bool) -> &'static str {
    if required { "error" } else { "warning" }
}

impl Report {
    /// Exit code: 0 clean or warnings only, 1 required violations or failed
    /// required checks, 2 usage error.
    pub fn exit_code(&self) -> u8 {
        let blocking = self.violations.iter().any(|v| v.required)
            || self.diagnostics.iter().any(|d| d.required);
        if blocking { 1 } else { 0 }
    }

    /// `check --all`: treat advisory findings as failures.
    pub fn escalate_all(&mut self) {
        for v in &mut self.violations {
            v.required = true;
        }
        for d in &mut self.diagnostics {
            d.required = true;
        }
    }

    pub fn render(&self) -> String {
        match self.format {
            Format::Json => self.render_json(),
            Format::Text => self.render_text(),
        }
    }

    fn render_text(&self) -> String {
        let mut out = String::new();
        for d in &self.diagnostics {
            let tag = if d.required { "error" } else { "warning" };
            out.push_str(&format!("{tag}[{}]: {}\n", d.rule_id, d.message));
        }
        for v in &self.violations {
            let tag = if v.required { "violation" } else { "warning" };
            let location = match v.line {
                Some(line) => format!("{}:{line}", v.path),
                None => v.path.clone(),
            };
            out.push_str(&format!(
                "{tag}[{}] {}: {}\n  {}\n",
                v.rule_id, v.check, location, v.condition
            ));
            if let Some(s) = &v.suggestion {
                out.push_str(&format!("  suggestion: {s}\n"));
            }
            if let Some(r) = &v.remediation_ref {
                out.push_str(&format!("  remediation: {r}\n"));
            }
        }
        let warnings = self.violations.iter().filter(|v| !v.required).count()
            + self.diagnostics.iter().filter(|d| !d.required).count();
        if self.violations.is_empty() && self.diagnostics.is_empty() {
            out.push_str("guard: no violations\n");
        } else {
            out.push_str(&format!(
                "guard: {} violation(s), {} diagnostic(s)",
                self.violations.len(),
                self.diagnostics.len()
            ));
            if warnings > 0 {
                out.push_str(&format!(", {warnings} warning(s)"));
            }
            out.push('\n');
        }
        out
    }

    /// Minimal machine-readable report: each finding carries the structured
    /// contract fields (`rule_id`, `severity`, `file`, `line`, `message`,
    /// `remediation_ref`). Diagnostics add their failure message with the
    /// same shape.
    fn render_json(&self) -> String {
        let violations: Vec<serde_json::Value> = self
            .violations
            .iter()
            .map(|v| {
                json!({
                    "rule_id": v.rule_id,
                    "severity": severity(v.required),
                    "file": v.path,
                    "line": v.line,
                    "message": if v.condition.is_empty() {
                        v.message.clone()
                    } else {
                        v.condition.clone()
                    },
                    "remediation_ref": v.remediation_ref,
                })
            })
            .collect();
        let diagnostics: Vec<serde_json::Value> = self
            .diagnostics
            .iter()
            .map(|d| {
                json!({
                    "rule_id": d.rule_id,
                    "severity": severity(d.required),
                    "file": serde_json::Value::Null,
                    "line": serde_json::Value::Null,
                    "message": d.message,
                    "remediation_ref": serde_json::Value::Null,
                })
            })
            .collect();
        let blocking = self.exit_code() != 0;
        json!({
            "violations": violations,
            "diagnostics": diagnostics,
            "ok": !blocking,
        })
        .to_string()
            + "\n"
    }
}
