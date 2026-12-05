//! Reporter: renders violations and diagnostics, decides the exit status.
//! Required rules that could not run are failures, never silent passes.
//! Advisory (`required: false`) rules render as warnings and do not fail
//! the run unless `--all` escalates them.

use crate::checks::{CheckDiagnostic, Violation};

pub struct Report {
    pub violations: Vec<Violation>,
    pub diagnostics: Vec<CheckDiagnostic>,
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
        let mut out = String::new();
        for d in &self.diagnostics {
            let tag = if d.required { "error" } else { "warning" };
            out.push_str(&format!("{tag}[{}]: {}\n", d.rule_id, d.message));
        }
        for v in &self.violations {
            let tag = if v.required { "violation" } else { "warning" };
            out.push_str(&format!(
                "{tag}[{}] {}: {}\n  {}\n",
                v.rule_id, v.check, v.path, v.condition
            ));
            if let Some(s) = &v.suggestion {
                out.push_str(&format!("  suggestion: {s}\n"));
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
}
