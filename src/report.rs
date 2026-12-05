//! Reporter: renders violations and diagnostics, decides the exit status.
//! Required rules that could not run are failures, never silent passes.

use crate::checks::{CheckDiagnostic, Violation};

pub struct Report {
    pub violations: Vec<Violation>,
    pub diagnostics: Vec<CheckDiagnostic>,
}

impl Report {
    /// Exit code: 0 clean, 1 violations or failed required checks, 2 usage error.
    pub fn exit_code(&self) -> u8 {
        if self.violations.is_empty() && self.diagnostics.is_empty() {
            0
        } else {
            1
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for d in &self.diagnostics {
            out.push_str(&format!("error[{}]: {}\n", d.rule_id, d.message));
        }
        for v in &self.violations {
            out.push_str(&format!(
                "violation[{}] {}: {}\n  {}\n",
                v.rule_id, v.check, v.path, v.condition
            ));
            if let Some(s) = &v.suggestion {
                out.push_str(&format!("  suggestion: {s}\n"));
            }
        }
        if self.violations.is_empty() && self.diagnostics.is_empty() {
            out.push_str("guard: no violations\n");
        } else {
            out.push_str(&format!(
                "guard: {} violation(s), {} diagnostic(s)\n",
                self.violations.len(),
                self.diagnostics.len()
            ));
        }
        out
    }
}
