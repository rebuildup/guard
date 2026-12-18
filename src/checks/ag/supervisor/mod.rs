//! Harness-boundary AG-* checkers: Claude Code Stop-hook / Supervisor
//! settings integrity (AG-HARNESS-001) and unbounded-wait / foreground GUI
//! takeover execution hints (AG-EXEC-001).
//!
//! Shared AG types (`AgRuleId`, `AgViolation`, `AuditOutcome`,
//! `read_index_text`) are re-exported from [`crate::checks::ag`] so the
//! check modules can keep their `super::` imports unchanged. The flat
//! `crate::checks::ag::<module>` paths stay valid via the `pub use`
//! re-exports in `ag/mod.rs`.

pub mod exec_hints;
pub mod harness;

pub(crate) use super::{AgRuleId, AgViolation, AuditOutcome, read_index_text};
