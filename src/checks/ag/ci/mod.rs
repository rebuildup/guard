//! CI-facing AG-* checkers: workflow routing, lane declarations, and gate
//! honesty on the `base..HEAD` diff.
//!
//! Shared AG types (`AgRuleId`, `AgViolation`, `AuditOutcome`,
//! `read_index_text`) are re-exported from [`crate::checks::ag`] so the
//! check modules can keep their `super::` imports unchanged. The flat
//! `crate::checks::ag::<module>` paths stay valid via the `pub use`
//! re-exports in `ag/mod.rs`.

pub mod gate_diff;
pub(crate) mod native;
pub mod profile;
pub mod workflow;
pub mod workflow_honesty;

pub(crate) use super::{AgRuleId, AgViolation, AuditOutcome, read_index_text, resolve_base};
