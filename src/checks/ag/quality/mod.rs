//! Test-quality AG-* checkers: false-green syntax rejection (AG-GATE-003)
//! and integration/E2E test-quality hints (AG-TEST-001).
//!
//! Shared AG types (`AgRuleId`, `AgViolation`, `read_index_text`) are
//! re-exported from [`crate::checks::ag`] so the check modules can keep
//! their `super::` imports unchanged. The flat
//! `crate::checks::ag::<module>` paths stay valid via the `pub use`
//! re-exports in `ag/mod.rs`.

pub mod gate_false_green;
pub mod test_smells;

pub(crate) use super::{AgRuleId, AgViolation, read_index_text};
