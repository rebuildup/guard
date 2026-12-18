//! Test-quality AG-* checkers: false-green syntax rejection (AG-GATE-003),
//! integration/E2E test-quality hints (AG-TEST-001), dependency pinning and
//! workflow permission hints (AG-DEP-001), and high-risk security pattern
//! hints (AG-SEC-003).
//!
//! Shared AG types (`AgRuleId`, `AgViolation`, `read_index_text`) are
//! re-exported from [`crate::checks::ag`] so the check modules can keep
//! their `super::` imports unchanged. The flat
//! `crate::checks::ag::<module>` paths stay valid via the `pub use`
//! re-exports in `ag/mod.rs`.

pub mod dep_pinning;
pub mod gate_false_green;
pub mod sec_hints;
pub mod test_smells;

pub(crate) use super::{AgRuleId, AgViolation, read_index_text};
