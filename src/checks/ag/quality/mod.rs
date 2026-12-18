//! Quality-hint AG-* checkers: dependency/supply-chain pinning hints and
//! pre-commit security pattern hints (`guard-rules.md` §10).
//!
//! Shared AG types (`AgRuleId`, `AgViolation`, `read_index_text`) are
//! re-exported from [`crate::checks::ag`] so the check modules can keep
//! their `super::` imports unchanged. The flat
//! `crate::checks::ag::<module>` paths stay valid via the `pub use`
//! re-exports in `ag/mod.rs`.

pub mod dep_pinning;
pub mod sec_hints;

pub(crate) use super::{AgRuleId, AgViolation, read_index_text};
