//! Repository-content AG-* checkers: Python policy, media assets,
//! temporary artifacts, secrets, skill locks, and the source-of-truth
//! contract.
//!
//! Shared AG types (`AgRuleId`, `AgViolation`, `AuditOutcome`,
//! `read_index_text`) are re-exported from [`crate::checks::ag`] so the
//! check modules can keep their `super::` imports unchanged. The flat
//! `crate::checks::ag::<module>` paths stay valid via the `pub use`
//! re-exports in `ag/mod.rs`.

pub mod gate_surface;
pub mod media;
pub mod portability;
pub mod python;
pub mod scratch;
pub mod secrets;
pub mod skill_lock;
pub mod sot;
pub mod worktree_hygiene;

pub(crate) use super::{AgRuleId, AgViolation, AuditOutcome, read_index_text, resolve_base};
