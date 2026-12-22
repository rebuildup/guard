//! Documentation-placement AG-* checkers: canonical artifact placement
//! (`doc_placement`, AG-DOC-002) and always-on context-budget hints
//! (`doc_budget`, AG-DOC-001).
//!
//! Norms: `aude-skills/skills/onboarding/SKILL.md` §2–3 (mandatory artifact
//! placement, README minimum) and
//! `aude-skills/skills/policy-evaluation/SKILL.md` §8 (context budget,
//! ADR-0011 §6). Shared AG types are re-exported from [`crate::checks::ag`]
//! so the check modules keep their `super::` imports unchanged.

pub mod doc_budget;
pub mod doc_placement;

pub(crate) use super::{AgRuleId, AgViolation, read_index_blob, read_index_text};
