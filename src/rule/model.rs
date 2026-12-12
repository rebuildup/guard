//! Raw serde model for rule files (schema_version 1).
//!
//! Mirrors `schema/rule-file.schema.json`. Every struct denies unknown fields so
//! that typos and unsupported operators are load failures, not silent ignores.

use serde::Deserialize;
use std::collections::BTreeMap;

pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    pub schema_version: u32,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub rationale: Option<String>,
    pub scope: Scope,
    pub checks: Vec<Check>,
    #[serde(default)]
    pub exceptions: Vec<Exception>,
    pub examples: Examples,
    pub message: String,
    #[serde(default = "default_required")]
    pub required: bool,
    #[serde(default)]
    pub limitations: Vec<String>,
}

fn default_required() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub path: String,
    pub reason: String,
    #[serde(default)]
    pub contract: Option<String>,
    #[serde(default)]
    pub attestation: Option<Attestation>,
}

/// Optional provenance binding for an exception. When present, the exemption
/// only suppresses violations on files that are registered in the matched
/// manifest files with a matching content hash; unregistered, modified, or
/// unverifiable files keep their violations (fail closed).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    /// Attestation scheme. Only `sha256-manifest` is defined.
    pub kind: String,
    /// Glob matching manifest files in the index.
    pub manifest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Examples {
    #[serde(default)]
    pub valid: Vec<ExampleItem>,
    #[serde(default)]
    pub invalid: Vec<ExampleItem>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ExampleItem {
    Path(String),
    Detailed {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        content: Option<String>,
        #[serde(default)]
        note: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "engine", rename_all = "lowercase")]
pub enum Check {
    Builtin {
        checker: CheckerId,
        granularity: Granularity,
        config: serde_json::Value,
        #[serde(default)]
        requires: Vec<String>,
    },
    External {
        adapter: AdapterId,
        #[serde(default)]
        adapter_version: Option<String>,
        granularity: Granularity,
        config: serde_json::Value,
        #[serde(default)]
        requires: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Granularity {
    FileLocal,
    DirectoryLocal,
    ProjectGlobal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckerId {
    #[serde(rename = "path.token")]
    PathToken,
    #[serde(rename = "path.pattern")]
    PathPattern,
    #[serde(rename = "path.hierarchy")]
    PathHierarchy,
    #[serde(rename = "path.sibling")]
    PathSibling,
    #[serde(rename = "path.placement")]
    PathPlacement,
    #[serde(rename = "tree.child-count")]
    TreeChildCount,
    #[serde(rename = "tree.evidence")]
    TreeEvidence,
}

impl CheckerId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PathToken => "path.token",
            Self::PathPattern => "path.pattern",
            Self::PathHierarchy => "path.hierarchy",
            Self::PathSibling => "path.sibling",
            Self::PathPlacement => "path.placement",
            Self::TreeChildCount => "tree.child-count",
            Self::TreeEvidence => "tree.evidence",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdapterId {
    Oxlint,
    Biome,
    Knip,
    #[serde(rename = "ast-grep")]
    AstGrep,
    Clippy,
    Command,
}

impl AdapterId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oxlint => "oxlint",
            Self::Biome => "biome",
            Self::Knip => "knip",
            Self::AstGrep => "ast-grep",
            Self::Clippy => "clippy",
            Self::Command => "command",
        }
    }
}

// ---- typed builtin configs (validated in loader) ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenConfig {
    pub map: BTreeMap<String, String>,
    #[serde(rename = "match", default)]
    pub match_scope: Option<MatchScope>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MatchScope {
    Basename,
    AnySegment,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternConfig {
    pub pattern: String,
    #[serde(default)]
    pub target: Option<MatchTarget>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MatchTarget {
    Basename,
    Path,
    AnySegment,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HierarchyConfig {
    pub relation: HierarchyRelation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HierarchyRelation {
    ParentChildSharedToken,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiblingConfig {
    #[serde(default)]
    pub aliases: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub numbered_directories: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementConfig {
    pub rules: Vec<PlacementRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementRule {
    pub paths: Vec<String>,
    #[serde(default)]
    pub require_prefix: Option<String>,
    #[serde(default)]
    pub forbid_tracked: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChildCountConfig {
    #[serde(default)]
    pub child_count: Option<usize>,
    #[serde(default)]
    pub max_children: Option<usize>,
    #[serde(default)]
    pub count_files: Option<bool>,
    #[serde(default)]
    pub count_directories: Option<bool>,
    #[serde(default)]
    pub include_root: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceConfig {
    pub evidence: String,
}
