//! Rule catalog loader: discovery, parsing, schema validation, and identity.
//!
//! Implements the contract in `docs/rule-file-contract.md`: recursive `*.json`
//! discovery under each rule root, stable IDs from relative paths, additive
//! sources, duplicate-ID rejection, content hashing on every load, and fail-closed
//! diagnostics for any unreadable or invalid rule file.

use crate::commands::CommandRegistry;
use crate::rule::model::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// A validated builtin check with typed parameters.
#[derive(Debug)]
pub enum ResolvedCheck {
    Builtin {
        checker: CheckerId,
        granularity: Granularity,
        params: BuiltinParams,
        requires: Vec<String>,
    },
    External {
        adapter: AdapterId,
        adapter_version: Option<String>,
        granularity: Granularity,
        config: Value,
        requires: Vec<String>,
    },
}

impl ResolvedCheck {
    /// Index-path globs that must match at least one entry for this check to
    /// apply. Empty means unconditionally applicable.
    pub fn requires(&self) -> &[String] {
        match self {
            ResolvedCheck::Builtin { requires, .. } | ResolvedCheck::External { requires, .. } => {
                requires
            }
        }
    }
}

/// Compile `requires` globs into a single matcher. An empty list produces an
/// empty matcher that matches nothing; callers treat empty `requires` as
/// unconditionally applicable before consulting this.
pub fn requires_matcher(requires: &[String]) -> Result<globset::GlobSet, String> {
    let mut builder = globset::GlobSetBuilder::new();
    for pattern in requires {
        let glob = globset::GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .map_err(|e| format!("invalid requires glob `{pattern}`: {e}"))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|e| format!("invalid requires glob set: {e}"))
}

/// Does `requires` match at least one of `paths`? Empty `requires` always
/// applies. An invalid glob is an error so callers fail closed.
pub fn requires_applies(
    requires: &[String],
    paths: impl Iterator<Item = impl AsRef<str>>,
) -> Result<bool, String> {
    if requires.is_empty() {
        return Ok(true);
    }
    let set = requires_matcher(requires)?;
    Ok(paths.into_iter().any(|p| set.is_match(p.as_ref())))
}

#[derive(Debug)]
pub enum BuiltinParams {
    Token(TokenConfig),
    Pattern(PatternConfig),
    Hierarchy(HierarchyConfig),
    Sibling(SiblingConfig),
    Placement(PlacementConfig),
    ChildCount(ChildCountConfig),
    Evidence(EvidenceConfig),
}

/// A rule file that passed schema validation and reference checks.
#[derive(Debug)]
pub struct LoadedRule {
    /// Stable ID: relative path under its rule root, minus `.json`.
    pub id: String,
    /// Rule root this file was discovered under.
    pub root: PathBuf,
    /// SHA-256 of the raw file bytes, computed at load time.
    pub content_hash: String,
    pub file: RuleFile,
    pub checks: Vec<ResolvedCheck>,
}

impl LoadedRule {
    pub fn granularity(&self) -> Granularity {
        // The effective granularity of a rule is the widest of its checks.
        self.checks
            .iter()
            .map(|c| match c {
                ResolvedCheck::Builtin { granularity, .. }
                | ResolvedCheck::External { granularity, .. } => *granularity,
            })
            .max()
            .unwrap_or(Granularity::ProjectGlobal)
    }
}

/// The loaded rule catalog across all configured roots.
#[derive(Debug, Default)]
pub struct Catalog {
    pub rules: Vec<LoadedRule>,
}

#[derive(Debug)]
pub struct LoadError {
    pub diagnostics: Vec<String>,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for d in &self.diagnostics {
            writeln!(f, "{d}")?;
        }
        Ok(())
    }
}

impl std::error::Error for LoadError {}

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "coverage",
    ".tmp",
    ".reference",
];

/// Load and validate the rule catalog from the given rule roots.
///
/// Sources are additive: every root contributes rules, and identical IDs across
/// roots are a conflict (a repository cannot shadow a trusted external rule).
pub fn load_catalog(roots: &[PathBuf]) -> Result<Catalog, LoadError> {
    load_catalog_with_registry(roots, None)
}

/// Load the catalog with an optional trusted command registry. `command`
/// adapter contract IDs must resolve against the registry; without one, any
/// non-empty `contracts` list is a load failure.
pub fn load_catalog_with_registry(
    roots: &[PathBuf],
    registry: Option<&CommandRegistry>,
) -> Result<Catalog, LoadError> {
    let mut diagnostics = Vec::new();
    let mut rules = Vec::new();
    let mut seen_ids: BTreeMap<String, PathBuf> = BTreeMap::new();

    for root in roots {
        let root = match fs::canonicalize(root) {
            Ok(r) => r,
            Err(e) => {
                diagnostics.push(format!("rule root {}: {e}", root.display()));
                continue;
            }
        };
        if !root.is_dir() {
            diagnostics.push(format!("rule root {}: not a directory", root.display()));
            continue;
        }
        let files = match discover_rule_files(&root) {
            Ok(f) => f,
            Err(e) => {
                diagnostics.push(format!(
                    "rule root {}: discovery failed: {e}",
                    root.display()
                ));
                continue;
            }
        };
        for path in files {
            match load_rule_file(&root, &path, registry) {
                Ok(rule) => {
                    if let Some(prev) = seen_ids.get(&rule.id) {
                        diagnostics.push(format!(
                            "duplicate rule id `{}`: {} and {}",
                            rule.id,
                            prev.display(),
                            path.display()
                        ));
                        continue;
                    }
                    seen_ids.insert(rule.id.clone(), path.clone());
                    rules.push(rule);
                }
                Err(e) => diagnostics.push(format!("{}: {e}", path.display())),
            }
        }
    }

    if diagnostics.is_empty() {
        Ok(Catalog { rules })
    } else {
        Err(LoadError { diagnostics })
    }
}

/// Verify each required root independently contributes at least its declared
/// minimum number of rules. Uses the same load path as the real catalog, so
/// unreadable roots, invalid files, and registry violations all fail here too.
/// A root that exists but yields too few rules — an empty or partially
/// synced catalog — is a failure even when other roots supply rules.
pub fn verify_required_roots(
    required: &[crate::config::RequiredRoot],
    registry: Option<&CommandRegistry>,
) -> Result<(), LoadError> {
    let mut diagnostics = Vec::new();
    for req in required {
        match load_catalog_with_registry(std::slice::from_ref(&req.path), registry) {
            Ok(cat) if cat.rules.len() >= req.min_rules => {}
            Ok(cat) => diagnostics.push(format!(
                "required rule root {}: contributed {} rule(s), expected at least {}",
                req.path.display(),
                cat.rules.len(),
                req.min_rules
            )),
            Err(e) => diagnostics.extend(
                e.diagnostics
                    .iter()
                    .map(|d| format!("required rule root {}: {d}", req.path.display())),
            ),
        }
    }
    if diagnostics.is_empty() {
        Ok(())
    } else {
        Err(LoadError { diagnostics })
    }
}

fn discover_rule_files(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if path.is_dir() {
                if !SKIP_DIRS.contains(&name.as_ref()) && !name.starts_with('.') {
                    stack.push(path);
                }
            } else if name.ends_with(".json") {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn load_rule_file(
    root: &Path,
    path: &Path,
    registry: Option<&CommandRegistry>,
) -> Result<LoadedRule, String> {
    let bytes = fs::read(path).map_err(|e| format!("read failed: {e}"))?;
    let content_hash = hex_sha256(&bytes);
    let text = String::from_utf8(bytes).map_err(|_| "rule file is not valid UTF-8".to_string())?;
    let file: RuleFile =
        serde_json::from_str(&text).map_err(|e| format!("schema violation: {e}"))?;

    if file.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {} (supported: {SUPPORTED_SCHEMA_VERSION})",
            file.schema_version
        ));
    }
    if file.scope.include.is_empty() {
        return Err("scope.include must not be empty".to_string());
    }
    if file.checks.is_empty() {
        return Err("checks must not be empty".to_string());
    }

    let rel = path
        .strip_prefix(root)
        .map_err(|_| "rule file outside its root".to_string())?;
    let id = rel
        .with_extension("")
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if id.is_empty() {
        return Err("rule id resolved to empty string".to_string());
    }

    let mut checks = Vec::with_capacity(file.checks.len());
    for check in &file.checks {
        checks.push(resolve_check(check, registry)?);
    }

    Ok(LoadedRule {
        id,
        root: root.to_path_buf(),
        content_hash,
        file,
        checks,
    })
}

fn resolve_check(
    check: &Check,
    registry: Option<&CommandRegistry>,
) -> Result<ResolvedCheck, String> {
    match check {
        Check::Builtin {
            checker,
            granularity,
            config,
            requires,
        } => {
            let params = parse_builtin_config(*checker, config)?;
            requires_matcher(requires)?;
            let effective_granularity = match &params {
                BuiltinParams::ChildCount(cfg)
                    if cfg.max_children.is_some() || cfg.include_root =>
                {
                    Granularity::ProjectGlobal
                }
                _ => *granularity,
            };
            Ok(ResolvedCheck::Builtin {
                checker: *checker,
                granularity: effective_granularity,
                params,
                requires: requires.clone(),
            })
        }
        Check::External {
            adapter,
            adapter_version,
            granularity,
            config,
            requires,
        } => {
            validate_external_config(*adapter, config)?;
            requires_matcher(requires)?;
            if *adapter == AdapterId::Command {
                validate_command_contracts(config, registry)?;
            }
            Ok(ResolvedCheck::External {
                adapter: *adapter,
                adapter_version: adapter_version.clone(),
                granularity: *granularity,
                config: config.clone(),
                requires: requires.clone(),
            })
        }
    }
}

/// Every referenced contract ID must be registered; an absent registry means
/// no contract is registered.
fn validate_command_contracts(
    config: &Value,
    registry: Option<&CommandRegistry>,
) -> Result<(), String> {
    let ids: Vec<&str> = config
        .get("contracts")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    for id in ids {
        let registered = registry.and_then(|r| r.get(id)).is_some();
        if !registered {
            return Err(format!(
                "command contract `{id}` is not registered in {}",
                crate::commands::REGISTRY_PATH
            ));
        }
    }
    Ok(())
}

fn parse_builtin_config(checker: CheckerId, value: &Value) -> Result<BuiltinParams, String> {
    let err = |e: serde_json::Error| format!("invalid config for {}: {e}", checker.as_str());
    Ok(match checker {
        CheckerId::PathToken => {
            BuiltinParams::Token(serde_json::from_value::<TokenConfig>(value.clone()).map_err(err)?)
        }
        CheckerId::PathPattern => {
            let cfg: PatternConfig =
                serde_json::from_value::<PatternConfig>(value.clone()).map_err(err)?;
            regex::Regex::new(&cfg.pattern)
                .map_err(|e| format!("invalid regex in path.pattern config: {e}"))?;
            BuiltinParams::Pattern(cfg)
        }
        CheckerId::PathHierarchy => BuiltinParams::Hierarchy(
            serde_json::from_value::<HierarchyConfig>(value.clone()).map_err(err)?,
        ),
        CheckerId::PathSibling => BuiltinParams::Sibling(
            serde_json::from_value::<SiblingConfig>(value.clone()).map_err(err)?,
        ),
        CheckerId::PathPlacement => {
            let cfg: PlacementConfig =
                serde_json::from_value::<PlacementConfig>(value.clone()).map_err(err)?;
            for rule in &cfg.rules {
                let has_prefix = rule.require_prefix.is_some();
                let forbid = rule.forbid_tracked.unwrap_or(false);
                if has_prefix == forbid || rule.paths.is_empty() {
                    return Err(format!(
                        "invalid config for {}: each rule needs paths plus exactly one of require_prefix/forbid_tracked",
                        checker.as_str()
                    ));
                }
                for p in &rule.paths {
                    globset::GlobBuilder::new(p)
                        .literal_separator(true)
                        .build()
                        .map_err(|e| {
                            format!("invalid glob `{p}` in {} config: {e}", checker.as_str())
                        })?;
                }
            }
            BuiltinParams::Placement(cfg)
        }
        CheckerId::TreeChildCount => {
            let cfg: ChildCountConfig =
                serde_json::from_value::<ChildCountConfig>(value.clone()).map_err(err)?;
            if cfg.child_count.is_some() == cfg.max_children.is_some()
                || value.get("child_count").is_some() != cfg.child_count.is_some()
                || value.get("max_children").is_some() != cfg.max_children.is_some()
            {
                return Err(
                    "tree.child-count requires exactly one of child_count and max_children"
                        .to_string(),
                );
            }
            if !cfg.count_files.unwrap_or(true) && !cfg.count_directories.unwrap_or(true) {
                return Err("tree.child-count must count files or directories".to_string());
            }
            BuiltinParams::ChildCount(cfg)
        }
        CheckerId::TreeEvidence => {
            let cfg: EvidenceConfig =
                serde_json::from_value::<EvidenceConfig>(value.clone()).map_err(err)?;
            globset::GlobBuilder::new(&cfg.evidence)
                .literal_separator(true)
                .build()
                .map_err(|e| format!("invalid evidence glob `{}`: {e}", cfg.evidence))?;
            BuiltinParams::Evidence(cfg)
        }
    })
}

fn validate_external_config(adapter: AdapterId, config: &Value) -> Result<(), String> {
    let obj = config
        .as_object()
        .ok_or_else(|| format!("config for {} must be an object", adapter.as_str()))?;
    let allowed: &[&str] = match adapter {
        AdapterId::Oxlint | AdapterId::Biome => &["rules", "config"],
        AdapterId::Knip => &["issue_types", "config"],
        AdapterId::AstGrep => &["rules"],
        AdapterId::Clippy => &["lints", "config"],
        AdapterId::Command => &["contracts"],
    };
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "unknown config key `{key}` for adapter {}",
                adapter.as_str()
            ));
        }
    }
    match adapter {
        AdapterId::Oxlint | AdapterId::Biome => require_string_array(config, "rules", adapter)?,
        AdapterId::Knip => {
            let types = config
                .get("issue_types")
                .and_then(Value::as_array)
                .ok_or_else(|| "knip config requires issue_types array".to_string())?;
            let valid = ["files", "exports", "types", "dependencies", "cycles"];
            for t in types {
                let s = t.as_str().unwrap_or("");
                if !valid.contains(&s) {
                    return Err(format!("unknown knip issue_type `{s}`"));
                }
            }
        }
        AdapterId::AstGrep => {
            let rules = config
                .get("rules")
                .and_then(Value::as_array)
                .ok_or_else(|| "ast-grep config requires rules array".to_string())?;
            for r in rules {
                let obj = r
                    .as_object()
                    .ok_or_else(|| "ast-grep rule entries must be objects".to_string())?;
                for key in ["id", "language", "rule"] {
                    if !obj.contains_key(key) {
                        return Err(format!("ast-grep rule missing `{key}`"));
                    }
                }
            }
        }
        AdapterId::Clippy => require_string_array(config, "lints", adapter)?,
        AdapterId::Command => {
            let contracts = config
                .get("contracts")
                .and_then(Value::as_array)
                .ok_or_else(|| "command config requires contracts array".to_string())?;
            for c in contracts {
                if c.as_str().map(str::is_empty).unwrap_or(true) {
                    return Err("command contract ids must be non-empty strings".to_string());
                }
            }
        }
    }
    Ok(())
}

fn require_string_array(config: &Value, key: &str, adapter: AdapterId) -> Result<(), String> {
    let arr = config
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{} config requires {key} array", adapter.as_str()))?;
    if arr.iter().any(|v| !v.is_string()) {
        return Err(format!("{key} must be an array of strings"));
    }
    Ok(())
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Collect the set of compiled glob sets for a rule's scope once.
#[derive(Debug)]
pub struct ScopeMatcher {
    include: globset::GlobSet,
    exclude: globset::GlobSet,
}

impl ScopeMatcher {
    pub fn compile(scope: &Scope) -> Result<Self, String> {
        let build = |pats: &[String]| -> Result<globset::GlobSet, String> {
            let mut b = globset::GlobSetBuilder::new();
            for p in pats {
                let g = globset::GlobBuilder::new(p)
                    .literal_separator(true)
                    .build()
                    .map_err(|e| format!("invalid glob `{p}`: {e}"))?;
                b.add(g);
            }
            b.build().map_err(|e| format!("invalid glob set: {e}"))
        };
        Ok(Self {
            include: build(&scope.include)?,
            exclude: build(&scope.exclude)?,
        })
    }

    /// `path` must be a normalized `/`-separated repo-relative path.
    pub fn matches(&self, path: &str) -> bool {
        self.include.is_match(path) && !self.exclude.is_match(path)
    }
}

/// Normalize a tool-reported repo-relative path to `/` separators for
/// matching. Git index paths always use `/`; tools report host separators.
/// On Windows `\` is a separator (and `\\?\`/`\\.\` verbatim prefixes may
/// appear), while on Unix a backslash is a legal filename character that
/// must be preserved so distinct index entries never merge.
#[cfg(windows)]
pub fn normalize_path(path: &str) -> String {
    let p = path.replace('\\', "/");
    for prefix in ["//?/", "//./"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    p
}

/// Unix keeps tool-reported paths verbatim: `/` is already the separator
/// and `\` is a legal filename character.
#[cfg(not(windows))]
pub fn normalize_path(path: &str) -> String {
    path.to_string()
}

/// Collect unique directory paths implied by index paths, excluding the root.
pub fn implied_directories(paths: &[String]) -> BTreeSet<String> {
    let mut dirs = BTreeSet::new();
    for p in paths {
        let mut cur = String::new();
        let segs: Vec<&str> = p.split('/').collect();
        for seg in &segs[..segs.len().saturating_sub(1)] {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(seg);
            dirs.insert(cur.clone());
        }
    }
    dirs
}
