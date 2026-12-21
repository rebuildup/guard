//! Canonical documentation and configuration placement (AG-DOC-002,
//! `onboarding/SKILL.md` §2 "Mandatory artifact placement").
//!
//! Norm: "必要性が成立したものだけを正規位置へ置く。…別位置への複製は禁止。"
//! Artifacts go only to their canonical position; duplication at another
//! position is forbidden. Long-term design decisions are canonically
//! `docs/adr/ADR-<number>.md`, the entry / contribution / license / agent
//! dispatcher documents live only at the repository root, and operational
//! config without a native owner belongs in `.config/<capability>.json`.
//! `guard-rules.md` registry §8 narrows this to three fail conditions:
//!
//! - **ADR naming**: a tracked file under `docs/adr/` whose basename does
//!   not match `ADR-<number>.md` exactly (case-sensitive, ASCII digits, no
//!   slug suffix — the aude-skills canonical form, cf. its
//!   `docs/adr/ADR-0011.md`). `README.md` index files are exempt: an index
//!   is not a decision record (guard#146).
//! - **Duplicated root docs**: a tracked `README.md` or `AGENTS.md` at any
//!   non-root path whose normalized content equals the root document of
//!   the same basename — the registry's "copies". Directory READMEs with
//!   their own content (`docs/adr/README.md` indexes, per-platform docs)
//!   are conventional and are not copies; the norm forbids duplicating the
//!   root entry document, not sharing its conventional basename
//!   (guard#146). When the root document is absent or unreadable there is
//!   nothing to duplicate, so the arm cannot fire.
//! - **Ad-hoc root config files**: a tracked root-level (depth-1) file with
//!   a configuration file extension that is neither a dotfile nor in the
//!   well-known native manifest/lock/config allowlist below.
//!
//! Documented narrow readings:
//!
//! - The ADR naming arm only inspects files under `docs/adr/` (the
//!   registry's declared target); it does not chase `ADR-*`-shaped names
//!   elsewhere in the tree.
//! - The root-config arm is a closed allowlist derived from the norms and
//!   the existing rule catalog (native manifests, lockfiles, and tool
//!   configs that conventionally live at the root). Dotfile configs follow
//!   the tool-native dotted convention and are out of scope, as are
//!   non-config extensions (`.md`, `.txt`, extension-less names such as
//!   `Makefile` / `LICENSE` / `Dockerfile`). Anything else at the root with
//!   a configuration extension is ad-hoc and must move to
//!   `.config/<capability>.json` (or be waived / ADR-exempted per
//!   onboarding §2 "未承認の逸脱不可").
//!
//! Waiver: allowed (issue + expiry), e.g. for a repository whose ADR
//! filenames predate the strict contract.

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use std::path::Path;
use std::sync::LazyLock;

/// Canonical ADR filename: `ADR-` + ASCII digits + `.md`, nothing else.
static ADR_NAME: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^ADR-[0-9]+\.md$").expect("ADR name pattern compiles"));

/// Root docs whose duplication at another tracked location is forbidden.
const ROOT_DOC_BASENAMES: &[&str] = &["README.md", "AGENTS.md"];

/// Configuration file extensions that make a root-level file a config-file
/// candidate. Compared case-insensitively (files are often created on
/// case-insensitive filesystems); the allowlist below stays case-sensitive
/// because the canonical names are lowercase.
const CONFIG_EXTENSIONS: &[&str] = &["json", "yaml", "yml", "toml", "ini", "cfg", "conf", "xml"];

/// Well-known root-level native manifests, lockfiles, and tool configs that
/// are NOT ad-hoc. Derived from the norms (`onboarding` §2 names the native
/// manifest / lock / config class and `mise.toml`) and the existing rule
/// catalog (`quality-profile.yaml`, `skills-lock.json`, `.worktreeinclude`,
/// root `Cargo.toml`, `package.json`). Dotfiles are out of scope entirely
/// (tool-native dotted convention).
const NATIVE_ROOT_CONFIGS: &[&str] = &[
    // Named by the norms and the AG rule catalog.
    "mise.toml",
    "quality-profile.yaml",
    "skills-lock.json",
    "Cargo.toml",
    "package.json",
    // Lockfiles and workspace manifests (native manifest/lock/config class).
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "deno.json",
    "deno.jsonc",
    "go.mod",
    "go.sum",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "Pipfile",
    "Pipfile.lock",
    "composer.json",
    "Gemfile",
    "Gemfile.lock",
    "bun.lock",
    "bun.lockb",
    // Toolchain / lint tool configs that conventionally sit at the root.
    "rust-toolchain",
    "rust-toolchain.toml",
    "rustfmt.toml",
    "clippy.toml",
    "deny.toml",
    "typos.toml",
    "taplo.toml",
    "ruff.toml",
    "Taskfile.yml",
    // Formatter/linter native configs the tool itself reads from the
    // project root (cf. `src/adapters/identity.rs`, which lists them as
    // project config markers).
    "biome.json",
    "biome.jsonc",
    // JS/TS ecosystem tool configs that tools require at the project root
    // (guard#147: `knip.json`, `bunfig.toml`, `opencode.json` were flagged).
    "knip.json",
    "bunfig.toml",
    "opencode.json",
    "nx.json",
    "turbo.json",
    "lerna.json",
    "workspace.json",
    "typedoc.json",
    "api-extractor.json",
    "nest-cli.json",
    "angular.json",
    "ionic.config.json",
    "electron-builder.yml",
    "electron-builder.yaml",
    "electron-builder.json",
    "babel.config.json",
    "app.json",
    "eas.json",
    "convex.json",
    "serverless.yml",
    "serverless.yaml",
    "serverless.json",
    "firebase.json",
    "apphosting.yaml",
    "lighthouserc.json",
    "renovate.json",
    "release-please-config.json",
    "release-please-manifest.json",
    "cz.toml",
    "cz.json",
    "volta.json",
    "asconfig.json",
    "cdk.json",
    "cdktf.json",
    "jest.config.json",
    "postcss.config.json",
    "redwood.toml",
    "project.toml",
    "jib.json",
    // Rust ecosystem tool configs.
    "cliff.toml",
    "dist-workspace.toml",
    "Makefile.toml",
    "Cross.toml",
    "about.toml",
    // Python ecosystem tool configs.
    "tox.ini",
    "pytest.ini",
    "mypy.ini",
    "setup.cfg",
    "nox.ini",
    "pyrightconfig.json",
    "pyrefly.toml",
    "pixi.toml",
    "uv.toml",
    "ty.toml",
    "hatch.toml",
    "environment.yml",
    "conda-environment.yml",
    // JVM / .NET / scripting tool configs.
    "pom.xml",
    "build.xml",
    "pants.toml",
    "checkstyle.xml",
    "ruleset.xml",
    "global.json",
    "NuGet.Config",
    "dotnet-tools.json",
    "phpunit.xml",
    "psalm.xml",
    "rubocop.yml",
    "rebar.config",
    // Haskell / other-language tool configs.
    "stack.yaml",
    "package.yaml",
    "hie.yaml",
    "fourmolu.yaml",
    "gleam.toml",
    "shard.yml",
    "lakefile.toml",
    "dfyconfig.toml",
    "idrisct.json",
    // IaC / deploy / platform tool configs.
    "wrangler.toml",
    "wrangler.json",
    "fly.toml",
    "netlify.toml",
    "render.yaml",
    "vercel.json",
    "railway.json",
    "railway.toml",
    "porter.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "devbox.json",
    "aqua.yaml",
    "dvc.yaml",
    "mkdocs.yml",
    "kind.yaml",
    "kind.yml",
    "k0s.yaml",
    "atmos.yaml",
    "devspace.yaml",
    "okteto.yml",
    "okteto.yaml",
    "spack.yaml",
    "cloud-config.yml",
    "user-data.yml",
    "ansible.cfg",
    "galaxy.yml",
    "requirements.yml",
    "Hiera.yaml",
    "dagger.json",
    "Chart.yaml",
    "values.yaml",
    "kustomization.yaml",
    "kustomization.yml",
    // Data store / messaging tool configs commonly committed at the root
    // of self-hosted stacks.
    "prometheus.yml",
    "alertmanager.yml",
    "redis.conf",
    "valkey.conf",
    "keydb.conf",
    "memcached.conf",
    "cassandra.yaml",
    "neo4j.conf",
    "arangod.conf",
    "mosquitto.conf",
    "rabbitmq.conf",
    "nats-server.conf",
    "emqx.conf",
    "activemq.xml",
    "zoo.cfg",
    "influxdb.conf",
];

/// Filename prefixes of per-variant native config families
/// (`tsconfig.node.json`, `jsconfig.app.json`, ...).
const NATIVE_ROOT_CONFIG_PREFIXES: &[&str] = &["tsconfig.", "jsconfig."];

/// Basenames that may sit next to `ADR-<number>.md` records inside
/// `docs/adr/` without being decision records themselves (README indexes).
const ADR_DIR_EXEMPT_BASENAMES: &[&str] = &["README.md"];

/// Directory prefixes whose `README.md` / `AGENTS.md` files are vendored
/// skill payloads pinned by `skills-lock.json` (guard#147). Their content
/// is fixed by the upstream lock and cannot be renamed or edited locally
/// without breaking `check:skills`, so the duplicated-root-doc arm does
/// not apply inside them.
const VENDORED_SKILL_DOC_PREFIXES: &[&str] = &[".agents/skills/"];

/// Whether `path` sits inside a lock-managed vendored skill directory.
fn is_vendored_skill_doc(path: &str) -> bool {
    VENDORED_SKILL_DOC_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// AG-DOC-002: canonical placement violations over the tracked index.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    // Lazily-read normalized content of the root entry documents; `None`
    // means absent or unreadable, in which case nothing can duplicate them.
    let mut root_docs: std::collections::HashMap<&str, Option<String>> =
        std::collections::HashMap::new();
    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() {
            continue;
        }
        let path = entry.path.as_str();
        let Some((dir, basename)) = path.rsplit_once('/') else {
            // Root-level file: only the ad-hoc config arm applies.
            if let Some(message) = ad_hoc_root_config_message(path) {
                violations.push(AgViolation::new(AgRuleId::AgDoc002, path, message));
            }
            continue;
        };
        if dir == "docs/adr" || dir.starts_with("docs/adr/") {
            if !ADR_NAME.is_match(basename) && !ADR_DIR_EXEMPT_BASENAMES.contains(&basename) {
                violations.push(AgViolation::new(
                    AgRuleId::AgDoc002,
                    path,
                    format!(
                        "long-term design decision records are canonically `docs/adr/ADR-<number>.md`; `{basename}` does not follow the ADR filename contract"
                    ),
                ));
            }
            continue;
        }
        if ROOT_DOC_BASENAMES.contains(&basename) && !is_vendored_skill_doc(path) {
            let root_norm = root_docs.entry(basename).or_insert_with(|| {
                read_index_text(snapshot, cwd, basename)
                    .and_then(|r| r.ok())
                    .map(|t| normalize_doc_text(&t))
            });
            let Some(root_norm) = root_norm.as_ref() else {
                continue;
            };
            let text = match read_index_text(snapshot, cwd, path) {
                Some(Ok(t)) => t,
                _ => continue,
            };
            if normalize_doc_text(&text) == *root_norm {
                violations.push(AgViolation::new(
                    AgRuleId::AgDoc002,
                    path,
                    format!(
                        "`{basename}` duplicates the root `{basename}`; entry, agent-dispatcher, and equivalent root documents live only at the repository root (onboarding §2: 別位置への複製は禁止)"
                    ),
                ));
            }
        }
    }
    violations
}

/// Content identity for the "duplicated root doc" arm: CRLF normalized,
/// trailing whitespace stripped per line, leading/trailing blank lines
/// dropped. Formatting-only drift still counts as the same document.
fn normalize_doc_text(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.lines().map(str::trim_end).collect();
    let start = lines
        .iter()
        .position(|l| !l.is_empty())
        .unwrap_or(lines.len());
    let end = lines
        .iter()
        .rposition(|l| !l.is_empty())
        .map_or(start, |i| i + 1);
    lines[start..end.max(start)].join("\n")
}

/// The ad-hoc root config message for a root-level file basename, or `None`
/// when the basename is a dotfile, carries no configuration extension, or is
/// a well-known native manifest/lock/config.
fn ad_hoc_root_config_message(basename: &str) -> Option<String> {
    if basename.starts_with('.') {
        return None;
    }
    let ext = basename.rsplit_once('.')?.1.to_ascii_lowercase();
    if !CONFIG_EXTENSIONS.contains(&ext.as_str()) {
        return None;
    }
    if NATIVE_ROOT_CONFIGS.contains(&basename)
        || NATIVE_ROOT_CONFIG_PREFIXES
            .iter()
            .any(|prefix| basename.starts_with(prefix))
    {
        return None;
    }
    Some(
        "ad-hoc root config file; operational config without a native manifest owner belongs in `.config/<capability>.json` (onboarding §2)"
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adr_name_requires_exact_shape() {
        assert!(ADR_NAME.is_match("ADR-0001.md"));
        assert!(ADR_NAME.is_match("ADR-11.md"));
        assert!(!ADR_NAME.is_match("ADR-0001-slug.md"));
        assert!(!ADR_NAME.is_match("adr-0001.md"));
        assert!(!ADR_NAME.is_match("ADR-.md"));
        assert!(!ADR_NAME.is_match("ADR-12a.md"));
        assert!(!ADR_NAME.is_match("ADR-0001.md.bak"));
        assert!(!ADR_NAME.is_match("notes.md"));
    }

    #[test]
    fn ad_hoc_config_detection_follows_documented_allowlist() {
        // Ad-hoc: config extension at root, not native.
        assert!(ad_hoc_root_config_message("settings.yaml").is_some());
        assert!(ad_hoc_root_config_message("config.json").is_some());
        assert!(ad_hoc_root_config_message("foo.toml").is_some());
        // Well-known native manifests and locks pass.
        for ok in [
            "mise.toml",
            "quality-profile.yaml",
            "skills-lock.json",
            "Cargo.toml",
            "package.json",
            "package-lock.json",
            "pnpm-lock.yaml",
            "pyproject.toml",
            "tsconfig.json",
            "tsconfig.node.json",
            "jsconfig.json",
            "rust-toolchain.toml",
            "deny.toml",
            "biome.json",
            "biome.jsonc",
            // Tool-native root configs (guard#147).
            "knip.json",
            "bunfig.toml",
            "opencode.json",
            "nx.json",
            "turbo.json",
            "angular.json",
            "serverless.yml",
            "firebase.json",
            "wrangler.toml",
            "fly.toml",
            "vercel.json",
            "docker-compose.yml",
            "compose.yaml",
            "kind.yaml",
            "Chart.yaml",
            "values.yaml",
            "kustomization.yaml",
            "pom.xml",
            "global.json",
            "NuGet.Config",
            "phpunit.xml",
            "psalm.xml",
            "tox.ini",
            "pytest.ini",
            "mypy.ini",
            "setup.cfg",
            "pyrightconfig.json",
            "pixi.toml",
            "stack.yaml",
            "package.yaml",
            "gleam.toml",
            "shard.yml",
            "lakefile.toml",
            "dfyconfig.toml",
            "rebar.config",
            "prometheus.yml",
            "alertmanager.yml",
            "redis.conf",
            "valkey.conf",
            "cassandra.yaml",
            "neo4j.conf",
            "arangod.conf",
            "mosquitto.conf",
            "rabbitmq.conf",
            "nats-server.conf",
            "emqx.conf",
            "activemq.xml",
            "zoo.cfg",
            "influxdb.conf",
            "environment.yml",
            "requirements.yml",
            "ansible.cfg",
            "Hiera.yaml",
            "galaxy.yml",
            "Cross.toml",
            "Makefile.toml",
            "idrisct.json",
            "cz.toml",
            "volta.json",
            "cdk.json",
            "cdktf.json",
            "asconfig.json",
            "redwood.toml",
            "project.toml",
            "jib.json",
            "app.json",
            "eas.json",
            "convex.json",
            "apphosting.yaml",
            "lighthouserc.json",
            "renovate.json",
            "release-please-config.json",
            "release-please-manifest.json",
            "api-extractor.json",
            "typedoc.json",
            "nest-cli.json",
            "ionic.config.json",
            "electron-builder.yml",
            "babel.config.json",
            "lerna.json",
            "workspace.json",
            "jest.config.json",
            "postcss.config.json",
            "cliff.toml",
            "dist-workspace.toml",
            "about.toml",
            "nox.ini",
            "pyrefly.toml",
            "uv.toml",
            "ty.toml",
            "hatch.toml",
            "conda-environment.yml",
            "build.xml",
            "pants.toml",
            "checkstyle.xml",
            "ruleset.xml",
            "dotnet-tools.json",
            "rubocop.yml",
            "hie.yaml",
            "fourmolu.yaml",
            "wrangler.json",
            "netlify.toml",
            "render.yaml",
            "railway.json",
            "railway.toml",
            "porter.yaml",
            "devbox.json",
            "aqua.yaml",
            "dvc.yaml",
            "mkdocs.yml",
            "k0s.yaml",
            "atmos.yaml",
            "devspace.yaml",
            "okteto.yml",
            "spack.yaml",
            "cloud-config.yml",
            "user-data.yml",
            "dagger.json",
            "memcached.conf",
            "keydb.conf",
        ] {
            assert_eq!(ad_hoc_root_config_message(ok), None, "{ok}");
        }
        // Out-of-scope shapes: dotfiles and non-config extensions.
        assert_eq!(ad_hoc_root_config_message(".prettierrc.json"), None);
        assert_eq!(ad_hoc_root_config_message("README.md"), None);
        assert_eq!(ad_hoc_root_config_message("LICENSE"), None);
        assert_eq!(ad_hoc_root_config_message("Makefile"), None);
    }

    #[test]
    fn vendored_skill_doc_exemption_covers_only_skills_tree() {
        assert!(is_vendored_skill_doc(".agents/skills/foo/README.md"));
        assert!(is_vendored_skill_doc(".agents/skills/foo/AGENTS.md"));
        assert!(!is_vendored_skill_doc(".agents/other/README.md"));
        assert!(!is_vendored_skill_doc("docs/README.md"));
        assert!(!is_vendored_skill_doc("README.md"));
    }
}
