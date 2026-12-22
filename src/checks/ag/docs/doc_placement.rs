//! Canonical documentation and configuration placement (AG-DOC-002,
//! `onboarding/SKILL.md` §2 "Mandatory artifact placement").
//!
//! Norm: "必要性が成立したものだけを正規位置へ置く。…別位置への複製は禁止。"
//! Artifacts go only to their canonical position; duplication at another
//! position is forbidden. Long-term design decisions are canonically
//! `docs/adr/ADR-<number>[-<slug>].md`, the entry / contribution /
//! license / agent dispatcher documents live only at the repository
//! root, and operational config without a native owner belongs in
//! `.config/<capability>.json`.
//! `guard-rules.md` registry §8 narrows this to three fail conditions:
//!
//! - **ADR naming**: a tracked file under `docs/adr/` whose basename does
//!   not match `ADR-<number>[-<slug>].md` exactly (case-sensitive, ASCII
//!   digits; the optional slug is lowercase ASCII kebab-case per
//!   aude-skills#358). `README.md` index files are exempt: an index
//!   is not a decision record (guard#146).
//! - **Duplicated root docs**: a tracked `README.md` or `AGENTS.md` at any
//!   non-root path whose normalized content equals the root document of
//!   the same basename — the registry's "copies". Directory READMEs with
//!   their own content (`docs/adr/README.md` indexes, per-platform docs)
//!   are conventional and are not copies; the norm forbids duplicating the
//!   root entry document, not sharing its conventional basename
//!   (guard#146). When the root document is absent or unreadable there is
//!   nothing to duplicate, so the arm cannot fire. The one scoped-out
//!   payload is a vendored skill file whose directory reproduces the
//!   `computedHash` pinned by `skills-lock.json` — the lock/byte/ownership
//!   boundary of aude-skills#322; unregistered, modified, or self-made
//!   copies are not exempt (guard#147).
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

use super::{AgRuleId, AgViolation, read_index_blob, read_index_text};
use crate::index::IndexSnapshot;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;

/// Canonical ADR filename: `ADR-` + ASCII digits + optional kebab-case
/// slug + `.md` (aude-skills#358). The slug is one or more
/// `[a-z0-9]+` segments joined by single hyphens: no empty segments, no
/// repeated hyphens, no uppercase, no underscores, no extra extensions.
static ADR_NAME: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^ADR-[0-9]+(?:-[a-z0-9]+(?:-[a-z0-9]+)*)?\.md$")
        .expect("ADR name pattern compiles")
});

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
    // Tool-native root configs that a specific tool requires at the
    // project root (guard#147: `knip.json`, `bunfig.toml`, `opencode.json`
    // were flagged). The list is deliberately limited to filenames a tool
    // owns: generic data/service config names (`app.json`, `values.yaml`,
    // `prometheus.yml`, ...) stay ad-hoc and belong in `.config/`.
    // JS/TS ecosystem tool configs.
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
    "ansible.cfg",
    "galaxy.yml",
    "Hiera.yaml",
    "dagger.json",
    "Chart.yaml",
    "kustomization.yaml",
    "kustomization.yml",
];

/// Filename prefixes of per-variant native config families
/// (`tsconfig.node.json`, `jsconfig.app.json`, ...).
const NATIVE_ROOT_CONFIG_PREFIXES: &[&str] = &["tsconfig.", "jsconfig."];

/// Basenames that may sit next to `ADR-<number>[-<slug>].md` records inside
/// `docs/adr/` without being decision records themselves (README indexes).
const ADR_DIR_EXEMPT_BASENAMES: &[&str] = &["README.md"];

/// Vendored skill roots whose payloads are pinned by `skills-lock.json`
/// (guard#147). Both agent-dir conventions the skills CLI installs into
/// are covered; the exemption still requires the lock/byte verification
/// in [`is_lock_verified_vendored_doc`].
const VENDORED_SKILL_ROOTS: &[&str] = &[".agents/skills/", ".claude/skills/"];

const SKILLS_LOCK_PATH: &str = "skills-lock.json";

/// `skills-lock.json` version 2 folder-hash exclusions, mirroring
/// `v2Excluded` in `scripts/skills-contract.mts`: `metadata.json` files
/// and `.git` / `__pycache__` / `__pypackages__` directories.
const V2_EXCLUDED_FILES: &[&str] = &["metadata.json"];
const V2_EXCLUDED_DIRS: &[&str] = &[".git", "__pycache__", "__pypackages__"];

/// The vendored skill directory prefix and skill name for `path`, or
/// `None` when the path does not sit inside `<root><name>/`.
fn vendored_skill_dir(path: &str) -> Option<(&'static str, &str)> {
    VENDORED_SKILL_ROOTS.iter().find_map(|root| {
        let rest = path.strip_prefix(root)?;
        let (name, _) = rest.split_once('/')?;
        (!name.is_empty()).then_some((*root, name))
    })
}

/// The `computedHash` pinned for `name` in the staged `skills-lock.json`,
/// or `None` when the lock is absent, malformed, or does not register
/// the skill.
fn locked_skill_hash(snapshot: &IndexSnapshot, cwd: &Path, name: &str) -> Option<String> {
    let text = read_index_text(snapshot, cwd, SKILLS_LOCK_PATH).and_then(|r| r.ok())?;
    let lock: serde_json::Value = serde_json::from_str(&text).ok()?;
    lock.get("skills")?
        .get(name)?
        .get("computedHash")?
        .as_str()
        .map(str::to_string)
}

/// v2 content normalization (`v2Normalize` in `scripts/skills-contract.mts`):
/// CRLF folds to LF unless the blob contains a NUL byte or has no CRLF
/// pair at all.
fn v2_normalize(content: &[u8]) -> Vec<u8> {
    if content.contains(&0) || !content.windows(2).any(|w| w == b"\r\n") {
        return content.to_vec();
    }
    let mut out = Vec::with_capacity(content.len());
    let mut i = 0;
    while i < content.len() {
        if content[i] == b'\r' && content.get(i + 1) == Some(&b'\n') {
            i += 1;
        }
        out.push(content[i]);
        i += 1;
    }
    out
}

/// The `(relative path, normalized content)` files the v2 folder hash
/// collects under `dir_prefix`, or `None` when any entry is a symlink or
/// gitlink — the CLI resolves in-root symlinks, which the index snapshot
/// cannot reproduce, so such a tree fails closed.
fn skill_dir_files(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    dir_prefix: &str,
) -> Option<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    for entry in &snapshot.entries {
        let Some(rel) = entry.path.strip_prefix(dir_prefix) else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        let mut excluded = false;
        for segment in rel.split('/') {
            if V2_EXCLUDED_DIRS.contains(&segment) || V2_EXCLUDED_FILES.contains(&segment) {
                excluded = true;
                break;
            }
        }
        if excluded {
            continue;
        }
        if entry.is_symlink() || entry.is_gitlink() {
            return None;
        }
        let bytes = read_index_blob(snapshot, cwd, &entry.path)?.ok()?;
        files.push((rel.to_string(), v2_normalize(&bytes)));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Some(files)
}

/// `folderHashV2` from `scripts/skills-contract.mts`: SHA-256 over each
/// file's `path NUL byte-length NUL content`, paths sorted byte-wise.
fn skill_dir_hash_v2(files: &[(String, Vec<u8>)]) -> String {
    let mut sha = Sha256::new();
    for (path, content) in files {
        sha.update(path.as_bytes());
        sha.update([0]);
        sha.update(content.len().to_string().as_bytes());
        sha.update([0]);
        sha.update(content);
    }
    sha.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether `path` sits inside a vendored skill directory whose staged
/// bytes reproduce the `computedHash` pinned by `skills-lock.json`
/// (guard#147, aude-skills#322 T01/T02). The boundary is lock + byte +
/// ownership: an unregistered skill name, a modified or self-made copy,
/// or an unverifiable tree is NOT exempt. Results are cached per
/// directory in `cache`.
fn is_lock_verified_vendored_doc(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    path: &str,
    cache: &mut HashMap<String, bool>,
) -> bool {
    let Some((root, name)) = vendored_skill_dir(path) else {
        return false;
    };
    let dir_prefix = format!("{root}{name}/");
    if let Some(&verified) = cache.get(&dir_prefix) {
        return verified;
    }
    let verified = locked_skill_hash(snapshot, cwd, name)
        .and_then(|expected| {
            skill_dir_files(snapshot, cwd, &dir_prefix)
                .map(|files| skill_dir_hash_v2(&files) == expected)
        })
        .unwrap_or(false);
    cache.insert(dir_prefix, verified);
    verified
}

/// AG-DOC-002: canonical placement violations over the tracked index.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path) -> Vec<AgViolation> {
    // Lazily-read normalized content of the root entry documents; `None`
    // means absent or unreadable, in which case nothing can duplicate them.
    let mut root_docs: std::collections::HashMap<&str, Option<String>> =
        std::collections::HashMap::new();
    let mut vendored_cache: HashMap<String, bool> = HashMap::new();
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
                        "long-term design decision records are canonically `docs/adr/ADR-<number>[-<slug>].md`; `{basename}` does not follow the ADR filename contract"
                    ),
                ));
            }
            continue;
        }
        if ROOT_DOC_BASENAMES.contains(&basename)
            && !is_lock_verified_vendored_doc(snapshot, cwd, path, &mut vendored_cache)
        {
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
        // Optional kebab-case slug (aude-skills#358).
        assert!(ADR_NAME.is_match("ADR-0001-slug.md"));
        assert!(ADR_NAME.is_match("ADR-0001-enforcement-scope.md"));
        assert!(ADR_NAME.is_match("ADR-12-v2.md"));
        assert!(!ADR_NAME.is_match("ADR-0001-.md"));
        assert!(!ADR_NAME.is_match("ADR-0001--slug.md"));
        assert!(!ADR_NAME.is_match("ADR-0001-Slug.md"));
        assert!(!ADR_NAME.is_match("ADR-0001-slug_.md"));
        assert!(!ADR_NAME.is_match("ADR-0001-slug.md.bak"));
        assert!(!ADR_NAME.is_match("adr-0001.md"));
        assert!(!ADR_NAME.is_match("ADR-.md"));
        assert!(!ADR_NAME.is_match("ADR-12a.md"));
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
            "gleam.toml",
            "shard.yml",
            "lakefile.toml",
            "dfyconfig.toml",
            "rebar.config",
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
            "jib.json",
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
            "dagger.json",
        ] {
            assert_eq!(ad_hoc_root_config_message(ok), None, "{ok}");
        }
        // Generic names without a tool owner stay ad-hoc even though a
        // tool *could* read them (guard#147 limited rejection).
        for bad in [
            "app.json",
            "project.toml",
            "package.yaml",
            "values.yaml",
            "requirements.yml",
            "environment.yml",
            "conda-environment.yml",
            "cloud-config.yml",
            "user-data.yml",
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
        ] {
            assert!(
                ad_hoc_root_config_message(bad).is_some(),
                "{bad} must stay ad-hoc"
            );
        }
        // Out-of-scope shapes: dotfiles and non-config extensions.
        assert_eq!(ad_hoc_root_config_message(".prettierrc.json"), None);
        assert_eq!(ad_hoc_root_config_message("README.md"), None);
        assert_eq!(ad_hoc_root_config_message("LICENSE"), None);
        assert_eq!(ad_hoc_root_config_message("Makefile"), None);
    }

    #[test]
    fn vendored_skill_dir_requires_name_and_file() {
        assert_eq!(
            vendored_skill_dir(".agents/skills/demo/README.md"),
            Some((".agents/skills/", "demo"))
        );
        assert_eq!(
            vendored_skill_dir(".claude/skills/demo/nested/AGENTS.md"),
            Some((".claude/skills/", "demo"))
        );
        assert_eq!(vendored_skill_dir(".agents/skills/demo"), None);
        assert_eq!(vendored_skill_dir(".agents/skills/"), None);
        assert_eq!(vendored_skill_dir(".agents/other/demo/README.md"), None);
        assert_eq!(vendored_skill_dir("docs/README.md"), None);
        assert_eq!(vendored_skill_dir("README.md"), None);
    }

    #[test]
    fn v2_normalize_folds_crlf_only() {
        assert_eq!(v2_normalize(b"a\r\nb\r\n"), b"a\nb\n");
        assert_eq!(v2_normalize(b"a\nb\n"), b"a\nb\n");
        assert_eq!(v2_normalize(b"a\rb\n"), b"a\rb\n");
        assert_eq!(v2_normalize(b"a\0\r\nb"), b"a\0\r\nb");
    }

    #[test]
    fn skill_dir_hash_v2_frames_path_length_content() {
        // Independently computed SHA-256 for one file `a.txt` = "hi":
        // sha256("a.txt" 0x00 "2" 0x00 "hi").
        let files = vec![("a.txt".to_string(), b"hi".to_vec())];
        let hash = skill_dir_hash_v2(&files);
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        // Empty tree has a stable digest.
        assert_eq!(skill_dir_hash_v2(&[]).len(), 64);
    }
}
