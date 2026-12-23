//! GitHub-only source of truth and local Markdown link checks
//! (AG-SOT-001, `guard-rules.md` registry table 5, `github-delivery`
//! SKILL.md, ADR-0037).
//!
//! Two failure conditions over the Git index:
//!
//! 1. **Reintroduced deprecated tracker configuration**: the GitHub-only
//!    source-of-truth spec (`docs/specs/github-only-source-of-truth.md`)
//!    requires retired Orca / Linear integration artifacts to stay absent.
//!    Detected as (a) any tracked file named `orca.yaml` / `orca.yml` (the
//!    framework-provided Orca configuration the spec names) and (b) the
//!    retired integration identifiers (`stablyai/orca`, `orca-frontend`,
//!    `orca-cli`, `orca-per-workspace-env`, `linear-release-control`,
//!    `linear.app`) inside tracked configuration files. Prose mentions are
//!    not configuration; historical records under `docs/adr/` are exempt,
//!    as the spec's textual-absence exemption requires.
//! 2. **Broken local relative Markdown links**: every relative link
//!    (inline link, image, or reference definition) in a tracked `.md`
//!    file must resolve to a tracked file or directory inside the
//!    repository, and a `#fragment` must match a heading (GitHub-style
//!    slug, with `-N` disambiguation) or an explicit HTML `id`/`name`
//!    anchor in the target file. Absolute URLs and root-relative (`/...`)
//!    targets are out of scope: the rule targets relative local links.
//!    Intentional broken-link fixtures are handled through waivers
//!    (issue + expiry).
//!
//! Links inside fenced code blocks and inline code spans are not
//! references. No network access is performed; unresolvable content fails
//! closed with a required diagnostic.
//!
//! Vendored upstream trees (`vendor/**`) are out of scope for both arms:
//! the content is immutable upstream material the repository cannot
//! repair, so findings there are unactionable (guard#146).

use super::{AgRuleId, AgViolation, read_index_text};
use crate::index::IndexSnapshot;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Retired Orca / Linear integration identifiers
/// (`docs/specs/github-only-source-of-truth.md`, migration section).
///
/// Identifier tokens name an integration artifact and are matched at
/// identifier boundaries, including path separators so references to
/// descendants of retired artifacts still match. The explicit Homebrew
/// cask namespace is a separate package identifier (guard#162).
/// `linear.app` is a locator, not an identifier, and keeps substring matching.
const RETIRED_IDENTS: &[&str] = &[
    "stablyai/orca",
    "orca-frontend",
    "orca-cli",
    "orca-per-workspace-env",
    "linear-release-control",
];
const RETIRED_LOCATORS: &[&str] = &["linear.app"];

/// Configuration file extensions scanned for retired tracker identifiers.
const CONFIG_EXTENSIONS: &[&str] = &[
    "json", "jsonc", "toml", "yaml", "yml", "lock", "ini", "cfg", "conf",
];

/// Historical records are exempt from the textual-absence check
/// (github-only SoT spec: "Historical records ... are exempt").
const HISTORY_PREFIX: &str = "docs/adr/";

/// Vendored upstream trees are immutable; their content is not this
/// repository's source-of-truth decision (guard#146).
fn is_vendored_path(path: &str) -> bool {
    path.split('/').next() == Some("vendor")
}

pub fn check(
    snapshot: &IndexSnapshot,
    cwd: &Path,
    out: &mut super::AuditOutcome,
) -> Vec<AgViolation> {
    let mut violations = Vec::new();

    // Tracked files and all their ancestor directories, for link resolution.
    let files: HashSet<&str> = snapshot.entries.iter().map(|e| e.path.as_str()).collect();
    let mut dirs: HashSet<&str> = HashSet::new();
    for path in &files {
        let mut offset = 0;
        while let Some(i) = path[offset..].find('/') {
            dirs.insert(&path[..offset + i]);
            offset += i + 1;
        }
    }

    // Part 1: deprecated tracker configuration.
    for entry in &snapshot.entries {
        let path = entry.path.as_str();
        if is_vendored_path(path) {
            continue;
        }
        let file_name = path.rsplit('/').next().unwrap_or(path);
        if matches!(
            file_name.to_ascii_lowercase().as_str(),
            "orca.yaml" | "orca.yml"
        ) {
            violations.push(AgViolation::new(
                AgRuleId::AgSot001,
                path,
                "deprecated Orca SoT configuration file; GitHub is the only supported tracker/integration (remove it; keep history in prose records only)",
            ));
            continue;
        }
        if path.starts_with(HISTORY_PREFIX) {
            continue;
        }
        let Some(ext) = file_name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
        else {
            continue;
        };
        if !CONFIG_EXTENSIONS.contains(&ext.as_str()) {
            continue;
        }
        let text = match read_index_text(snapshot, cwd, path) {
            None => continue,
            Some(Err(e)) => {
                out.push_diagnostic(AgRuleId::AgSot001, e);
                continue;
            }
            Some(Ok(text)) => text,
        };
        let lower = text.to_lowercase();
        for token in RETIRED_IDENTS {
            if let Some(offset) = ident_match(&lower, token) {
                violations.push(
                    AgViolation::new(
                        AgRuleId::AgSot001,
                        path,
                        format!(
                            "retired tracker integration `{token}` reappears in {path}; GitHub is the only supported tracker/integration"
                        ),
                    )
                    .at_line(line_at_byte(&lower, offset)),
                );
            }
        }
        for token in RETIRED_LOCATORS {
            if lower.contains(token) {
                violations.push(
                    AgViolation::new(
                        AgRuleId::AgSot001,
                        path,
                        format!(
                            "retired tracker integration `{token}` reappears in {path}; GitHub is the only supported tracker/integration"
                        ),
                    )
                    .at_line(find_line_ci(&text, token)),
                );
            }
        }
    }

    // Part 2: local relative Markdown links.
    let mut anchors: HashMap<String, HashSet<String>> = HashMap::new();
    for entry in &snapshot.entries {
        let path = entry.path.as_str();
        if !path.to_ascii_lowercase().ends_with(".md") || is_vendored_path(path) {
            continue;
        }
        let text = match read_index_text(snapshot, cwd, path) {
            None => continue,
            Some(Err(e)) => {
                out.push_diagnostic(AgRuleId::AgSot001, e);
                continue;
            }
            Some(Ok(text)) => text,
        };
        for (line_no, raw) in extract_links(&text) {
            let Some((path_part, fragment)) = parse_target(&raw) else {
                continue;
            };
            match resolve_link(path, &path_part, fragment.as_deref(), &files, &dirs) {
                LinkResolution::Directory => {}
                LinkResolution::Escaped => violations.push(
                    AgViolation::new(
                        AgRuleId::AgSot001,
                        path,
                        format!(
                            "broken local Markdown link: '{raw}' escapes the repository"
                        ),
                    )
                    .at_line(line_no),
                ),
                LinkResolution::Broken => violations.push(
                    AgViolation::new(
                        AgRuleId::AgSot001,
                        path,
                        format!(
                            "broken local Markdown link: '{raw}' does not resolve to a file or directory in the repository"
                        ),
                    )
                    .at_line(line_no),
                ),
                LinkResolution::File(target) => {
                    let Some(fragment) = fragment else {
                        continue;
                    };
                    let entry = match anchors.get(&target) {
                        Some(set) => set,
                        None => {
                            let set = match read_index_text(snapshot, cwd, &target) {
                                Some(Ok(text)) => anchors_of(&text),
                                _ => HashSet::new(),
                            };
                            anchors.insert(target.clone(), set);
                            anchors.get(&target).expect("just inserted")
                        }
                    };
                    if !entry.contains(&fragment.to_lowercase()) {
                        violations.push(
                            AgViolation::new(
                                AgRuleId::AgSot001,
                                path,
                                format!(
                                    "broken local Markdown link anchor: '#{fragment}' does not match any heading in '{target}'"
                                ),
                            )
                            .at_line(line_no),
                        );
                    }
                }
            }
        }
    }

    violations
}

/// Byte offset of the first boundary-respecting occurrence of `token`.
/// Path separators are boundaries: a reference to a subpath of a retired
/// artifact is still a reference to that artifact. Only the explicit
/// Homebrew cask namespace is a distinct package identifier.
fn ident_match(lower: &str, token: &str) -> Option<usize> {
    lower.match_indices(token).find_map(|(i, _)| {
        let prefix = &lower[..i];
        let suffix = &lower[i + token.len()..];
        let before_ok = !prefix.chars().next_back().is_some_and(is_identifier_char);
        let after_ok = !suffix.chars().next().is_some_and(is_identifier_char);
        (before_ok && after_ok && !is_brew_cask_namespace(prefix, token, suffix)).then_some(i)
    })
}

fn is_identifier_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

/// Exclude only `brew-cask:stablyai/orca/<cask>` package identifiers.
/// Require the explicit backend prefix and a single nonempty cask segment.
fn is_brew_cask_namespace(prefix: &str, token: &str, suffix: &str) -> bool {
    if token != "stablyai/orca" {
        return false;
    }
    let Some(before_backend) = prefix.strip_suffix("brew-cask:") else {
        return false;
    };
    if before_backend
        .chars()
        .next_back()
        .is_some_and(is_identifier_char)
    {
        return false;
    }
    let Some(cask) = suffix.strip_prefix('/') else {
        return false;
    };
    let end = cask
        .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.' | '+' | '@'))
        .unwrap_or(cask.len());
    end > 0 && !cask[end..].starts_with('/')
}

/// 1-based line number containing byte `offset` of `text`.
fn line_at_byte(text: &str, offset: usize) -> u32 {
    (text[..offset.min(text.len())]
        .bytes()
        .filter(|b| *b == b'\n')
        .count()
        + 1) as u32
}

/// First 1-based line containing `needle` (case-insensitive).
fn find_line_ci(text: &str, needle: &str) -> u32 {
    text.lines()
        .enumerate()
        .find(|(_, line)| line.to_lowercase().contains(needle))
        .map(|(i, _)| (i + 1) as u32)
        .unwrap_or(1)
}

/// Where a parsed link target resolves to.
enum LinkResolution {
    /// Resolves to a tracked file.
    File(String),
    /// Resolves to a tracked directory (or the repo root).
    Directory,
    /// Unresolvable inside the repository.
    Broken,
    /// Resolves outside the repository root.
    Escaped,
}

/// Parse a raw Markdown link target into a repo-relative path part and an
/// optional fragment. `None` for targets outside this rule's scope
/// (external URLs, root-relative paths, empty targets).
fn parse_target(raw: &str) -> Option<(String, Option<String>)> {
    let mut target = raw.trim();
    if target.is_empty() {
        return None;
    }
    if let Some(inner) = target.strip_prefix('<').and_then(|t| t.strip_suffix('>')) {
        target = inner;
    } else {
        // Strip a Markdown title (`url "title"`); URLs cannot contain
        // unencoded spaces.
        target = target.split_whitespace().next().unwrap_or("");
    }
    if target.is_empty() || has_scheme(target) || target.starts_with('/') {
        return None;
    }
    let (path_part, fragment) = match target.split_once('#') {
        Some((path, fragment)) => (path, Some(percent_decode(fragment))),
        None => (target, None),
    };
    // An empty fragment (`[x](#)`) carries no anchor to validate.
    let fragment = fragment.filter(|f| !f.is_empty());
    Some((percent_decode(path_part), fragment))
}

/// Whether `s` starts with a URL scheme (`http:`, `mailto:`, ...).
fn has_scheme(s: &str) -> bool {
    let Some(i) = s.find(':') else {
        return false;
    };
    let scheme = &s[..i];
    !scheme.is_empty()
        && scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Resolve a decoded, relative path part against the directory of `from`.
/// A pure-anchor target (`#fragment`, empty path part) resolves to the
/// containing file itself.
fn resolve_link(
    from: &str,
    path_part: &str,
    fragment: Option<&str>,
    files: &HashSet<&str>,
    dirs: &HashSet<&str>,
) -> LinkResolution {
    if path_part.is_empty() {
        return match fragment {
            Some(_) => LinkResolution::File(from.to_string()),
            None => LinkResolution::Directory,
        };
    }
    let base = match from.rfind('/') {
        Some(i) => &from[..i],
        None => "",
    };
    let mut parts: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
    let mut escaped = false;
    for segment in path_part.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    escaped = true;
                }
            }
            segment => parts.push(segment),
        }
    }
    if escaped {
        return LinkResolution::Escaped;
    }
    let resolved = parts.join("/");
    if resolved.is_empty() {
        // The containing directory itself: always exists.
        return LinkResolution::Directory;
    }
    if files.contains(resolved.as_str()) {
        return LinkResolution::File(resolved);
    }
    if dirs.contains(resolved.as_str()) {
        return LinkResolution::Directory;
    }
    LinkResolution::Broken
}

/// Extract local link targets (inline links, images, and reference
/// definitions) from Markdown text, skipping fenced code blocks and inline
/// code spans. Returns `(1-based line, raw target)` pairs in document order.
fn extract_links(text: &str) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    for (i, line) in text.lines().enumerate() {
        let line_no = (i + 1) as u32;
        let trimmed = line.trim_start();
        if fence_line(&mut fence, trimmed) {
            continue;
        }
        let prose = strip_inline_code(line);
        if let Some(target) = reference_definition(&prose) {
            out.push((line_no, target));
        }
        for target in inline_link_targets(&prose) {
            out.push((line_no, target));
        }
    }
    out
}

/// Track fenced code block state. Returns whether the line belongs to a
/// fenced block (opening, closing, or inside) and must be skipped for
/// prose scanning.
fn fence_line(fence: &mut Option<(char, usize)>, trimmed: &str) -> bool {
    if let Some((c, n)) = fence_of(trimmed) {
        match *fence {
            None => {
                *fence = Some((c, n));
                return true;
            }
            Some((open, open_len)) if c == open && n >= open_len => {
                // CommonMark: the closing fence may be followed only by
                // spaces or tabs.
                if trimmed
                    .trim_end_matches([' ', '\t'])
                    .chars()
                    .all(|c| c == open)
                {
                    *fence = None;
                    return true;
                }
                return true;
            }
            Some(_) => return true,
        }
    }
    fence.is_some()
}

/// A code fence marker (three or more backticks or tildes) at the start of
/// a line.
fn fence_of(trimmed: &str) -> Option<(char, usize)> {
    let marker = trimmed.chars().next()?;
    if marker != '`' && marker != '~' {
        return None;
    }
    let n = trimmed.chars().take_while(|&c| c == marker).count();
    (n >= 3).then_some((marker, n))
}

/// Remove inline code spans (backtick-delimited) from a line so links
/// inside them are not treated as references. Unmatched backticks are kept.
fn strip_inline_code(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '`' {
            let n = chars[i..].iter().take_while(|&&c| c == '`').count();
            let mut j = i + n;
            let mut closed = None;
            while j < chars.len() {
                if chars[j] == '`' {
                    let m = chars[j..].iter().take_while(|&&c| c == '`').count();
                    if m == n {
                        closed = Some(j + m);
                        break;
                    }
                    j += m;
                } else {
                    j += 1;
                }
            }
            match closed {
                Some(end) => i = end,
                None => {
                    out.push('`');
                    i += 1;
                }
            }
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Inline link/image targets: `[text](target)` and `![alt](target)`.
fn inline_link_targets(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find("](") {
        let after = &rest[pos + 2..];
        let Some(close) = link_target_end(after) else {
            break;
        };
        // A link needs a `[` somewhere before the `]` in the remaining text.
        if rest[..pos].rfind('[').is_some() {
            out.push(after[..close].to_string());
        }
        rest = &after[close + 1..];
    }
    out
}

/// Byte index of the `)` that closes a Markdown inline-link destination.
/// The destination is either an angle form (`<...>`, ended by the first
/// unescaped `>`) or a bare form; only a bare destination's parentheses
/// take part in the balancing (CommonMark), so parentheses inside an
/// angle destination or a quoted title (`"..."`, `'...'`, `(...)`) after
/// the destination are ordinary characters. Backslash escapes are
/// skipped; multibyte UTF-8 is safe (continuation bytes are >= 0x80).
fn link_target_end(after: &str) -> Option<usize> {
    let bytes = after.as_bytes();
    let mut i = 0usize;
    if bytes.first() == Some(&b'<') {
        // Angle destination: `(`/`)` inside are path characters.
        i = 1;
        loop {
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'\\' => i += 1,
                b'>' => break,
                _ => {}
            }
            i += 1;
        }
        i += 1; // past the `>`
    } else {
        // Bare destination: balanced parentheses, ended by whitespace or
        // the closing `)`.
        let mut depth = 0usize;
        loop {
            if i >= bytes.len() {
                return None;
            }
            match bytes[i] {
                b'\\' => i += 1,
                b'(' => depth += 1,
                b')' if depth == 0 => return Some(i),
                b')' => depth -= 1,
                b' ' | b'\t' if depth == 0 => break,
                _ => {}
            }
            i += 1;
        }
    }
    // Optional whitespace and an optional quoted title before the `)`;
    // parentheses inside the title do not participate in the balancing.
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let title_end = match bytes[i] {
        b')' => return Some(i),
        b'"' => b'"',
        b'\'' => b'\'',
        b'(' => b')',
        _ => return None,
    };
    i += 1;
    loop {
        if i >= bytes.len() {
            return None;
        }
        match bytes[i] {
            b'\\' => i += 1,
            c if c == title_end => {
                i += 1;
                break;
            }
            _ => {}
        }
        i += 1;
    }
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b')' {
        Some(i)
    } else {
        None
    }
}

/// Reference-style link definition target: `[label]: target` at the start
/// of a line.
fn reference_definition(line: &str) -> Option<String> {
    let rest = line.trim_start().strip_prefix('[')?;
    let close = rest.find("]:")?;
    let label = &rest[..close];
    if label.is_empty() || label.contains('[') {
        return None;
    }
    let target = rest[close + 2..].trim();
    if target.is_empty() {
        return None;
    }
    Some(target.to_string())
}

/// Percent-decode a link path or fragment (`%20` etc.). Invalid escapes are
/// kept verbatim.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2]))
        {
            out.push(high * 16 + low);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Number of leading lines forming a YAML frontmatter block: an opening
/// `---` on the first line and a subsequent `---` / `...` delimiter line.
/// 0 when the text does not start with a closed frontmatter block.
fn frontmatter_len(text: &str) -> usize {
    if !(text.starts_with("---\n") || text.starts_with("---\r\n")) {
        return 0;
    }
    for (i, line) in text.lines().enumerate() {
        if i == 0 {
            continue; // the opening `---` line
        }
        let trimmed = line.trim_start();
        if trimmed == "---" || trimmed == "..." {
            return i + 1;
        }
    }
    0
}

/// Anchors available in a Markdown file: GitHub-style heading slugs (with
/// `-N` disambiguation for duplicate headings) from ATX and Setext
/// headings, and explicit HTML `id` / `name` anchors, all lowercased for
/// case-insensitive comparison.
fn anchors_of(text: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut fence: Option<(char, usize)> = None;
    // Paragraph lines accumulated since the last blank line / block start,
    // promoted to a heading by a Setext underline.
    let mut paragraph: Vec<String> = Vec::new();
    // Leading YAML frontmatter (`---` on the first line ... a later
    // `---` / `...` line) is stripped by GitHub before Markdown rendering
    // and yields no anchors. The opening delimiter only starts the block;
    // without a closing delimiter there is no frontmatter (the leading
    // `---` is a thematic break).
    let frontmatter = frontmatter_len(text);
    for (i, line) in text.lines().enumerate() {
        if i < frontmatter {
            paragraph.clear();
            continue;
        }
        let trimmed = line.trim_start();
        if fence_line(&mut fence, trimmed) {
            paragraph.clear();
            continue;
        }
        let prose = strip_inline_code(line);
        // Heading detection runs on the raw line: code-span content is part
        // of the heading text (`github_slug` drops the backtick markers), so
        // `` ## `guard check` `` still yields the anchor `#guard-check`. The
        // `id` / `name` scan below keeps using the code-stripped prose.
        let hashes = trimmed.chars().take_while(|&c| c == '#').count();
        let atx = (1..=6).contains(&hashes) && trimmed[hashes..].starts_with([' ', '\t']);
        let underline = trimmed.trim_end_matches([' ', '\t']);
        let setext = !underline.is_empty()
            && (underline.chars().all(|c| c == '=') || underline.chars().all(|c| c == '-'));
        if atx {
            let content = trimmed[hashes..][1..].trim();
            register_anchor(&mut set, &mut seen, content);
            paragraph.clear();
        } else if setext {
            if !paragraph.is_empty() {
                register_anchor(&mut set, &mut seen, &paragraph.join(" "));
            }
            paragraph.clear();
        } else if paragraph_candidate(trimmed) {
            paragraph.push(trimmed.to_string());
        } else {
            paragraph.clear();
        }
        for attribute in ["id=\"", "name=\""] {
            let mut rest = prose.as_str();
            while let Some(pos) = rest.find(attribute) {
                let after = &rest[pos + attribute.len()..];
                let Some(end) = after.find('"') else {
                    break;
                };
                let id = &after[..end];
                if !id.is_empty() {
                    set.insert(id.to_lowercase());
                }
                rest = &after[end + 1..];
            }
        }
    }
    set
}

/// Register a heading slug with GitHub-style `-N` disambiguation.
fn register_anchor(set: &mut HashSet<String>, seen: &mut HashMap<String, usize>, content: &str) {
    if content.is_empty() {
        return;
    }
    let slug = github_slug(content);
    let count = seen.entry(slug.clone()).or_insert(0);
    if *count == 0 {
        set.insert(slug);
    } else {
        set.insert(format!("{slug}-{}", *count));
    }
    *count += 1;
}

/// Whether a line can be paragraph text for Setext purposes. Block starts
/// (blockquotes, list items, thematic breaks) end the paragraph instead.
fn paragraph_candidate(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('>') {
        return false;
    }
    if trimmed.chars().all(|c| matches!(c, '-' | '*' | '_')) {
        return false;
    }
    if trimmed.starts_with("- ") || trimmed.starts_with("* ") || trimmed.starts_with("+ ") {
        return false;
    }
    let digits = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0
        && let Some(rest) = trimmed
            .get(digits..)
            .and_then(|r| r.strip_prefix(['.', ')']))
    {
        return !rest.starts_with(' ');
    }
    true
}

/// GitHub-style anchor slug for a heading: lowercase, markdown formatting
/// characters removed, punctuation dropped, each space mapped to `-`.
fn github_slug(heading: &str) -> String {
    let cleaned: String = heading
        .chars()
        .filter(|c| !matches!(c, '`' | '*' | '~' | '\\'))
        .collect();
    let mut out = String::new();
    for (i, token) in cleaned.split(' ').enumerate() {
        if i > 0 {
            out.push('-');
        }
        // Leading/trailing underscores are emphasis markers, not content.
        for ch in token.trim_matches('_').chars() {
            if ch == '_' || ch == '-' || ch.is_alphanumeric() {
                for lower in ch.to_lowercase() {
                    out.push(lower);
                }
            }
        }
    }
    out
}
