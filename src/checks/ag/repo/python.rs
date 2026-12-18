//! Newly introduced Python detection (AG-PY-001, `python-guard.md` /
//! ADR-0001 §11 "new Python scripts: prohibited").
//!
//! Surfaces (both read from Git objects, never the working tree):
//!
//! - the **staged index diff** (`git diff --raw --cached`, HEAD..index):
//!   always evaluated, so a pre-commit run without a diff base still catches
//!   newly staged Python;
//! - the **committed diff** (`git diff --raw <base>...HEAD`, merge-base
//!   semantics so files that only exist on the base side are not flagged):
//!   evaluated when a base ref resolves, with the same strictness semantics
//!   as AG-GATE-001 (explicit `--base` fails closed on an unresolvable ref;
//!   an environment-provided base that is not fetched only reports NOT_RUN).
//!
//! Flagged on either surface: added (`A`), copied (`C`), or renamed
//! (`R`, only when the previous path is not Python) files whose new path has
//! a `.py` / `.pyw` / `.pyi` extension or whose new blob starts with a
//! Python shebang within the first 4 KiB (`#!/usr/bin/env -S python3`,
//! env-var assignments, `pypy`, free-threaded `python3.13t`, BOM).
//! Not flagged (false-positive prevention): modified (`M`) existing Python,
//! Python→Python renames, and non-Python documents whose name merely
//! contains "python".
//!
//! The only accepted exemption is an entry in the repo's
//! `.config/python-exceptions.json` manifest, read from the index, naming
//! the exact path and a project-local ADR under `docs/adr/` (or `adr/`) that
//! exists as a regular (non-symlink) file and declares an accepted status.
//! The manifest fails closed: any malformed entry is a violation, and an
//! invalid entry exempts nothing. `AG-PY-001` is not waiver-eligible; the
//! manifest is the sole suppression channel.

use super::{AgRuleId, AgViolation};
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Stdio};

/// Manifest path per `python-guard.md`.
const MANIFEST_PATH: &str = ".config/python-exceptions.json";

/// Shebang detection reads at most this many bytes of the new blob.
const MAX_SHEBANG_BYTES: usize = 4096;

/// ADR headers are scanned for a status declaration on the first N lines.
const HEADER_SCAN_LINES: usize = 40;

/// env(1) flags that consume the following token as their argument.
const ENV_FLAGS_WITH_ARG: &[&str] = &["-u", "--unset", "-C", "--chdir", "-P", "-a"];

/// One `git diff --raw -z` record.
struct DiffEntry {
    status: String,
    path: String,
    previous_path: Option<String>,
    old_sha: String,
    new_sha: String,
    new_mode: String,
    old_mode: String,
}

pub fn check(
    snapshot: &crate::index::IndexSnapshot,
    cwd: &Path,
    base: Option<&str>,
    base_strict: bool,
) -> (Vec<AgViolation>, Vec<crate::checks::CheckDiagnostic>) {
    let mut violations = Vec::new();
    let mut diagnostics = Vec::new();

    let allowed_paths = load_exceptions(snapshot, cwd, &mut violations);

    // Surface 1: staged index diff (HEAD..index; against the empty tree on
    // an initial commit). Always evaluated.
    let staged = match git_out(
        cwd,
        &["diff", "--raw", "-z", "--no-abbrev", "-M", "--cached"],
    ) {
        Ok(raw) => parse_raw_diff(&raw, &mut diagnostics),
        Err(e) => {
            diagnostics.push(crate::checks::CheckDiagnostic {
                rule_id: AgRuleId::AgPy001.as_str().to_string(),
                message: format!("staged diff (git diff --cached) failed: {e}"),
                required: true,
            });
            Vec::new()
        }
    };

    // Surface 2: committed base..HEAD diff, when a base is available.
    let committed = match base {
        None => {
            diagnostics.push(crate::checks::CheckDiagnostic {
                rule_id: AgRuleId::AgPy001.as_str().to_string(),
                message: "no diff base ref (--base); AG-PY-001 base diff scan NOT_RUN".to_string(),
                required: false,
            });
            Vec::new()
        }
        Some(base) => match resolve_commit(cwd, base) {
            None => {
                diagnostics.push(crate::checks::CheckDiagnostic {
                    rule_id: AgRuleId::AgPy001.as_str().to_string(),
                    message: if base_strict {
                        format!("diff base `{base}` does not resolve to a commit")
                    } else {
                        format!(
                            "diff base `{base}` is not available; AG-PY-001 base diff scan NOT_RUN"
                        )
                    },
                    required: base_strict,
                });
                Vec::new()
            }
            Some(base_commit) => {
                match git_out(
                    cwd,
                    &[
                        "diff",
                        "--raw",
                        "-z",
                        "--no-abbrev",
                        "-M",
                        &format!("{base_commit}...HEAD"),
                    ],
                ) {
                    Ok(raw) => parse_raw_diff(&raw, &mut diagnostics),
                    Err(e) => {
                        diagnostics.push(crate::checks::CheckDiagnostic {
                            rule_id: AgRuleId::AgPy001.as_str().to_string(),
                            message: format!("base diff (git diff {base}...HEAD) failed: {e}"),
                            required: true,
                        });
                        Vec::new()
                    }
                }
            }
        },
    };

    // Merge both surfaces; a path flagged on either is evaluated once.
    let mut seen = std::collections::BTreeSet::new();
    let entries = staged
        .into_iter()
        .chain(committed)
        .filter(|e| seen.insert(e.path.clone()))
        .collect::<Vec<_>>();

    audit_entries(cwd, &entries, &allowed_paths, &mut violations);
    (violations, diagnostics)
}

fn audit_entries(
    cwd: &Path,
    entries: &[DiffEntry],
    allowed_paths: &std::collections::BTreeSet<String>,
    violations: &mut Vec<AgViolation>,
) {
    for entry in entries {
        let status = entry.status.trim().to_uppercase();
        let added_or_copied = status.starts_with('A') || status.starts_with('C');
        let renamed = status.starts_with('R');
        if !added_or_copied && !renamed {
            // `M`, `D`, type changes and unresolved statuses are out of
            // scope: modifying or deleting existing Python is not a new
            // introduction (ADR-0001 §11 false-positive rule).
            continue;
        }
        if renamed {
            let previous_is_python = match entry.previous_path.as_deref() {
                None => false,
                Some(previous) => {
                    has_python_extension(previous)
                        || (regular_mode(&entry.old_mode)
                            && read_first_line(cwd, &entry.old_sha)
                                .is_some_and(|l| has_python_shebang(&l)))
                }
            };
            // Python→Python renames (and renames away from Python) are not
            // new introductions.
            if previous_is_python {
                continue;
            }
        }

        let is_python_file = has_python_extension(&entry.path);
        let is_python_shebang = !is_python_file
            && regular_mode(&entry.new_mode)
            && read_first_line(cwd, &entry.new_sha).is_some_and(|l| has_python_shebang(&l));
        if !is_python_file && !is_python_shebang {
            continue;
        }

        if allowed_paths.contains(&entry.path) {
            continue;
        }

        let message = if is_python_file {
            "newly added Python file violates ADR-0001 §11 (new Python scripts are prohibited; \
             only a valid .config/python-exceptions.json entry backed by an Accepted \
             project-local ADR can allow it)"
        } else {
            "newly added file with a Python shebang violates ADR-0001 §11 (new Python scripts \
             are prohibited; only a valid .config/python-exceptions.json entry backed by an \
             Accepted project-local ADR can allow it)"
        };
        violations.push(AgViolation::new(AgRuleId::AgPy001, &entry.path, message));
    }
}

fn regular_mode(mode: &str) -> bool {
    mode == "100644" || mode == "100755"
}

/// `.py` / `.pyw` / `.pyi`, case-insensitive.
fn has_python_extension(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.ends_with(".py") || lower.ends_with(".pyw") || lower.ends_with(".pyi")
}

fn resolve_commit(cwd: &Path, base: &str) -> Option<String> {
    git_out(
        cwd,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{base}^{{commit}}"),
        ],
    )
    .ok()
    .map(|s| s.trim().to_string())
}

// ---------------------------------------------------------------------------
// git diff --raw -z parsing (port of `parseRawDiffOutput`)
// ---------------------------------------------------------------------------

fn parse_raw_diff(
    raw: &str,
    diagnostics: &mut Vec<crate::checks::CheckDiagnostic>,
) -> Vec<DiffEntry> {
    let mut entries = Vec::new();
    let mut tokens = raw.split('\0');
    while let Some(header) = tokens.next() {
        if header.is_empty() {
            continue;
        }
        let Some(header) = header.strip_prefix(':') else {
            diagnostics.push(crate::checks::CheckDiagnostic {
                rule_id: AgRuleId::AgPy001.as_str().to_string(),
                message: format!("unexpected `git diff --raw` record header: {header}"),
                required: true,
            });
            return entries;
        };
        let fields: Vec<&str> = header.split(' ').collect();
        let [old_mode, new_mode, old_sha, new_sha, status] = fields.as_slice() else {
            diagnostics.push(crate::checks::CheckDiagnostic {
                rule_id: AgRuleId::AgPy001.as_str().to_string(),
                message: format!("malformed `git diff --raw` header: {header}"),
                required: true,
            });
            return entries;
        };
        let upper = status.to_uppercase();
        // Rename/copy records always carry a score (`R100`, `C75`) and
        // provide the old path followed by the new path.
        let entry = if upper.starts_with('R') || (upper.starts_with('C') && upper.len() > 1) {
            let (Some(previous_path), Some(path)) = (tokens.next(), tokens.next()) else {
                diagnostics.push(crate::checks::CheckDiagnostic {
                    rule_id: AgRuleId::AgPy001.as_str().to_string(),
                    message: format!("incomplete rename/copy record for {status}"),
                    required: true,
                });
                return entries;
            };
            DiffEntry {
                status: status.to_string(),
                path: path.to_string(),
                previous_path: Some(previous_path.to_string()),
                old_sha: old_sha.to_string(),
                new_sha: new_sha.to_string(),
                new_mode: new_mode.to_string(),
                old_mode: old_mode.to_string(),
            }
        } else {
            let Some(path) = tokens.next() else {
                diagnostics.push(crate::checks::CheckDiagnostic {
                    rule_id: AgRuleId::AgPy001.as_str().to_string(),
                    message: format!("incomplete `git diff --raw` record for {status}"),
                    required: true,
                });
                return entries;
            };
            DiffEntry {
                status: status.to_string(),
                path: path.to_string(),
                previous_path: None,
                old_sha: old_sha.to_string(),
                new_sha: new_sha.to_string(),
                new_mode: new_mode.to_string(),
                old_mode: old_mode.to_string(),
            }
        };
        entries.push(entry);
    }
    entries
}

// ---------------------------------------------------------------------------
// Shebang detection (port of `hasPythonShebang`)
// ---------------------------------------------------------------------------

/// Read the first line (at most [`MAX_SHEBANG_BYTES`] bytes) of a blob,
/// streaming so oversized blobs are not buffered.
fn read_first_line(cwd: &Path, sha: &str) -> Option<String> {
    use std::io::Read;
    let mut child = Command::new("git")
        .args(["cat-file", "blob", sha])
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.as_mut()?;
    let mut collected: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 512];
    while collected.len() < MAX_SHEBANG_BYTES {
        let want = (MAX_SHEBANG_BYTES - collected.len()).min(chunk.len());
        match stdout.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    collected.extend_from_slice(&chunk[..pos]);
                    break;
                }
                collected.extend_from_slice(&chunk[..n]);
            }
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Some(
        String::from_utf8_lossy(&collected)
            .trim_end_matches('\r')
            .to_string(),
    )
}

/// Python interpreter name: `python`, `python3`, `python3.13`, `pythonw`,
/// `python3.13t`, `pypy`, `pypy3` — with any path prefix already stripped
/// (port of the `PYTHON_EXECUTABLE` regex).
fn is_python_executable(token: &str) -> bool {
    let name = token.rsplit(['/', '\\']).next().unwrap_or(token);
    let lower = name.to_lowercase();
    // `pythonw` must be tried before `python`.
    for stem in ["pythonw", "python", "pypy"] {
        let Some(rest) = lower.strip_prefix(stem) else {
            continue;
        };
        // Optional free-threading suffix.
        let rest = rest.strip_suffix('t').unwrap_or(rest);
        if rest.is_empty() {
            return true;
        }
        let mut parts = rest.split('.');
        let version_ok = parts
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        return version_ok && parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    }
    false
}

/// Whether the first shebang token is a direct Python interpreter.
fn direct_python_shebang(command: &str) -> bool {
    let tokens = tokenize(command);
    tokens.first().is_some_and(|t| is_python_executable(t))
}

/// `#!/usr/bin/env ...` with env flags, env-var assignments and `-S` /
/// `--split-string` handling (port of the env branch of `hasPythonShebang`).
fn env_python_shebang(command: &str) -> bool {
    let mut tokens = tokenize(command);
    let Some(interpreter) = tokens.first() else {
        return false;
    };
    if interpreter
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(interpreter)
        .to_lowercase()
        != "env"
    {
        return false;
    }
    let mut i = 1;
    while i < tokens.len() {
        let token = tokens[i].clone();
        if token == "--" {
            return tokens.get(i + 1).is_some_and(|t| is_python_executable(t));
        }
        if let Some(rest) = token.strip_prefix("--split-string=") {
            let split = tokenize(rest);
            tokens.splice(i + 1..i + 1, split);
            i += 1;
            continue;
        }
        if token.starts_with("-S") && token.len() > 2 {
            let split = tokenize(&token[2..]);
            tokens.splice(i + 1..i + 1, split);
            i += 1;
            continue;
        }
        if token.starts_with('-') {
            if ENV_FLAGS_WITH_ARG.contains(&token.as_str()) {
                i += 1;
            }
            i += 1;
            continue;
        }
        if is_env_assignment(&token) {
            i += 1;
            continue;
        }
        return is_python_executable(&token);
    }
    false
}

fn is_env_assignment(token: &str) -> bool {
    let Some(eq) = token.find('=') else {
        return false;
    };
    let name = &token[..eq];
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    first_ok
        && name
            .chars()
            .skip(1)
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Shebang command-line tokenization with quoting and backslash escapes
/// (port of `tokenizeShebangCommand`).
fn tokenize(command: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaping = false;
    for ch in command.chars() {
        if escaping {
            current.push(ch);
            escaping = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaping = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            continue;
        }
        if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Python shebang in the first line, tolerating a BOM and a trailing CR.
pub fn has_python_shebang(first_line: &str) -> bool {
    let cleaned = first_line.trim_start_matches('\u{feff}').trim_end();
    let Some(command) = cleaned.strip_prefix("#!") else {
        return false;
    };
    let command = command.trim_start();
    if command.is_empty() {
        return false;
    }
    direct_python_shebang(command) || env_python_shebang(command)
}

// ---------------------------------------------------------------------------
// Exception manifest (fail-closed port of `loadExceptions`)
// ---------------------------------------------------------------------------

/// Load and validate `.config/python-exceptions.json` from the index.
/// Returns the set of paths exempted by fully valid entries; every manifest
/// defect is pushed as an AG-PY-001 violation. A missing manifest is not a
/// defect.
fn load_exceptions(
    snapshot: &crate::index::IndexSnapshot,
    cwd: &Path,
    violations: &mut Vec<AgViolation>,
) -> std::collections::BTreeSet<String> {
    let empty = std::collections::BTreeSet::new();
    let manifest_violation =
        |message: String| AgViolation::new(AgRuleId::AgPy001, MANIFEST_PATH, message);

    // The manifest must be a regular tracked file; a symlink or gitlink is a
    // defect, not an absent manifest.
    let Some(entry) = snapshot.entries.iter().find(|e| e.path == MANIFEST_PATH) else {
        return empty;
    };
    if entry.is_symlink() || entry.is_gitlink() {
        violations.push(manifest_violation(format!(
            "invalid exception manifest file: symlinks are not permitted ({MANIFEST_PATH})"
        )));
        return empty;
    }
    let bytes = match crate::index::read_blob(cwd, &entry.oid) {
        Ok(b) => b,
        Err(e) => {
            violations.push(manifest_violation(format!(
                "unreadable exception manifest ({MANIFEST_PATH}): {e}"
            )));
            return empty;
        }
    };
    let parsed: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            violations.push(manifest_violation(format!(
                "malformed exception manifest ({MANIFEST_PATH}): {e}"
            )));
            return empty;
        }
    };
    let Some(entries) = parsed.get("exceptions").and_then(Value::as_array) else {
        violations.push(manifest_violation(format!(
            "exception manifest must contain an `exceptions` array ({MANIFEST_PATH})"
        )));
        return empty;
    };

    let mut allowed = std::collections::BTreeSet::new();
    for (index, raw) in entries.iter().enumerate() {
        let label = format!("{MANIFEST_PATH}#exceptions[{index}]");
        let entry_violation =
            |message: String| AgViolation::new(AgRuleId::AgPy001, &label, message);
        let Some(map) = raw.as_object() else {
            violations.push(entry_violation(
                "exception entry must be an object".to_string(),
            ));
            continue;
        };
        let field = |name: &str| map.get(name).and_then(Value::as_str);

        let mut paths = Vec::new();
        let mut paths_valid = match raw.get("paths").and_then(Value::as_array) {
            Some(raw_paths) => !raw_paths.is_empty(),
            None => false,
        };
        if let Some(raw_paths) = raw.get("paths").and_then(Value::as_array) {
            for p in raw_paths {
                match p.as_str().and_then(normalize_repo_relative) {
                    Some(norm) => paths.push(norm),
                    None => {
                        paths_valid = false;
                        break;
                    }
                }
            }
        }
        let adr = field("adr")
            .and_then(normalize_repo_relative)
            .filter(|p| is_adr_path(p));
        let reason_ok = field("reason").is_some_and(|s| !s.trim().is_empty());
        let alternatives_ok = field("alternatives").is_some_and(|s| !s.trim().is_empty());
        let sunset_ok = field("sunsetCondition").is_some_and(|s| !s.trim().is_empty());
        if !paths_valid || adr.is_none() || !reason_ok || !alternatives_ok || !sunset_ok {
            violations.push(entry_violation(
                "exception requires valid repo-relative paths[], adr, reason, alternatives, and \
                 sunsetCondition"
                    .to_string(),
            ));
            continue;
        }
        let adr = adr.unwrap_or_default();

        // The referenced ADR must be a regular tracked file (not a symlink)
        // declaring an accepted status.
        let Some(adr_entry) = snapshot.entries.iter().find(|e| e.path == adr) else {
            violations.push(entry_violation(format!(
                "approved ADR file not found: {adr}"
            )));
            continue;
        };
        if adr_entry.is_symlink() || adr_entry.is_gitlink() {
            violations.push(entry_violation(format!(
                "approved ADR file is not a regular file (symlinks are not permitted): {adr}"
            )));
            continue;
        }
        let content = match crate::index::read_blob(cwd, &adr_entry.oid) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => {
                violations.push(entry_violation(format!("unreadable ADR file {adr}: {e}")));
                continue;
            }
        };
        if !is_accepted_adr_content(&content) {
            violations.push(entry_violation(format!(
                "ADR must declare an Accepted/Approved status (e.g. `Status: Accepted`): {adr}"
            )));
            continue;
        }

        allowed.extend(paths);
    }
    allowed
}

/// Repo-relative path without `..` segments, absolute components, or a
/// drive-letter prefix. `None` when the path is not acceptable.
fn normalize_repo_relative(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let slash = trimmed.replace('\\', "/");
    if slash.starts_with('/')
        || (slash.len() >= 2
            && slash.as_bytes()[1] == b':'
            && slash.as_bytes()[0].is_ascii_alphabetic())
    {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in slash.split('/') {
        match segment {
            "" | "." => {}
            ".." => return None,
            s => segments.push(s),
        }
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/"))
}

/// `docs/adr/*.md`, `docs/adrs/*.md`, `adr/*.md`, `adrs/*.md` — exactly one
/// path segment ending in `.md` (port of the `ADR_PATH_PATTERN` regex).
fn is_adr_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    for prefix in ["docs/adr/", "docs/adrs/", "adr/", "adrs/"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            return rest.ends_with(".md") && !rest.contains('/') && rest.len() > 3;
        }
    }
    false
}

/// The inline `Status: …` key (with optional list marker and bold wrapper)
/// and its raw value, from a lowercased line.
fn status_key_value(line: &str) -> Option<String> {
    let mut line = line.trim();
    if let Some(rest) = line
        .strip_prefix('-')
        .or_else(|| line.strip_prefix('*'))
        .or_else(|| line.strip_prefix('+'))
    {
        line = rest.trim_start();
    }
    let line = line.trim_start_matches('*').trim_start();
    let lower = line.to_lowercase();
    for key in ["status", "ステータス", "状態"] {
        if let Some(rest) = lower.strip_prefix(key) {
            let rest = rest.trim_start_matches('*').trim_start();
            let rest = rest.strip_prefix(':').or_else(|| rest.strip_prefix('：'))?;
            return Some(rest.trim().to_string());
        }
    }
    None
}

/// Accepted status in the ADR header (first [`HEADER_SCAN_LINES`] lines):
/// an inline `Status: …` key or a `Status` heading followed by a value.
/// Accepted values: `Accepted`, `Approved`, `承認(済み)`, `採用(済み)`.
fn is_accepted_adr_content(content: &str) -> bool {
    let normalized = content.trim_start_matches('\u{feff}');
    let lines: Vec<&str> = normalized.lines().take(HEADER_SCAN_LINES).collect();
    let accepted_value = |value: &str| -> bool {
        let v = value
            .trim()
            .trim_start_matches(['*', '_', '`'])
            .trim_end_matches(['*', '_', '`'])
            .trim();
        let lower = v.to_lowercase();
        for stem in ["accepted", "approved"] {
            if let Some(rest) = lower.strip_prefix(stem) {
                // Word boundary: `acceptedfoo` is not a status.
                return rest
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric());
            }
        }
        for stem in ["承認済み", "承認済", "承認", "採用済み", "採用済", "採用"] {
            if let Some(rest) = v.strip_prefix(stem) {
                return rest.is_empty()
                    || matches!(
                        rest.chars().next(),
                        Some(' ' | ';' | '；' | '。' | '、' | '(' | '（' | ',' | ':' | '：')
                    );
            }
        }
        false
    };
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        if let Some(value) = status_key_value(line) {
            return accepted_value(&value);
        }
        let hashes = line.chars().take_while(|&c| c == '#').count();
        let is_status_heading = (1..=3).contains(&hashes) && {
            let heading = line.trim_start_matches('#').trim();
            heading.eq_ignore_ascii_case("status") || heading == "ステータス" || heading == "状態"
        };
        if is_status_heading {
            for next in lines.iter().skip(i + 1) {
                let next = next.trim();
                if next.is_empty() {
                    continue;
                }
                if next.starts_with('#') {
                    return false;
                }
                let cleaned = next.trim_start_matches(['-', '*', '+']).trim();
                return accepted_value(cleaned);
            }
            return false;
        }
        i += 1;
    }
    false
}

fn git_out(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("git {:?} failed: {e}", args.first().unwrap_or(&"")))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_extensions_match_case_insensitively() {
        assert!(has_python_extension("a/b.py"));
        assert!(has_python_extension("a/b.PY"));
        assert!(has_python_extension("a/b.pyw"));
        assert!(has_python_extension("a/b.PYI"));
        assert!(!has_python_extension("a/b.py.bak"));
        assert!(!has_python_extension("python.md"));
        assert!(!has_python_extension("script.sh"));
    }

    #[test]
    fn shebang_detects_direct_and_versioned_interpreters() {
        assert!(has_python_shebang("#!/usr/bin/python"));
        assert!(has_python_shebang("#!/usr/bin/python3"));
        assert!(has_python_shebang("#!/usr/local/bin/python3.13"));
        assert!(has_python_shebang("#!/usr/bin/python3.13t"));
        assert!(has_python_shebang("#!/usr/bin/pypy3"));
        assert!(has_python_shebang("#!/usr/bin/pypy3.11"));
        assert!(has_python_shebang("#!/usr/bin/pythonw"));
        assert!(has_python_shebang("\u{feff}#!/usr/bin/env python3"));
        assert!(!has_python_shebang("#!/bin/sh"));
        assert!(!has_python_shebang("#!/usr/bin/env node"));
        assert!(!has_python_shebang("#!/usr/bin/env bash"));
        assert!(!has_python_shebang("#!/usr/bin/ruby"));
        assert!(!has_python_shebang("print('hello')"));
        assert!(!has_python_shebang("#!/usr/bin/pythonista"));
        assert!(!has_python_shebang("#!/usr/bin/env pythonista"));
    }

    #[test]
    fn shebang_detects_env_flags_and_assignments() {
        assert!(has_python_shebang("#!/usr/bin/env -S python3"));
        assert!(has_python_shebang("#!/usr/bin/env -S python3 -tt"));
        assert!(has_python_shebang("#!/usr/bin/env -S python3.13t -X utf8"));
        assert!(has_python_shebang(
            "#!/usr/bin/env PYTHONIOENCODING=utf-8 python3"
        ));
        assert!(has_python_shebang("#!/usr/bin/env -u PATH python3"));
        assert!(has_python_shebang("#!/usr/bin/env --split-string=python3"));
        assert!(has_python_shebang("#!/usr/bin/env -Spython3"));
        assert!(has_python_shebang("#!/usr/bin/env -- python3"));
        assert!(!has_python_shebang("#!/usr/bin/env -S node"));
        assert!(!has_python_shebang("#!/usr/bin/env PYTHONPATH=x node"));
        assert!(!has_python_shebang(
            "#!/usr/bin/env PYTHONUNBUFFERED=1 node index.js"
        ));
    }

    #[test]
    fn repo_relative_paths_are_normalized_or_rejected() {
        assert_eq!(
            normalize_repo_relative("docs/./a\\b.py"),
            Some("docs/a/b.py".to_string())
        );
        assert_eq!(normalize_repo_relative("../etc/passwd"), None);
        assert_eq!(normalize_repo_relative("/abs/path.py"), None);
        assert_eq!(normalize_repo_relative("C:/abs.py"), None);
        assert_eq!(normalize_repo_relative("a/../../b.py"), None);
        assert_eq!(normalize_repo_relative("  "), None);
        assert_eq!(
            normalize_repo_relative("a/./b.py"),
            Some("a/b.py".to_string())
        );
    }

    #[test]
    fn adr_paths_are_validated() {
        assert!(is_adr_path("docs/adr/ADR-0100.md"));
        assert!(is_adr_path("adr/decision.md"));
        assert!(is_adr_path("docs/adrs/0001-x.md"));
        assert!(!is_adr_path("docs/adr/sub/dir.md"));
        assert!(!is_adr_path("docs/adr/not-md.txt"));
        assert!(!is_adr_path("adr/../adr/x.md"));
        assert!(!is_adr_path("src/adr/x.md"));
    }

    #[test]
    fn accepted_adr_statuses_are_recognized() {
        assert!(is_accepted_adr_content("# ADR\n\nStatus: Accepted\n"));
        assert!(is_accepted_adr_content("# ADR\n\nStatus: Approved\n"));
        assert!(is_accepted_adr_content("# ADR\n\nStatus: 承認済み\n"));
        assert!(is_accepted_adr_content("# ADR\n\nステータス: 承認済\n"));
        assert!(is_accepted_adr_content("- **Status**: Accepted\n"));
        assert!(is_accepted_adr_content("# Status\n\nAccepted\n"));
        assert!(!is_accepted_adr_content("# ADR\n\nStatus: Draft\n"));
        assert!(!is_accepted_adr_content("# ADR\n\nStatus: Proposed\n"));
        assert!(!is_accepted_adr_content("# ADR\n\nStatus: 承認待ち\n"));
        assert!(!is_accepted_adr_content("# ADR\n\n"));
        assert!(!is_accepted_adr_content("# ADR\n\nStatus: acceptedfoo\n"));
    }

    #[test]
    fn raw_diff_parses_add_modify_and_rename_records() {
        let raw = ":000000 100644 0000000000000000000000000000000000000000 1234567890123456789012345678901234567890 A\0new.py\0\
                   :100644 100644 1234567890123456789012345678901234567890 1234567890123456789012345678901234567890 M\0old.py\0\
                   :100644 100644 1234567890123456789012345678901234567890 2234567890123456789012345678901234567890 R100\0old.txt\0new.py\0";
        let mut diagnostics = Vec::new();
        let entries = parse_raw_diff(raw, &mut diagnostics);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].status, "A");
        assert_eq!(entries[0].path, "new.py");
        assert!(entries[1].previous_path.is_none());
        assert_eq!(entries[2].status, "R100");
        assert_eq!(entries[2].previous_path.as_deref(), Some("old.txt"));
        assert_eq!(entries[2].path, "new.py");
    }

    #[test]
    fn malformed_raw_diff_fails_closed() {
        let mut diagnostics = Vec::new();
        let entries = parse_raw_diff("not-a-header\0x\0", &mut diagnostics);
        assert!(entries.is_empty());
        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].required);
    }

    #[test]
    fn temp_repo_staged_python_is_flagged_and_exceptions_apply() {
        let dir = std::env::temp_dir().join(format!("guard-py-{}-e2e", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);

        // Base commit with an existing Python file and an accepted ADR.
        std::fs::write(dir.join("existing.py"), "print('x')\n").unwrap();
        std::fs::create_dir_all(dir.join("docs/adr")).unwrap();
        std::fs::write(
            dir.join("docs/adr/ADR-9001.md"),
            "# ADR-9001: allow scripts/bootstrap.py\n\nStatus: Accepted\n",
        )
        .unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--no-verify", "-m", "base"]);
        let base = git_out(&dir, &["rev-parse", "HEAD"])
            .unwrap()
            .trim()
            .to_string();

        let snapshot = || crate::index::load_snapshot(&dir).unwrap();
        let run = |snapshot: &crate::index::IndexSnapshot| {
            let (violations, diagnostics) = check(snapshot, &dir, Some(&base), true);
            (violations, diagnostics)
        };

        // Modified existing Python (M) and a Markdown document pass.
        std::fs::write(dir.join("existing.py"), "print('y')\n").unwrap();
        std::fs::write(dir.join("python-notes.md"), "mentions python\n").unwrap();
        git(&dir, &["add", "-A"]);
        let (violations, diagnostics) = run(&snapshot());
        assert!(violations.is_empty(), "{violations:?}");
        assert!(diagnostics.is_empty(), "{diagnostics:?}");

        // New Python via extension, shebang, and non-Python→Python rename.
        std::fs::write(dir.join("new.py"), "print('n')\n").unwrap();
        std::fs::write(dir.join("tool"), "#!/usr/bin/env -S python3\n").unwrap();
        std::fs::rename(dir.join("python-notes.md"), dir.join("renamed.py")).unwrap();
        git(&dir, &["add", "-A"]);
        let (violations, diagnostics) = run(&snapshot());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let files: std::collections::BTreeSet<_> =
            violations.iter().map(|v| v.file.as_str()).collect();
        assert_eq!(
            files,
            std::collections::BTreeSet::from(["new.py", "renamed.py", "tool"]),
            "{violations:?}"
        );
        assert!(violations.iter().all(|v| v.rule_id == AgRuleId::AgPy001));

        // A valid exception manifest exempts exactly the declared path.
        std::fs::create_dir_all(dir.join(".config")).unwrap();
        std::fs::write(
            dir.join(".config/python-exceptions.json"),
            r#"{"exceptions":[{"paths":["new.py"],"adr":"docs/adr/ADR-9001.md","reason":"r","alternatives":"a","sunsetCondition":"s"}]}"#,
        )
        .unwrap();
        git(&dir, &["add", "-A"]);
        let (violations, diagnostics) = run(&snapshot());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        let files: Vec<_> = violations.iter().map(|v| v.file.as_str()).collect();
        assert_eq!(files, vec!["renamed.py", "tool"], "{violations:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn git(dir: &Path, args: &[&str]) {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(dir)
                .status()
                .unwrap()
                .success(),
            "git {args:?} failed"
        );
    }
}
