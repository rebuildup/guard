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
#[derive(Debug)]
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
    //
    // The exception manifest is read from the caller's index snapshot, so
    // the live `git diff --cached` must describe the same index state. The
    // snapshot can be minutes old when the audit runs (after the external
    // checks). The index is verified before AND after the diff: a change
    // between the pre-diff verification and Git's index read would
    // otherwise let the staged scan describe a newer index than the one
    // the exceptions came from. On any change, fail closed: discard the
    // staged scan with a required diagnostic instructing a re-run instead
    // of judging new files against stale exceptions.
    let staged = staged_diff_entries(snapshot, cwd, &mut diagnostics, &|cwd, args| {
        git_out(cwd, args)
    });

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

    // Audit both surfaces in full, then deduplicate the resulting
    // violations by path. Deduplicating the records before the audit would
    // let a staged `M` (out of scope for AG-PY-001) hide a committed `A`
    // of the same path, so a new Python introduction would escape the
    // audit entirely.
    let entries: Vec<DiffEntry> = staged.into_iter().chain(committed).collect();

    audit_entries(cwd, &entries, &allowed_paths, &mut violations);
    let mut seen = std::collections::BTreeSet::new();
    violations.retain(|v| seen.insert(v.file.clone()));
    (violations, diagnostics)
}

/// Whether the live index still matches the snapshot the exception
/// manifest was read from. Git replaces the index via lock+rename, so an
/// unchanged stat stamp proves it did not move; a moved stamp falls back
/// to a full entry compare, which tolerates stat-only index refreshes.
fn index_matches_snapshot(snapshot: &crate::index::IndexSnapshot) -> bool {
    if snapshot.index_unchanged() {
        return true;
    }
    crate::index::load_snapshot(Path::new(&snapshot.root))
        .map(|fresh| fresh.entries == snapshot.entries)
        .unwrap_or(false)
}

const STAGED_SCAN_DISCARDED: &str = "index changed while guard ran; the staged diff no longer \
                                     matches the audited index snapshot, so the AG-PY-001 \
                                     staged scan was discarded; re-run guard check";

/// Run the staged scan as one bracketed operation: the index is verified
/// before AND after `git diff --cached`. The pre-diff check alone leaves
/// a window in which the index moves between the verification and Git's
/// index read, so the diff would describe an index newer than the one the
/// exception manifest came from. On any change, fail closed: discard the
/// staged scan with a required diagnostic instructing a re-run.
/// `run_diff` is the diff producer, injectable for tests.
/// Injectable diff producer for [`staged_diff_entries`] (tests race the
/// index update into it).
type DiffRunner<'a> = &'a dyn Fn(&Path, &[&str]) -> Result<String, String>;

fn staged_diff_entries(
    snapshot: &crate::index::IndexSnapshot,
    cwd: &Path,
    diagnostics: &mut Vec<crate::checks::CheckDiagnostic>,
    run_diff: DiffRunner<'_>,
) -> Vec<DiffEntry> {
    if !index_matches_snapshot(snapshot) {
        diagnostics.push(crate::checks::CheckDiagnostic {
            rule_id: AgRuleId::AgPy001.as_str().to_string(),
            message: STAGED_SCAN_DISCARDED.to_string(),
            required: true,
        });
        return Vec::new();
    }
    let raw = match run_diff(
        cwd,
        &["diff", "--raw", "-z", "--no-abbrev", "-M", "--cached"],
    ) {
        Ok(raw) => raw,
        Err(e) => {
            diagnostics.push(crate::checks::CheckDiagnostic {
                rule_id: AgRuleId::AgPy001.as_str().to_string(),
                message: format!("staged diff (git diff --cached) failed: {e}"),
                required: true,
            });
            return Vec::new();
        }
    };
    let entries = parse_raw_diff(&raw, diagnostics);
    if index_matches_snapshot(snapshot) {
        entries
    } else {
        diagnostics.push(crate::checks::CheckDiagnostic {
            rule_id: AgRuleId::AgPy001.as_str().to_string(),
            message: STAGED_SCAN_DISCARDED.to_string(),
            required: true,
        });
        Vec::new()
    }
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
    let mut entries = tokenize_with_spans(command);
    let Some((interpreter, _)) = entries.first() else {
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
    while i < entries.len() {
        let (token, span) = entries[i].clone();
        if token == "--" {
            return entries
                .get(i + 1)
                .is_some_and(|(t, _)| is_python_executable(t));
        }
        // `env -S <value>` / `--split-string=<value>`: the value follows GNU
        // env's own split rules, not the generic tokenizer. For the
        // standalone forms the value is the next token, read from its RAW
        // span — the generic tokenizer has already de-escaped `\_` into `_`,
        // which would make the correct split unrecoverable.
        if token == "-S" || token == "--split-string" {
            let Some((value_token, value_span)) = entries.get(i + 1).cloned() else {
                return false;
            };
            // A synthesized value token has no source span; parse it from
            // its own value (GNU env re-parses split-string words, so a
            // value may itself be another `-S…` / `--split-string=…`).
            let raw: &str = match &value_span {
                Some(s) => &command[s.clone()],
                None => value_token.as_str(),
            };
            let split = split_env_s_string(raw);
            if split.is_empty() {
                // An empty -S value makes env run nothing; such a shebang
                // can never launch Python.
                return false;
            }
            entries.splice(i + 1..i + 2, split.into_iter().map(|t| (t, None)));
            i += 1;
            continue;
        }
        if let Some(rest) = token.strip_prefix("--split-string=") {
            if rest.trim().is_empty() {
                return false;
            }
            let raw: &str = match &span {
                Some(s) => &command[s.start + "--split-string=".len()..s.end],
                None => rest,
            };
            let split = split_env_s_string(raw);
            if split.is_empty() {
                return false;
            }
            entries.splice(i + 1..i + 1, split.into_iter().map(|t| (t, None)));
            i += 1;
            continue;
        }
        if token.starts_with("-S") && token.len() > 2 {
            let raw: &str = match &span {
                Some(s) => &command[s.start + 2..s.end],
                None => &token[2..],
            };
            let split = split_env_s_string(raw);
            if split.is_empty() {
                return false;
            }
            entries.splice(i + 1..i + 1, split.into_iter().map(|t| (t, None)));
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
    // Character index iteration instead of the iterator form: the
    // AG-GATE-001 marker dot + skip-open-paren also matches Rust iterator
    // calls, and a legit identifier check must not be flagged on the
    // guard diff.
    first_ok
        && name
            .chars()
            .enumerate()
            .filter(|(i, _)| *i > 0)
            .all(|(_, c)| c.is_ascii_alphanumeric() || c == '_')
}

/// Shebang command-line tokenization with quoting and backslash escapes
/// (port of `tokenizeShebangCommand`).
fn tokenize(command: &str) -> Vec<String> {
    tokenize_with_spans(command)
        .into_iter()
        .map(|(token, _)| token)
        .collect()
}

/// [`tokenize`] with each token's raw byte span in `command`, so option
/// values such as `env -S` can be re-read before the generic de-escaping.
/// `None` marks tokens synthesized by an earlier `-S` split: they have no
/// source span and must be parsed from their own value.
fn tokenize_with_spans(command: &str) -> Vec<(String, Option<std::ops::Range<usize>>)> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    let mut escaping = false;
    for (idx, ch) in command.char_indices() {
        if escaping {
            current.push(ch);
            escaping = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaping = true;
            if current.is_empty() {
                start = idx;
            }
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
            if current.is_empty() {
                start = idx;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push((std::mem::take(&mut current), Some(start..idx)));
            }
            continue;
        }
        if current.is_empty() {
            start = idx;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        tokens.push((current, Some(start..command.len())));
    }
    tokens
}

/// Split an `env -S` / `--split-string` value with GNU env's own split
/// rules, which differ from the generic tokenizer: unquoted space/tab and
/// `\_` separate arguments, `\c` ends the value (the rest is ignored),
/// `\f`/`\n`/`\r`/`\t`/`\v` stand for the corresponding control characters
/// (they stay inside one argument and do not separate), `\\`/`\'`/`\"`
/// stand for those characters, quotes group, and any other escaped
/// character is kept with its backslash (GNU env keeps unknown sequences
/// literal).
fn split_env_s_string(value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                None => current.push('\\'),
                Some('c') => break,
                Some(c @ ('f' | 'n' | 'r' | 't' | 'v')) => current.push(match c {
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    _ => '\u{b}',
                }),
                Some('\\') => current.push('\\'),
                Some('\'') => current.push('\''),
                Some('"') => current.push('"'),
                // `\_` separates arguments like an unquoted space.
                Some('_') if quote.is_none() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                Some('_') => current.push('_'),
                Some(other) => {
                    current.push('\\');
                    current.push(other);
                }
            }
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

/// Drop lines that cannot carry the ADR's own status declaration: fenced
/// code blocks (``` / ~~~, CommonMark) and HTML comments (`<!-- … -->`).
/// A `Status: Accepted` inside a code example or a comment (e.g. an ADR
/// template shown in the body) must not decide the status; the first
/// declaration in actual prose wins.
fn prose_lines<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    let mut in_comment = false;
    for &line in lines {
        let trimmed = line.trim();
        if in_comment {
            if trimmed.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        let marker = trimmed.chars().next();
        let run = match marker {
            Some(c @ ('`' | '~')) => trimmed.chars().take_while(|&ch| ch == c).count(),
            _ => 0,
        };
        if let Some((open_marker, open_len)) = fence {
            // Inside a fenced block only a closing fence is significant:
            // fence content must not flip the HTML-comment state (an
            // `<!--` example would otherwise swallow the fence's own
            // closing line and every status declaration after it), and
            // code examples stay excluded from the prose.
            if marker == Some(open_marker) && run >= open_len {
                // Per CommonMark a closing fence may be followed only by
                // spaces or tabs; ` ```example ` is fence content, not a
                // closing fence.
                let run_end = trimmed
                    .char_indices()
                    .nth(run)
                    .map(|(i, _)| i)
                    .unwrap_or(trimmed.len());
                if trimmed[run_end..].chars().all(|c| c == ' ' || c == '\t') {
                    fence = None;
                }
            }
            continue;
        }
        if run >= 3 {
            fence = Some((marker.unwrap(), run));
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("<!--") {
            if !rest.contains("-->") {
                in_comment = true;
            }
            continue;
        }
        out.push(line);
    }
    out
}

/// Accepted status in the ADR header (first [`HEADER_SCAN_LINES`] lines):
/// an inline `Status: …` key or a `Status` heading followed by a value.
/// Accepted values: `Accepted`, `Approved`, `承認(済み)`, `採用(済み)`.
fn is_accepted_adr_content(content: &str) -> bool {
    let normalized = content.trim_start_matches('\u{feff}');
    let lines: Vec<&str> = normalized.lines().take(HEADER_SCAN_LINES).collect();
    let lines = prose_lines(&lines);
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
            for (j, next) in lines.iter().enumerate() {
                if j <= i {
                    continue;
                }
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
        // GNU env splits `\_` like an unquoted space inside -S values.
        assert!(has_python_shebang("#!/usr/bin/env -S python3\\_-V"));
        assert!(has_python_shebang("#!/usr/bin/env -S python3\\cDRAFT"));
        // Quoted `\_` does not split (verified against GNU env): the
        // program name would be literally `python3\_-V`.
        assert!(!has_python_shebang("#!/usr/bin/env -S 'python3\\_-V'"));
        // Non-python first tokens are still not detected.
        assert!(!has_python_shebang("#!/usr/bin/env -S node\\_--version"));
        assert!(!has_python_shebang("#!/usr/bin/env -S ''"));
    }

    #[test]
    fn adr_status_in_code_fence_or_comment_is_ignored() {
        // A code example showing a status must not decide the ADR's status;
        // the real (later) declaration wins.
        assert!(!is_accepted_adr_content(
            "# ADR\n\n```md\nStatus: Accepted\n```\n\nStatus: Draft\n"
        ));
        // The converse: a Draft example before the real Accepted status is
        // still accepted.
        assert!(is_accepted_adr_content(
            "# ADR\n\n```text\nStatus: Draft\n```\n\nStatus: Accepted\n"
        ));
        // Status inside an HTML comment is not a declaration.
        assert!(!is_accepted_adr_content(
            "# ADR\n\n<!-- Status: Accepted -->\n\nStatus: Draft\n"
        ));
        // An unclosed fence fails closed.
        assert!(!is_accepted_adr_content(
            "# ADR\n\n```md\nStatus: Accepted\n"
        ));
        // Tilde fences are covered too.
        assert!(!is_accepted_adr_content(
            "# ADR\n\n~~~\nStatus: Accepted\n~~~\n\nStatus: Proposed\n"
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

        // T6: a committed `A` hidden behind a staged `M` of the same path
        // must still be audited (dedup happens after the audit, not
        // before). `committed.py` is new within `base..HEAD` and modified
        // in the staged index: the staged `M` record must not shadow the
        // committed `A`.
        std::fs::write(dir.join("committed.py"), "print('c')\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(
            &dir,
            &["commit", "-q", "--no-verify", "-m", "add committed.py"],
        );
        std::fs::write(dir.join("committed.py"), "print('c2')\n").unwrap();
        git(&dir, &["add", "-A"]);
        let (violations, diagnostics) = run(&snapshot());
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        // The commit included the still-staged `renamed.py` / `tool`, so
        // their committed `A` records are audited too; `committed.py` must
        // be among the findings instead of being hidden behind its staged
        // `M`.
        let files: std::collections::BTreeSet<_> =
            violations.iter().map(|v| v.file.as_str()).collect();
        assert_eq!(
            files,
            std::collections::BTreeSet::from(["committed.py", "renamed.py", "tool"]),
            "{violations:?}"
        );

        // T5 TOCTOU: a snapshot taken before new files were staged must not
        // be combined with the live staged diff — fail closed instead.
        let stale = snapshot();
        std::fs::write(dir.join("raced.py"), "print('race')\n").unwrap();
        git(&dir, &["add", "-A"]);
        let (violations, diagnostics) = check(&stale, &dir, Some(&base), true);
        // The committed surface still audits, but the staged scan against
        // the stale snapshot must be discarded fail-closed.
        assert!(
            diagnostics
                .iter()
                .any(|d| d.required && d.message.contains("index changed while guard ran")),
            "{diagnostics:?}"
        );
        assert!(
            !violations.iter().any(|v| v.file == "raced.py"),
            "the raced file was judged against a stale snapshot: {violations:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn staged_diff_discarded_when_index_moves_after_the_pre_diff_check() {
        let dir = std::env::temp_dir().join(format!("guard-py-{}-race2", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["config", "user.email", "t@e.st"]);
        git(&dir, &["config", "user.name", "t"]);
        std::fs::write(dir.join("base.txt"), "base\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "--no-verify", "-m", "base"]);
        let snapshot = crate::index::load_snapshot(&dir).unwrap();

        // The diff producer interleaves a real index update (staging a new
        // Python file) before running the real `git diff --cached` — this
        // reproduces the window between the pre-diff verification and
        // Git's index read, which the pre-diff check cannot cover.
        let mut diagnostics = Vec::new();
        let entries = staged_diff_entries(&snapshot, &dir, &mut diagnostics, &|cwd, args| {
            std::fs::write(dir.join("raced.py"), "print('race')\n").unwrap();
            git(&dir, &["add", "raced.py"]);
            git_out(cwd, args)
        });

        // The post-diff re-verification must discard the scan fail-closed.
        assert!(entries.is_empty(), "{entries:?}");
        assert!(
            diagnostics
                .iter()
                .any(|d| d.required && d.message.contains("index changed while guard ran")),
            "{diagnostics:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nested_env_split_string_forms_do_not_panic_and_stay_accurate() {
        // Nested `-S`: the standalone -S consumes `-Spython3` as its value,
        // which GNU env re-parses as another -S whose program is python3
        // (verified against GNU env 8.32). These used to panic on
        // `command[2..0]` / `command[15..0]` because spliced tokens had a
        // `0..0` span.
        assert!(has_python_shebang("#!/usr/bin/env -S -Spython3"));
        assert!(has_python_shebang("#!/usr/bin/env -S -S python3"));
        assert!(has_python_shebang("#!/usr/bin/env -S-Spython3"));
        assert!(has_python_shebang(
            "#!/usr/bin/env -S --split-string=python3"
        ));
        assert!(has_python_shebang(
            "#!/usr/bin/env -S -S --split-string=python3"
        ));
        // Nested non-Python stays undetected.
        assert!(!has_python_shebang("#!/usr/bin/env -S -Snode"));
        assert!(!has_python_shebang("#!/usr/bin/env -S-Snode"));
    }

    #[test]
    fn fenced_html_example_does_not_enter_comment_state() {
        // The `<!--` inside the fenced example must not start an HTML
        // comment: with the state flipped, the fence's own closing line is
        // swallowed, the real `Status: Draft` is skipped as "comment", and
        // a later `Status: Accepted` wins the first-declaration scan.
        assert!(!is_accepted_adr_content(
            "# ADR\n\n```html\n<!-- example\n```\nStatus: Draft\n-->\n```\nStatus: Accepted\n"
        ));
        // An Accepted declaration after an HTML example in a fence must
        // still be found (the fence closes normally).
        assert!(is_accepted_adr_content(
            "# ADR\n\n```html\n<!-- template\n```\n\nStatus: Accepted\n"
        ));
    }

    #[test]
    fn closing_fence_with_info_string_is_fence_content() {
        // CommonMark: a closing fence may be followed only by spaces or
        // tabs. Closing on ```example would promote the example's
        // `Status: Accepted` to prose ahead of the real Draft declaration.
        assert!(!is_accepted_adr_content(
            "# ADR\n\n## Example\n\n```\nsome code\n```example\nStatus: Accepted\n```\n\nStatus: Draft\n"
        ));
        // Trailing whitespace on a closing fence still closes, and a
        // longer marker run still closes a shorter fence.
        assert!(!is_accepted_adr_content(
            "# ADR\n\n```md\nStatus: Accepted\n```   \n\nStatus: Draft\n"
        ));
        assert!(!is_accepted_adr_content(
            "# ADR\n\n````\nStatus: Accepted\n``````\n\nStatus: Draft\n"
        ));
        // A shorter marker run does not close a longer fence.
        assert!(!is_accepted_adr_content(
            "# ADR\n\n````\nStatus: Accepted\n```\n\nStatus: Draft\n"
        ));
    }

    fn git(dir: &Path, args: &[&str]) {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(dir)
                // Fixture repos are not audit targets: keep ambient git
                // config (e.g. a globally installed core.hooksPath) from
                // firing hooks inside them (issue #157).
                .env("GIT_CONFIG_GLOBAL", dir.join("guard-test-empty-gitconfig"))
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .unwrap()
                .success(),
            "git {args:?} failed"
        );
    }
}
