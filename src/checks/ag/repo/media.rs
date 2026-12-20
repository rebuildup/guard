//! Durable media asset format contract (AG-MEDIA-001,
//! `evidence-and-media-lifecycle.md` §3).
//!
//! Tracked `.png` / `.bmp` / `.tif` / `.tiff` / `.gif` raster assets are
//! denied by default; the durable formats are `.webp` / `.svg` / `.avif`
//! (images) and `.mp4` / `.webm` (video). A denylisted asset is allowed only
//! when `.config/media-exceptions.json` lists it explicitly (exact `path` or
//! `prefix`) with a non-empty `reason`.
//!
//! Semantics mirror the normative gate implementation
//! (`aude-skills/checks/gates/check-media-assets.mts`): the config must be a
//! JSON object, `maxImageBytes` / `maxVideoBytes` when present must be
//! positive integers, and each `exceptions` entry requires a non-empty
//! `path` or `prefix` plus a non-empty `reason`. A config that the
//! normative loader would reject grants no exemptions (fail closed): the
//! malformed file is reported as a required diagnostic under AG-MEDIA-001
//! and every denylisted asset violates.
//!
//! Per issue #119 scope, size limits (512 KiB image / 5 MiB video) are
//! validated as above but not enforced. AG-MEDIA-001 is not
//! waiver-eligible — the media-exceptions file is the only exemption route.

use super::{AgRuleId, AgViolation, AuditOutcome, read_index_text};
use crate::index::IndexSnapshot;
use serde_json::Value;
use std::path::Path;

const EXCEPTIONS_PATH: &str = ".config/media-exceptions.json";

/// Extensions denied by default (lowercase, without the dot), mirroring
/// `DISALLOWED_IMAGE_EXTS` in the normative gate implementation.
const DISALLOWED_EXTS: &[&str] = &["png", "bmp", "tif", "tiff", "gif"];

/// Replacement suggestion per denied extension (`check-media-assets.mts`).
fn suggested_formats(ext: &str) -> &'static str {
    if ext == "gif" {
        ".mp4 / .webm (or .webp)"
    } else {
        ".webp or .svg"
    }
}

/// One explicit media exception from `.config/media-exceptions.json`.
struct MediaException {
    path: Option<String>,
    prefix: Option<String>,
}

/// Normalize a path the way the normative implementation does: backslashes
/// to `/`, leading `./` stripped.
fn normalize_rel_path(p: &str) -> String {
    p.replace('\\', "/").trim_start_matches("./").to_string()
}

impl MediaException {
    fn matches(&self, rel_path: &str) -> bool {
        self.path.as_deref() == Some(rel_path)
            || self
                .prefix
                .as_deref()
                .is_some_and(|prefix| rel_path.starts_with(prefix))
    }
}

/// Load and validate `.config/media-exceptions.json` from the index.
/// `Err(message)` means the file exists but the normative loader would
/// reject it (fail closed: no exemptions apply).
fn load_exceptions(snapshot: &IndexSnapshot, cwd: &Path) -> Result<Vec<MediaException>, String> {
    match read_index_text(snapshot, cwd, EXCEPTIONS_PATH) {
        // Absent from the index: the default policy (no exceptions).
        None => Ok(Vec::new()),
        Some(Err(e)) => Err(e),
        Some(Ok(text)) => parse_exceptions_text(&text),
    }
}

/// Parse and validate the exception config text with the normative
/// `check-media-assets.mts` semantics.
fn parse_exceptions_text(text: &str) -> Result<Vec<MediaException>, String> {
    let value: Value = serde_json::from_str(text)
        .map_err(|e| format!("{EXCEPTIONS_PATH} is not valid JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| format!("{EXCEPTIONS_PATH} must be a JSON object"))?;

    // The normative loader rejects the whole file when the size limits are
    // present but not positive integers, so such a file grants no
    // exemptions here either (guard validates but does not enforce sizes).
    // The normative loader sees JSON numbers as JS `Number`s and checks
    // `Number.isInteger(n) && n > 0`, so an integral float literal like
    // `524288.0` is valid. `as_u64()` returns `None` for any float-backed
    // `Number` and would reject such a config, voiding every exemption.
    // Compare via `as_f64` instead.
    for field in ["maxImageBytes", "maxVideoBytes"] {
        if let Some(v) = obj.get(field)
            && v.as_f64().is_none_or(|n| n.fract() != 0.0 || n <= 0.0)
        {
            return Err(format!(
                "{EXCEPTIONS_PATH}: {field} must be a positive integer"
            ));
        }
    }

    let mut exceptions = Vec::new();
    let Some(list) = obj.get("exceptions") else {
        return Ok(exceptions);
    };
    let list = list
        .as_array()
        .ok_or_else(|| format!("{EXCEPTIONS_PATH}: exceptions must be an array"))?;
    for item in list {
        let item = item
            .as_object()
            .ok_or_else(|| format!("{EXCEPTIONS_PATH}: each exception must be an object"))?;
        let field_str = |name: &str| -> Option<String> {
            item.get(name)
                .and_then(Value::as_str)
                .map(|s| normalize_rel_path(s.trim()))
                .filter(|s| !s.is_empty())
        };
        let path = field_str("path");
        let prefix = field_str("prefix");
        if path.is_none() && prefix.is_none() {
            return Err(format!(
                "{EXCEPTIONS_PATH}: exception requires non-empty path or prefix"
            ));
        }
        let reason = item
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if reason.is_empty() {
            return Err(format!(
                "{EXCEPTIONS_PATH}: exception requires non-empty reason"
            ));
        }
        exceptions.push(MediaException { path, prefix });
    }
    Ok(exceptions)
}

/// AG-MEDIA-001: flag every tracked denylisted raster asset that is not
/// explicitly allowed by `.config/media-exceptions.json` with a reason.
pub fn check(snapshot: &IndexSnapshot, cwd: &Path, out: &mut AuditOutcome) -> Vec<AgViolation> {
    let exceptions = match load_exceptions(snapshot, cwd) {
        Ok(exceptions) => exceptions,
        Err(message) => {
            // Fail closed: the config exists but is malformed, so no
            // exemption applies and the defect itself is reported.
            out.push_diagnostic(AgRuleId::AgMedia001, message);
            Vec::new()
        }
    };

    let mut violations = Vec::new();
    for entry in &snapshot.entries {
        if entry.is_symlink() || entry.is_gitlink() {
            continue;
        }
        let file_name = entry.path.rsplit('/').next().unwrap_or(&entry.path);
        let Some((_, ext)) = file_name.rsplit_once('.') else {
            continue;
        };
        let ext = ext.to_ascii_lowercase();
        if !DISALLOWED_EXTS.contains(&ext.as_str()) {
            continue;
        }
        let normalized = normalize_rel_path(&entry.path);
        if exceptions.iter().any(|e| e.matches(&normalized)) {
            continue;
        }
        violations.push(AgViolation::new(
            AgRuleId::AgMedia001,
            &entry.path,
            format!(
                "disallowed media format `.{ext}`; convert to {} or declare an \
                 explicit exception with a reason in {EXCEPTIONS_PATH}",
                suggested_formats(&ext),
            ),
        ));
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exceptions_from(value: Value) -> Result<Vec<MediaException>, String> {
        parse_exceptions_text(&serde_json::to_string(&value).unwrap())
    }

    #[test]
    fn integral_float_limits_are_accepted_like_number_is_integer() {
        assert!(exceptions_from(json!({ "maxImageBytes": 524288.0 })).is_ok());
        assert!(exceptions_from(json!({ "maxVideoBytes": 5242880.0 })).is_ok());
        assert!(exceptions_from(json!({ "maxImageBytes": 524288.5 })).is_err());
        assert!(exceptions_from(json!({ "maxVideoBytes": -1.0 })).is_err());
        assert!(exceptions_from(json!({ "maxImageBytes": 0.0 })).is_err());
    }

    #[test]
    fn valid_config_parses() {
        let exceptions = exceptions_from(json!({
            "maxImageBytes": 524288,
            "maxVideoBytes": 5242880,
            "exceptions": [{ "prefix": "tests/fixtures/golden/", "reason": "lossless golden fixtures" }]
        }))
        .unwrap();
        assert_eq!(exceptions.len(), 1);
        assert!(exceptions[0].matches("tests/fixtures/golden/logo.png"));
        assert!(!exceptions[0].matches("tests/fixtures/other/logo.png"));
    }

    #[test]
    fn path_entries_match_exactly() {
        let exceptions =
            exceptions_from(json!({ "exceptions": [{ "path": "docs/img.png", "reason": "r" }] }))
                .unwrap();
        assert!(exceptions[0].matches("docs/img.png"));
        assert!(!exceptions[0].matches("docs/img.png.bak"));
        assert!(!exceptions[0].matches("docs/sub/img.png"));
    }

    #[test]
    fn entries_without_reason_or_target_are_rejected() {
        assert!(exceptions_from(json!({ "exceptions": [{ "prefix": "a/" }] })).is_err());
        assert!(exceptions_from(json!({ "exceptions": [{ "reason": "r" }] })).is_err());
        assert!(
            exceptions_from(json!({ "exceptions": [{ "prefix": "", "reason": "r" }] })).is_err()
        );
        assert!(
            exceptions_from(json!({ "exceptions": [{ "prefix": "a/", "reason": " " }] })).is_err()
        );
        assert!(exceptions_from(json!({ "exceptions": ["not-an-object"] })).is_err());
        assert!(exceptions_from(json!({ "exceptions": {} })).is_err());
    }

    #[test]
    fn malformed_limits_and_shapes_are_rejected() {
        assert!(exceptions_from(json!({ "maxImageBytes": 0 })).is_err());
        assert!(exceptions_from(json!({ "maxVideoBytes": -1 })).is_err());
        assert!(exceptions_from(json!({ "maxImageBytes": "big" })).is_err());
        assert!(exceptions_from(json!([])).is_err());
        assert!(exceptions_from(json!("nope")).is_err());
        assert!(exceptions_from(json!({ "exceptions": [] })).is_ok());
    }

    #[test]
    fn paths_are_normalized() {
        let exceptions = exceptions_from(
            json!({ "exceptions": [{ "prefix": ".\\tests\\golden\\", "reason": "r" }] }),
        )
        .unwrap();
        assert!(exceptions[0].matches("tests/golden/x.png"));
    }
}
