//! Repo-committed baseline of accepted external-tool findings.
//!
//! `.guard/baseline.json` (tracked in the Git index) enumerates findings that
//! predate guard adoption. A finding that matches a baseline entry exactly —
//! rule, path, tool code, and message — is reported as accepted debt instead
//! of a violation, so existing lint debt does not block commits while every
//! new finding still fails. Baseline entries only cover external adapter
//! findings; built-in structural checks can never be baselined.
//!
//! The file is an observable input to every external check: editing it
//! invalidates the conformance cache for rules with external checks
//! (`cache::adapter_configs_changed`), so shrinking the baseline resurfaces
//! suppressed findings on the next run.

use crate::index::{self, IndexSnapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// Repo-relative path of the committed baseline file.
pub const BASELINE_PATH: &str = ".guard/baseline.json";

const FORMAT_VERSION: u32 = 1;

/// One accepted finding. `path` is `None` for whole-project findings.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// Rule id (`category/name`) the finding was reported under.
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Tool rule/lint/issue identifier.
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct Baseline {
    entries: BTreeSet<BaselineEntry>,
    /// Blob oid of the baseline file in the index, for cache invalidation.
    pub revision: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct BaselineFile {
    version: u32,
    findings: Vec<BaselineEntry>,
}

impl Baseline {
    /// Load `.guard/baseline.json` from the index snapshot. A missing file is
    /// an empty baseline; a malformed file is an error so callers can fail
    /// closed with a diagnostic.
    pub fn load(snapshot: &IndexSnapshot) -> Result<Self, String> {
        let Some(entry) = snapshot.entries.iter().find(|e| e.path == BASELINE_PATH) else {
            return Ok(Self::default());
        };
        let bytes = index::read_blob(Path::new(&snapshot.root), &entry.oid)
            .map_err(|e| format!("{BASELINE_PATH}: {e}"))?;
        let text =
            String::from_utf8(bytes).map_err(|_| format!("{BASELINE_PATH}: not valid UTF-8"))?;
        let file: BaselineFile = serde_json::from_str(&text)
            .map_err(|e| format!("{BASELINE_PATH}: invalid JSON: {e}"))?;
        if file.version != FORMAT_VERSION {
            return Err(format!(
                "{BASELINE_PATH}: unsupported version {} (expected {FORMAT_VERSION})",
                file.version
            ));
        }
        Ok(Self {
            entries: file.findings.into_iter().collect(),
            revision: Some(entry.oid.clone()),
        })
    }

    pub fn contains(&self, entry: &BaselineEntry) -> bool {
        self.entries.contains(entry)
    }

    /// Serialize entries as a baseline file body.
    pub fn to_json(entries: &BTreeSet<BaselineEntry>) -> Result<String, String> {
        let file = BaselineFile {
            version: FORMAT_VERSION,
            findings: entries.iter().cloned().collect(),
        };
        serde_json::to_string_pretty(&file).map_err(|e| format!("baseline serialize: {e}"))
    }
}
