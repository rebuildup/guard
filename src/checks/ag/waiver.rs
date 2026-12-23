//! Waiver model and machine validation (AG-WAIVER-001, `guard-rules.md`).
//!
//! Waivers are declared in the target repository's `quality-profile.yaml`
//! under `waivers:`. A waiver is accepted only when every required field is
//! present and well-formed:
//!
//! - `rule_id`: target Rule ID, and only for waiver-eligible rules
//! - `reason`: concrete technical justification (non-empty)
//! - `issue`: tracking GitHub issue reference (`owner/repo#number`)
//! - `expires`: ISO-8601 date (`YYYY-MM-DD`); expired dates fail closed
//! - `paths`: optional list of repo-root-relative glob patterns scoping the
//!   exemption to matching violation files; absent means rule-wide
//! - `approved_change_sha256`: AG-GATE-002 only (guard#149). A lower-case hex
//!   SHA-256 binding the approval to one exact protected-surface *change*:
//!   the exact path plus its before/after `(mode, object)` pair across the
//!   diff (see `repo::gate_surface` for the token formula). AG-GATE-002
//!   waivers must carry both `paths:` and `approved_change_sha256:`, and
//!   they take effect only when present in the *base* profile — a waiver
//!   introduced by the candidate diff itself never authorizes its own
//!   protected-surface change.
//!
//! An expired waiver is itself a violation, and the exemption it declares
//! does not apply.

use super::{AgRuleId, AgViolation, Severity};
use serde_yml::Value;
use std::time::{SystemTime, UNIX_EPOCH};

/// An ISO-8601 calendar date (`YYYY-MM-DD`) with real calendar validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct IsoDate {
    year: i64,
    month: u32,
    day: u32,
}

impl std::fmt::Display for IsoDate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl IsoDate {
    /// Strict `YYYY-MM-DD`: four-digit year, two-digit month and day, and a
    /// real calendar date. Anything else is malformed.
    pub fn parse(s: &str) -> Result<Self, String> {
        let bytes = s.as_bytes();
        let malformed = || format!("`{s}` is not an ISO-8601 date (YYYY-MM-DD)");
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return Err(malformed());
        }
        let digits = |from: usize, to: usize| -> Result<i64, String> {
            let part = s.get(from..to).ok_or_else(malformed)?;
            // Integer `parse` accepts a leading `+`; the contract is ASCII
            // digits only (`2027-+2-01` is not a date).
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(malformed());
            }
            part.parse::<i64>().map_err(|_| malformed())
        };
        let year = digits(0, 4)?;
        let month = digits(5, 7)? as u32;
        let day = digits(8, 10)? as u32;
        if month == 0 || month > 12 {
            return Err(malformed());
        }
        if day == 0 || day > days_in_month(year, month) {
            return Err(malformed());
        }
        Ok(Self { year, month, day })
    }

    /// The current UTC date. Only used for expiry comparison; tests inject a
    /// fixed date instead.
    pub fn today() -> Self {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self::from_days(secs.div_euclid(86_400))
    }

    /// Civil date from days since the Unix epoch (Howard Hinnant's
    /// `civil_from_days`).
    fn from_days(z: i64) -> Self {
        let z = z + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        Self {
            year: if m <= 2 { y + 1 } else { y },
            month: m,
            day: d,
        }
    }
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// A fully validated waiver. `rule_id` is `None` only when the waiver is
/// itself invalid (unknown or non-eligible rule) — invalid waivers never
/// suppress anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiver {
    pub rule_id: Option<AgRuleId>,
    pub reason: String,
    pub issue: String,
    pub expires: IsoDate,
    /// Optional repo-root-relative glob patterns (guard#165). `None` is a
    /// rule-wide waiver; `Some` suppresses only violations whose `file`
    /// matches at least one pattern. Patterns are validated at load, so a
    /// `Some` value always compiles.
    pub paths: Option<Vec<String>>,
    /// Optional SHA-256 (lower-case hex) of the exact approved change
    /// (path + before/after mode and object; see `repo::gate_surface`).
    /// Only meaningful — and only accepted — for AG-GATE-002 waivers,
    /// which require it together with `paths:` (guard#149); validated at
    /// load, so a `Some` value is always 64 lower-case hex characters.
    pub approved_change_sha256: Option<String>,
}

impl Waiver {
    /// The `paths:` scope as a compiled matcher set: `None` for rule-wide
    /// waivers, `Some(set)` for path-scoped ones. Compilation cannot fail
    /// for validated patterns; a defensive empty set keeps the failure
    /// direction closed (the waiver suppresses nothing).
    pub fn path_matcher(&self) -> Option<globset::GlobSet> {
        let patterns = self.paths.as_ref()?;
        let mut builder = globset::GlobSetBuilder::new();
        for pattern in patterns {
            match globset::GlobBuilder::new(pattern)
                .literal_separator(true)
                .build()
            {
                Ok(glob) => {
                    builder.add(glob);
                }
                Err(_) => return Some(globset::GlobSet::empty()),
            }
        }
        Some(
            builder
                .build()
                .unwrap_or_else(|_| globset::GlobSet::empty()),
        )
    }
}

/// Load and validate every `waivers:` entry from a `quality-profile.yaml`
/// document. Each invalid entry produces an AG-WAIVER-001 violation; valid
/// entries are returned for suppression.
pub fn load_waivers(
    profile_text: &str,
    today: IsoDate,
    out: &mut super::AuditOutcome,
) -> Vec<Waiver> {
    let value = match serde_yml::from_str::<Value>(profile_text) {
        Ok(v) => v,
        Err(e) => {
            out.push_diagnostic(
                AgRuleId::AgWaiver001,
                format!("quality-profile.yaml is not valid YAML: {e}"),
            );
            return Vec::new();
        }
    };
    let empty: [Value; 0] = [];
    let entries = match profile_field(&value, "waivers") {
        // Key omitted: nothing to validate.
        None => &empty[..],
        Some(v) => match v.as_sequence() {
            Some(seq) => seq.as_slice(),
            None => {
                out.push_violation(waiver_violation(
                    None,
                    "`waivers` must be a list of waiver mappings; an invalid waiver configuration fails closed and suppresses nothing",
                ));
                &empty[..]
            }
        },
    };
    let lines = waiver_entry_lines(profile_text);
    let mut valid = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let line = lines.get(i).copied().flatten();
        let Some(map) = entry.as_mapping() else {
            out.push_violation(waiver_violation(
                line,
                "waiver entry is not a mapping of rule_id/reason/issue/expires",
            ));
            continue;
        };
        let field = |name: &str| -> Option<&str> {
            map.iter()
                .find(|(k, _)| k.as_str() == name)
                .and_then(|(_, v)| v.as_str())
        };
        let rule_id = match field("rule_id") {
            None => {
                out.push_violation(waiver_violation(line, "waiver is missing `rule_id`"));
                None
            }
            Some(id) => match AgRuleId::parse(id) {
                Some(id) if id.waiver_eligible() => Some(id),
                Some(id) => {
                    out.push_violation(waiver_violation(
                        line,
                        format!(
                            "waiver targets {}, which does not allow waivers",
                            id.as_str()
                        ),
                    ));
                    None
                }
                None => {
                    out.push_violation(waiver_violation(
                        line,
                        format!("waiver targets unknown rule `{id}`"),
                    ));
                    None
                }
            },
        };
        let reason = match field("reason") {
            Some(r) if !r.trim().is_empty() => r.to_string(),
            _ => {
                out.push_violation(waiver_violation(line, "waiver is missing `reason`"));
                String::new()
            }
        };
        let issue = match field("issue") {
            Some(issue) if is_issue_ref(issue) => issue.to_string(),
            Some(issue) => {
                out.push_violation(waiver_violation(
                    line,
                    format!("waiver `issue` `{issue}` is not an `owner/repo#number` reference"),
                ));
                String::new()
            }
            None => {
                out.push_violation(waiver_violation(line, "waiver is missing `issue`"));
                String::new()
            }
        };
        let expires = match field("expires") {
            None => {
                out.push_violation(waiver_violation(line, "waiver is missing `expires`"));
                None
            }
            Some(text) => match IsoDate::parse(text) {
                Ok(date) if date >= today => Some(date),
                Ok(date) => {
                    out.push_violation(waiver_violation(
                        line,
                        format!("waiver expired on {date}; the exemption does not apply",),
                    ));
                    None
                }
                Err(e) => {
                    out.push_violation(waiver_violation(line, format!("waiver `expires`: {e}")));
                    None
                }
            },
        };
        // `paths:` is optional; a malformed declaration invalidates the
        // whole waiver (fail closed — it suppresses nothing).
        let mut paths_valid = true;
        let paths = match map
            .iter()
            .find(|(k, _)| k.as_str() == "paths")
            .map(|(_, v)| v)
        {
            None => None,
            Some(value) => match parse_waiver_paths(value, line, out) {
                Some(patterns) => Some(patterns),
                None => {
                    paths_valid = false;
                    None
                }
            },
        };
        // `approved_change_sha256:` binds an AG-GATE-002 approval to one exact
        // protected-surface change (path + before/after mode and object,
        // guard#149). It is accepted only on AG-GATE-002 waivers, and
        // AG-GATE-002 waivers require it together with a `paths:` scope: a
        // rule-wide or change-free approval is exactly the broad
        // self-issued exemption this contract removes.
        // Malformed or misplaced declarations invalidate the whole waiver.
        let mut approved_valid = true;
        let approved_change_sha256 = match map
            .iter()
            .find(|(k, _)| k.as_str() == "approved_change_sha256")
            .map(|(_, v)| v)
        {
            None => None,
            Some(value) => {
                if rule_id != Some(AgRuleId::AgGate002) {
                    out.push_violation(waiver_violation(
                        line,
                        "waiver `approved_change_sha256` is only valid for AG-GATE-002 waivers",
                    ));
                    approved_valid = false;
                    None
                } else if let Some(hash) = value.as_str()
                    && is_sha256_hex(hash)
                {
                    Some(hash.to_string())
                } else {
                    out.push_violation(waiver_violation(
                        line,
                        "waiver `approved_change_sha256` must be a 64-character lower-case hex SHA-256",
                    ));
                    approved_valid = false;
                    None
                }
            }
        };
        let mut binding_valid = true;
        if rule_id == Some(AgRuleId::AgGate002) {
            if paths_valid && paths.is_none() {
                out.push_violation(waiver_violation(
                    line,
                    "AG-GATE-002 waiver must declare a `paths:` scope; rule-wide protected-surface approvals are not accepted (guard#149)",
                ));
                binding_valid = false;
            }
            if approved_change_sha256.is_none() && approved_valid {
                out.push_violation(waiver_violation(
                    line,
                    "AG-GATE-002 waiver must declare `approved_change_sha256` binding it to the exact approved protected-surface change (guard#149)",
                ));
                binding_valid = false;
            }
        }
        if let (Some(rule_id), Some(expires)) = (rule_id, expires)
            && !reason.is_empty()
            && !issue.is_empty()
            && paths_valid
            && approved_valid
            && binding_valid
        {
            valid.push(Waiver {
                rule_id: Some(rule_id),
                reason,
                issue,
                expires,
                paths,
                approved_change_sha256,
            });
        }
    }
    valid
}

/// Read a top-level field of the profile document regardless of whether the
/// key parsed as a plain string.
fn profile_field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value
        .as_mapping()?
        .iter()
        .find_map(|(k, v)| if k.as_str() == name { Some(v) } else { None })
}

fn waiver_violation(line: Option<u32>, message: impl Into<String>) -> AgViolation {
    let mut v = AgViolation::new(
        AgRuleId::AgWaiver001,
        "quality-profile.yaml",
        message.into(),
    );
    v.severity = Severity::Error;
    if let Some(l) = line {
        v = v.at_line(l);
    }
    v
}

/// Validate a waiver's optional `paths:` value: a non-empty sequence of
/// non-empty glob pattern strings, each compilable under the same
/// `literal_separator` semantics `path_matcher` uses. Returns `None` after
/// pushing an AG-WAIVER-001 violation when the declaration is malformed.
fn parse_waiver_paths(
    value: &Value,
    line: Option<u32>,
    out: &mut super::AuditOutcome,
) -> Option<Vec<String>> {
    let mut invalid = |message: &str| {
        out.push_violation(waiver_violation(line, message));
        None
    };
    let Some(seq) = value.as_sequence() else {
        return invalid("waiver `paths` must be a list of repo-relative glob patterns");
    };
    if seq.is_empty() {
        return invalid(
            "waiver `paths` must name at least one pattern; omit the field for a rule-wide waiver",
        );
    }
    let mut patterns = Vec::with_capacity(seq.len());
    for item in seq {
        let Some(raw) = item.as_str() else {
            return invalid("waiver `paths` entries must be strings");
        };
        let pattern = raw.trim();
        if pattern.is_empty() {
            return invalid("waiver `paths` entries must be non-empty patterns");
        }
        if globset::GlobBuilder::new(pattern)
            .literal_separator(true)
            .build()
            .is_err()
        {
            return invalid(&format!(
                "waiver `paths` pattern `{pattern}` is not a valid glob"
            ));
        }
        patterns.push(pattern.to_string());
    }
    Some(patterns)
}

/// Lower-case hex SHA-256: exactly 64 characters of `[0-9a-f]`.
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `owner/repo#number`, with a non-empty owner/repo and a numeric issue.
fn is_issue_ref(s: &str) -> bool {
    let Some((repo, num)) = s.split_once('#') else {
        return false;
    };
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// Best-effort 1-based line numbers for the `waivers:` entries, in document
/// order. A `- ` line counts as an entry only when it sits at the same
/// indent as the first entry (block-scalar bodies such as `reason: |` are
/// skipped, and any `- ` line that does not match the entry indent makes the
/// whole scan non-determinable). When positions cannot be determined, they
/// stay `None` (file-scoped) instead of being guessed.
fn waiver_entry_lines(text: &str) -> Vec<Option<u32>> {
    let mut in_waivers = false;
    let mut waivers_indent = 0usize;
    let mut entry_indent: Option<usize> = None;
    // Indent of an open block scalar (`reason: |`); its more-indented
    // content lines are body text, never sequence entries.
    let mut block_scalar_indent: Option<usize> = None;
    let mut entries: Vec<Option<u32>> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let trimmed = raw.trim_end();
        if trimmed.trim().is_empty() || trimmed.trim_start().starts_with('#') {
            continue;
        }
        let current_indent = trimmed.len() - trimmed.trim_start().len();
        if block_scalar_indent.is_some_and(|bi| current_indent > bi) {
            continue;
        }
        block_scalar_indent = None;
        let content = trimmed.trim_start();
        if content.starts_with("waivers:") {
            in_waivers = true;
            waivers_indent = current_indent;
            entry_indent = None;
            continue;
        }
        if !in_waivers {
            continue;
        }
        if current_indent <= waivers_indent && !content.starts_with('-') {
            break; // next top-level key: the `waivers:` block ended
        }
        if content.starts_with('-') {
            match entry_indent {
                None => entry_indent = Some(current_indent),
                Some(ind) if ind != current_indent => {
                    // A `- ` line at a different indent (nested list or
                    // unrecognized structure) cannot be attributed to a
                    // sequence position by this scanner; give up on line
                    // numbers entirely rather than misattribute.
                    return vec![None; entries.len()];
                }
                _ => {}
            }
            entries.push(Some((i + 1) as u32));
            continue;
        }
        if let Some((_, scalar)) = content.rsplit_once(':')
            && (scalar.trim().starts_with('|') || scalar.trim().starts_with('>'))
        {
            block_scalar_indent = Some(current_indent);
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    const TODAY: IsoDate = IsoDate {
        year: 2026,
        month: 12,
        day: 18,
    };

    fn audit(profile: &str) -> (Vec<AgViolation>, Vec<Waiver>) {
        let mut out = super::super::AuditOutcome::empty();
        let valid = load_waivers(profile, TODAY, &mut out);
        (out.violations, valid)
    }

    #[test]
    fn valid_waiver_is_accepted() {
        let profile = "waivers:\n  - rule_id: \"AG-CI-001\"\n    reason: single crate, full suite under 15s\n    issue: \"rebuildup/guard#117\"\n    expires: \"2027-03-31\"\n";
        let (violations, valid) = audit(profile);
        assert!(violations.is_empty(), "{violations:?}");
        assert_eq!(valid.len(), 1);
        assert_eq!(valid[0].rule_id, Some(AgRuleId::AgCi001));
        assert_eq!(valid[0].expires, IsoDate::parse("2027-03-31").unwrap());
    }

    #[test]
    fn expired_waiver_violates_and_does_not_apply() {
        let profile = "waivers:\n  - rule_id: \"AG-CI-001\"\n    reason: legacy\n    issue: \"rebuildup/guard#1\"\n    expires: \"2026-12-17\"\n";
        let (violations, valid) = audit(profile);
        assert!(valid.is_empty());
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_id, AgRuleId::AgWaiver001);
        assert!(
            violations[0].message.contains("expired"),
            "{:?}",
            violations[0]
        );
    }

    #[test]
    fn missing_and_malformed_fields_fail_closed() {
        let profile = "waivers:\n  - reason: no rule id\n  - rule_id: \"AG-CI-003\"\n    reason: r\n    issue: not-a-ref\n    expires: \"not-a-date\"\n  - rule_id: \"AG-CI-002\"\n    reason: r\n    issue: \"rebuildup/guard#2\"\n    expires: \"2027-01-01\"\n";
        let (violations, valid) = audit(profile);
        assert!(valid.is_empty());
        assert_eq!(violations.len(), 6, "{violations:?}");
        assert!(
            violations
                .iter()
                .all(|v| v.rule_id == AgRuleId::AgWaiver001)
        );
    }

    #[test]
    fn non_waiver_eligible_rule_violates() {
        let profile = "waivers:\n  - rule_id: \"AG-GATE-001\"\n    reason: r\n    issue: \"rebuildup/guard#3\"\n    expires: \"2027-01-01\"\n";
        let (violations, valid) = audit(profile);
        assert!(valid.is_empty());
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("does not allow waivers"));
    }

    #[test]
    fn unknown_rule_id_violates() {
        let profile = "waivers:\n  - rule_id: \"AG-NOPE-001\"\n    reason: r\n    issue: \"rebuildup/guard#4\"\n    expires: \"2027-01-01\"\n";
        let (violations, _) = audit(profile);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("unknown rule"));
    }

    #[test]
    fn calendar_dates_are_validated() {
        assert!(IsoDate::parse("2027-02-29").is_err());
        assert!(IsoDate::parse("2028-02-29").is_ok());
        assert!(IsoDate::parse("2027-13-01").is_err());
        assert!(IsoDate::parse("2027-00-10").is_err());
        assert!(IsoDate::parse("2027-1-1").is_err());
        assert!(IsoDate::parse("2027/01/01").is_err());
        assert!(IsoDate::parse("2027-01-01T00:00:00Z").is_err());
        // Only ASCII digits parse: a leading `+` or non-ASCII digits must
        // not slip through integer parsing.
        assert!(IsoDate::parse("2027-+2-01").is_err());
        assert!(IsoDate::parse("2027-02-+1").is_err());
        assert!(IsoDate::parse("２０２７-02-01").is_err());
        assert!(IsoDate::parse("2027-０２-01").is_err());
        assert!(IsoDate::parse("2027-02-01").is_ok());
    }

    #[test]
    fn today_is_a_real_date() {
        let today = IsoDate::today();
        assert!((2024..=2100).contains(&today.year));
        assert!((1..=12).contains(&today.month));
        assert!((1..=31).contains(&today.day));
    }

    #[test]
    fn no_waivers_section_yields_nothing() {
        let (violations, valid) =
            audit("schema_version: 1\nlanes:\n  fast: \"mise run validate:fast\"\n");
        assert!(violations.is_empty());
        assert!(valid.is_empty());
    }

    #[test]
    fn entry_lines_are_found_in_document_order() {
        let text = "lanes:\n  fast: x\nwaivers:\n  - rule_id: \"AG-CI-001\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n  - rule_id: \"AG-CI-003\"\n    reason: r\n    issue: \"o/r#2\"\n    expires: \"2027-01-01\"\n";
        let lines = waiver_entry_lines(text);
        assert_eq!(lines, vec![Some(4), Some(8)]);
    }

    #[test]
    fn block_scalar_body_lines_are_not_counted_as_entries() {
        let text = "waivers:\n  - rule_id: \"AG-CI-001\"\n    reason: |\n      - not an item\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n  - rule_id: \"AG-CI-003\"\n    reason: r\n    issue: \"o/r#2\"\n    expires: \"2027-01-01\"\n";
        assert_eq!(waiver_entry_lines(text), vec![Some(2), Some(7)]);
    }

    #[test]
    fn unrecognized_dash_indentation_yields_no_line_numbers() {
        let text = "waivers:\n  - rule_id: \"AG-CI-001\"\n    tags:\n    - nested-at-entry-indent\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n";
        assert_eq!(waiver_entry_lines(text), vec![None]);
    }

    #[test]
    fn non_sequence_waivers_key_violates() {
        // mapping instead of list
        let (violations, valid) = audit(
            "waivers:\n  rule_id: \"AG-CI-001\"\n  reason: r\n  issue: \"o/r#1\"\n  expires: \"2027-01-01\"\n",
        );
        assert!(valid.is_empty());
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("`waivers` must be a list"));

        // scalar value
        let (violations, _) = audit("waivers: \"oops\"\n");
        assert_eq!(violations.len(), 1);
        assert!(violations[0].message.contains("`waivers` must be a list"));
    }

    #[test]
    fn gate002_waiver_requires_paths_and_content_binding() {
        // Legacy rule-wide GATE-002 waiver: no paths, no hash — invalid.
        let legacy = "waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n";
        let (violations, valid) = audit(legacy);
        assert!(valid.is_empty());
        assert_eq!(violations.len(), 2, "{violations:?}");
        assert!(
            violations
                .iter()
                .all(|v| v.message.contains("AG-GATE-002 waiver must"))
        );

        // Paths without the content binding still fails.
        let unbound = "waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n    paths:\n      - \"REVIEW.md\"\n";
        let (violations, valid) = audit(unbound);
        assert!(valid.is_empty());
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(
            violations[0]
                .message
                .contains("must declare `approved_change_sha256`")
        );

        // Fully bound form loads.
        let hash = "a".repeat(64);
        let bound = format!(
            "waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n    paths:\n      - \"REVIEW.md\"\n    approved_change_sha256: \"{hash}\"\n"
        );
        let (violations, valid) = audit(&bound);
        assert!(violations.is_empty(), "{violations:?}");
        assert_eq!(valid.len(), 1);
        assert_eq!(
            valid[0].approved_change_sha256.as_deref(),
            Some(hash.as_str())
        );
    }

    #[test]
    fn approved_change_sha256_format_and_placement_are_validated() {
        // Malformed hash on a GATE-002 waiver.
        let bad = "waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n    paths:\n      - \"REVIEW.md\"\n    approved_change_sha256: \"XYZ\"\n";
        let (violations, valid) = audit(bad);
        assert!(valid.is_empty());
        assert!(
            violations
                .iter()
                .any(|v| v.message.contains("64-character lower-case hex"))
        );

        // Upper-case hex is not the canonical form.
        let upper = "b".repeat(64).to_uppercase();
        let bad = format!(
            "waivers:\n  - rule_id: \"AG-GATE-002\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n    paths:\n      - \"REVIEW.md\"\n    approved_change_sha256: \"{upper}\"\n"
        );
        let (violations, valid) = audit(&bad);
        assert!(valid.is_empty());
        assert!(
            violations
                .iter()
                .any(|v| v.message.contains("64-character lower-case hex"))
        );

        // The binding field on a non-GATE-002 waiver is rejected.
        let hash = "c".repeat(64);
        let misplaced = format!(
            "waivers:\n  - rule_id: \"AG-CI-001\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n    approved_change_sha256: \"{hash}\"\n"
        );
        let (violations, valid) = audit(&misplaced);
        assert!(valid.is_empty());
        assert!(
            violations
                .iter()
                .any(|v| v.message.contains("only valid for AG-GATE-002"))
        );
        assert!(is_sha256_hex(&hash));
        assert!(!is_sha256_hex(&upper));
    }

    #[test]
    fn non_string_approval_bindings_are_rejected() {
        for value in ["42", "[]", "{}", "null", "true"] {
            for rule in ["AG-GATE-002", "AG-GATE-003"] {
                let profile = format!(
                    "waivers:\n  - rule_id: \"{rule}\"\n    reason: r\n    issue: \"o/r#1\"\n    expires: \"2027-01-01\"\n    paths:\n      - \"REVIEW.md\"\n    approved_change_sha256: {value}\n"
                );
                let (violations, valid) = audit(&profile);
                assert!(valid.is_empty(), "{rule}: {value}");
                assert_eq!(violations.len(), 1, "{rule}: {value}: {violations:?}");
                assert_eq!(violations[0].rule_id, AgRuleId::AgWaiver001);
                assert!(violations[0].message.contains("approved_change_sha256"));
            }
        }
    }

    #[test]
    fn issue_ref_requires_exactly_owner_and_repo() {
        assert!(is_issue_ref("rebuildup/guard#1"));
        assert!(!is_issue_ref("owner/repo/extra#1"));
        assert!(!is_issue_ref("owner/repo/#1"));
        assert!(!is_issue_ref("/repo#1"));
        assert!(!is_issue_ref("owner/#1"));
    }
}
