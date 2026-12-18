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
//! - `files`: optional list of repo-relative POSIX paths scoping the
//!   exemption. `AG-SOT-001` waivers are "for intentional fixture files"
//!   (`guard-rules.md` registry), so an `AG-SOT-001` waiver MUST declare
//!   `files`; its exemption applies only to findings on those paths and
//!   never suppresses the rule for the rest of the repository.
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
            s.get(from..to)
                .ok_or_else(malformed)?
                .parse::<i64>()
                .map_err(|_| malformed())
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
    /// Repo-relative POSIX paths scoping the exemption. Empty means the
    /// exemption is rule-wide (never the case for `AG-SOT-001`, whose
    /// waivers are scoped to declared fixture files).
    pub files: Vec<String>,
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
    let entries = profile_field(&value, "waivers")
        .and_then(Value::as_sequence)
        .map(|s| s.as_slice())
        .unwrap_or(&[]);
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
        let files = match parse_waiver_files(map, line, out) {
            Ok(files) => files,
            Err(()) => continue, // malformed scope: the entry suppresses nothing
        };
        let scoped_to_fixture_files = rule_id == Some(AgRuleId::AgSot001);
        if scoped_to_fixture_files && files.is_empty() {
            out.push_violation(waiver_violation(
                line,
                "waiver targets AG-SOT-001, whose exemptions are scoped to intentional fixture \
                 files; declare the fixture paths in `files`",
            ));
        }
        if let (Some(rule_id), Some(expires)) = (rule_id, expires)
            && !reason.is_empty()
            && !issue.is_empty()
            && !(scoped_to_fixture_files && files.is_empty())
        {
            valid.push(Waiver {
                rule_id: Some(rule_id),
                reason,
                issue,
                expires,
                files,
            });
        }
    }
    valid
}

/// Parse the optional `files` scoping list of one waiver entry. `Err(())`
/// marks a malformed declaration (an AG-WAIVER-001 violation is pushed): the
/// entry suppresses nothing.
fn parse_waiver_files(
    map: &serde_yml::Mapping,
    line: Option<u32>,
    out: &mut super::AuditOutcome,
) -> Result<Vec<String>, ()> {
    const MALFORMED: &str = "waiver `files` must be a list of repo-relative POSIX paths";
    let Some((_, value)) = map.iter().find(|(k, _)| k.as_str() == "files") else {
        return Ok(Vec::new());
    };
    let Value::Sequence(seq) = value else {
        out.push_violation(waiver_violation(line, MALFORMED));
        return Err(());
    };
    let mut paths = Vec::with_capacity(seq.len());
    for item in seq {
        match item.as_str() {
            Some(p) if is_waiver_file_scope(p) => paths.push(p.to_string()),
            _ => {
                out.push_violation(waiver_violation(line, MALFORMED));
                return Err(());
            }
        }
    }
    if paths.is_empty() {
        out.push_violation(waiver_violation(line, MALFORMED));
        return Err(());
    }
    Ok(paths)
}

/// Whether one `files` entry is a well-formed repo-relative POSIX path scope.
fn is_waiver_file_scope(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.split('/').any(|segment| segment == "..")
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
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// Best-effort 1-based line numbers for the `waivers:` entries, in document
/// order. The parsed sequence order matches the `- ` items under `waivers:`;
/// when the list is absent or the structure is unusual, line numbers stay
/// `None` (file-scoped) instead of being guessed.
fn waiver_entry_lines(text: &str) -> Vec<Option<u32>> {
    let lines = text.lines().enumerate();
    let mut in_waivers = false;
    let mut indent = 0usize;
    let mut entries: Vec<Option<u32>> = Vec::new();
    for (i, raw) in lines {
        let trimmed = raw.trim_end();
        if trimmed.trim().is_empty() || trimmed.trim_start().starts_with('#') {
            continue;
        }
        let current_indent = trimmed.len() - trimmed.trim_start().len();
        if trimmed.trim_start().starts_with("waivers:") {
            in_waivers = true;
            indent = current_indent;
            continue;
        }
        if in_waivers && current_indent <= indent && !trimmed.trim_start().starts_with('-') {
            break;
        }
        if in_waivers && trimmed.trim_start().starts_with('-') {
            entries.push(Some((i + 1) as u32));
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
    fn files_scope_is_parsed_when_well_formed() {
        let profile = "waivers:\n  - rule_id: \"AG-SOT-001\"\n    reason: intentional broken-link fixture\n    issue: \"rebuildup/guard#121\"\n    expires: \"2027-03-31\"\n    files:\n      - \"tests/fixtures/broken-links.md\"\n";
        let (violations, valid) = audit(profile);
        assert!(violations.is_empty(), "{violations:?}");
        assert_eq!(valid.len(), 1);
        assert_eq!(valid[0].files, vec!["tests/fixtures/broken-links.md"]);
    }

    #[test]
    fn sot001_waiver_without_files_violates_and_suppresses_nothing() {
        let profile = "waivers:\n  - rule_id: \"AG-SOT-001\"\n    reason: intentional broken-link fixture\n    issue: \"rebuildup/guard#121\"\n    expires: \"2027-03-31\"\n";
        let (violations, valid) = audit(profile);
        assert!(valid.is_empty());
        assert_eq!(violations.len(), 1);
        assert!(
            violations[0].message.contains("AG-SOT-001"),
            "{violations:?}"
        );
    }

    #[test]
    fn malformed_files_scope_violates_fail_closed() {
        let base = "    reason: r\n    issue: \"rebuildup/guard#1\"\n    expires: \"2027-01-01\"\n";
        let cases = [
            "waivers:\n  - rule_id: \"AG-SOT-001\"\n".to_string()
                + base
                + "    files: broken-links.md\n",
            "waivers:\n  - rule_id: \"AG-SOT-001\"\n".to_string()
                + base
                + "    files:\n      - \"\"\n",
            "waivers:\n  - rule_id: \"AG-SOT-001\"\n".to_string()
                + base
                + "    files:\n      - \"/absolute/path.md\"\n",
            "waivers:\n  - rule_id: \"AG-SOT-001\"\n".to_string()
                + base
                + "    files:\n      - \"../outside.md\"\n",
            "waivers:\n  - rule_id: \"AG-CI-001\"\n".to_string() + base + "    files: not-a-list\n",
        ];
        for profile in &cases {
            let (violations, valid) = audit(profile);
            assert!(valid.is_empty(), "{profile}: {valid:?}");
            assert!(
                violations
                    .iter()
                    .any(|v| v.message.contains("`files` must be a list")),
                "{profile}: {violations:?}"
            );
        }
    }

    #[test]
    fn optional_files_scope_on_other_rules_stays_valid() {
        let profile = "waivers:\n  - rule_id: \"AG-CI-001\"\n    reason: single crate, full suite under 15s\n    issue: \"rebuildup/guard#117\"\n    expires: \"2027-03-31\"\n    files:\n      - \".github/workflows/ci.yml\"\n";
        let (violations, valid) = audit(profile);
        assert!(violations.is_empty(), "{violations:?}");
        assert_eq!(valid.len(), 1);
        assert_eq!(valid[0].files, vec![".github/workflows/ci.yml"]);
    }
}
