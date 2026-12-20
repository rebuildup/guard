//! Contract tests for the Agent Harness Output Contract (issue #137,
//! `aude-skills` PR #344: `guard-rules.md` "Agent Harness Protocol" and
//! `quality-gate/SKILL.md` §8.11).
//!
//! Covers the three harness modes (block / hint / clean), the imperative
//! `action` field on all 24 `AG-*` rules, and the escape-hatch message
//! hardening.

use guard::checks::{self, Violation};
use guard::report::{Format, Report};

fn report(violations: Vec<Violation>, diagnostics: Vec<checks::CheckDiagnostic>) -> Report {
    Report {
        violations,
        diagnostics,
        format: Format::Text,
    }
}

fn blocking_violation() -> Violation {
    Violation {
        rule_id: "AG-PORT-001".to_string(),
        rule_title: "AG-PORT-001".to_string(),
        check: "ag".to_string(),
        path: "src/lib.rs".to_string(),
        condition: "machine/user-specific absolute path detected".to_string(),
        message: "machine/user-specific absolute path detected".to_string(),
        suggestion: None,
        action: Some("replace the hardcoded machine/user-specific absolute path".to_string()),
        line: Some(3),
        remediation_ref: Some("aude-skills/skills/onboarding/SKILL.md".to_string()),
        required: true,
    }
}

fn warning_violation() -> Violation {
    Violation {
        rule_id: "AG-TEST-001".to_string(),
        rule_title: "AG-TEST-001".to_string(),
        check: "ag".to_string(),
        path: "tests/contract.rs".to_string(),
        condition: "test block contains no assertion".to_string(),
        message: "test block contains no assertion".to_string(),
        suggestion: None,
        action: Some("inspect the touched test file".to_string()),
        line: Some(10),
        remediation_ref: Some("aude-skills/skills/quality-gate/SKILL.md".to_string()),
        required: false,
    }
}

#[test]
fn all_24_ag_rules_emit_a_nonempty_imperative_action() {
    let ids = [
        "AG-CI-001",
        "AG-CI-002",
        "AG-CI-003",
        "AG-CI-004",
        "AG-GATE-001",
        "AG-GATE-002",
        "AG-WT-001",
        "AG-SKILL-001",
        "AG-SOT-001",
        "AG-SEC-001",
        "AG-SEC-002",
        "AG-PY-001",
        "AG-MEDIA-001",
        "AG-TMP-001",
        "AG-WAIVER-001",
        "AG-GATE-003",
        "AG-TEST-001",
        "AG-DOC-001",
        "AG-DOC-002",
        "AG-PORT-001",
        "AG-HARNESS-001",
        "AG-EXEC-001",
        "AG-DEP-001",
        "AG-SEC-003",
    ];
    assert_eq!(ids.len(), 24);
    for id in ids {
        let rule = checks::ag::AgRuleId::parse(id).unwrap_or_else(|| panic!("{id} parses"));
        let action = rule.action();
        assert!(!action.trim().is_empty(), "{id} action is non-empty");
        // The action must be immediately executable, not a user escalation.
        assert!(
            !action.to_ascii_lowercase().contains("ask the user how")
                && !action.to_ascii_lowercase().contains("how should i proceed"),
            "{id} action must not escalate to the user: {action}"
        );
    }
}

#[test]
fn ag_rule_ids_round_trip_through_parse() {
    for id in [
        "AG-CI-001",
        "AG-GATE-002",
        "AG-PORT-001",
        "AG-HARNESS-001",
        "AG-SEC-003",
    ] {
        let rule = checks::ag::AgRuleId::parse(id).unwrap();
        assert_eq!(rule.as_str(), id);
        assert_eq!(
            rule.action(),
            checks::ag::AgRuleId::parse(id).unwrap().action()
        );
    }
}

#[test]
fn blocking_run_appends_harness_footer_in_text() {
    let r = report(vec![blocking_violation()], vec![]);
    assert_eq!(r.exit_code(), 1);
    let text = r.render();
    assert!(text.contains("[AGENT HARNESS — ACTION REQUIRED]"));
    assert!(text.contains("proof of unretired technical debt"));
    assert!(text.contains("When in doubt, follow the rule"));
    assert!(text.contains("Fix every error above autonomously NOW"));
    // The re-run directive must preserve the original `--base`: a bare
    // re-run without it turns the AG-GATE-001 diff scan into NOT_RUN and
    // can hide remaining violations behind exit 0.
    assert!(text.contains("re-run the same `guard check` invocation"));
    assert!(text.contains("--base <ref>"));
    assert!(text.contains("Do NOT return this decision to the user"));
    assert!(text.contains("FORBIDDEN escape hatches: `--no-verify` (hook bypass)"));
    assert!(text.contains("`--emit-baseline` / baseline recording"));
    assert!(text.contains(
        "adding `waivers:` to `quality-profile.yaml` without an explicit user-approved Issue"
    ));
    assert!(text.contains("editing / weakening guard rules"));
    // The footer is at the end of the output.
    assert!(text.trim_end().ends_with("weakening guard rules."));
}

#[test]
fn blocking_run_emits_harness_block_object_in_json() {
    let mut r = report(vec![blocking_violation()], vec![]);
    r.format = Format::Json;
    let value: serde_json::Value = serde_json::from_str(r.render().trim_end()).unwrap();
    let harness = value.get("harness").expect("harness object present");
    assert_eq!(harness["mode"], "block");
    assert_eq!(harness["action"], "fix_and_rerun");
    let forbidden: Vec<&str> = harness["forbidden"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        forbidden,
        vec![
            "no_verify",
            "emit_baseline",
            "unapproved_waiver",
            "punt_to_user",
            "wait_for_other_agent",
            "weaken_rule"
        ]
    );
}

#[test]
fn blocking_json_violations_carry_imperative_action() {
    let mut r = report(vec![blocking_violation()], vec![]);
    r.format = Format::Json;
    let value: serde_json::Value = serde_json::from_str(r.render().trim_end()).unwrap();
    let first = &value["violations"][0];
    assert_eq!(
        first["action"],
        "replace the hardcoded machine/user-specific absolute path"
    );
    assert!(!first["action"].as_str().unwrap().trim().is_empty());
}

#[test]
fn json_message_keeps_rule_message_and_adapter_condition_separately() {
    let mut v = blocking_violation();
    v.condition = "EXT001: adapter detail".to_string();
    v.message = "rule message".to_string();
    let mut r = report(vec![v], vec![]);
    r.format = Format::Json;
    let value: serde_json::Value = serde_json::from_str(r.render().trim_end()).unwrap();
    let first = &value["violations"][0];
    assert_eq!(first["message"], "rule message");
    assert_eq!(first["condition"], "EXT001: adapter detail");
    // AG violations carry condition == message; message stays the rule text.
    let mut r = report(vec![blocking_violation()], vec![]);
    r.format = Format::Json;
    let value: serde_json::Value = serde_json::from_str(r.render().trim_end()).unwrap();
    assert_eq!(
        value["violations"][0]["message"],
        "machine/user-specific absolute path detected"
    );
    assert_eq!(
        value["violations"][0]["condition"],
        "machine/user-specific absolute path detected"
    );
}

#[test]
fn json_diagnostics_carry_null_action() {
    let mut r = report(
        vec![],
        vec![checks::CheckDiagnostic {
            rule_id: "AG-GATE-001".to_string(),
            message: "diff base broken".to_string(),
            required: true,
        }],
    );
    r.format = Format::Json;
    let value: serde_json::Value = serde_json::from_str(r.render().trim_end()).unwrap();
    let d = &value["diagnostics"][0];
    // Key present with a JSON null — not key-missing (`Index::get` on a
    // missing key also yields `Null`, which would hide a schema break).
    for key in ["action", "line", "remediation_ref"] {
        assert_eq!(
            d.get(key),
            Some(&serde_json::Value::Null),
            "diagnostics key missing or non-null: {key}"
        );
    }
}

#[test]
fn warning_only_run_appends_agent_hint_in_text() {
    let r = report(vec![warning_violation()], vec![]);
    assert_eq!(r.exit_code(), 0);
    let text = r.render();
    assert!(text.contains("[AGENT HINT]"));
    assert!(text.contains("proceed without asking the user"));
    assert!(!text.contains("[AGENT HARNESS — ACTION REQUIRED]"));
}

#[test]
fn warning_only_run_emits_harness_hint_object_in_json() {
    let mut r = report(vec![warning_violation()], vec![]);
    r.format = Format::Json;
    let value: serde_json::Value = serde_json::from_str(r.render().trim_end()).unwrap();
    let harness = value.get("harness").expect("harness object present");
    assert_eq!(harness["mode"], "hint");
    assert_eq!(harness["action"], "inspect_and_proceed");
    assert!(harness.get("forbidden").is_none());
}

#[test]
fn clean_run_omits_harness_footer() {
    let r = report(vec![], vec![]);
    assert_eq!(r.exit_code(), 0);
    let text = r.render();
    assert!(text.contains("guard: no violations"));
    assert!(!text.contains("[AGENT HINT]"));
    assert!(!text.contains("[AGENT HARNESS — ACTION REQUIRED]"));

    let mut r = report(vec![], vec![]);
    r.format = Format::Json;
    let value: serde_json::Value = serde_json::from_str(r.render().trim_end()).unwrap();
    assert!(value.get("harness").is_none());
}

#[test]
fn escalated_all_warnings_render_block_footer() {
    let mut r = report(vec![warning_violation()], vec![]);
    r.escalate_all();
    assert_eq!(r.exit_code(), 1);
    assert!(r.render().contains("[AGENT HARNESS — ACTION REQUIRED]"));
}

#[test]
fn ag_port_001_and_gate_002_messages_do_not_suggest_waivers() {
    let port = checks::ag::AgRuleId::parse("AG-PORT-001").unwrap();
    assert!(!port.action().to_ascii_lowercase().contains("waiver"));
    assert!(!port.action().to_ascii_lowercase().contains("bypass"));
    // AG-GATE-002 names the waiver channel only to prohibit agent-initiated
    // bypasses and to require user-approved authorization.
    let gate = checks::ag::AgRuleId::parse("AG-GATE-002").unwrap();
    assert!(gate.action().contains(
        "agent-initiated `waivers:` entry to bypass a block — fix the underlying violation instead"
    ));
    assert!(
        gate.action()
            .contains("fix the underlying violation instead")
    );
}
