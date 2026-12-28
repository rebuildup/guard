//! Source native CI: a closed, data-only TypeScript subset. Never import,
//! transpile or execute a candidate. Runtime checkout, module fetch integrity
//! and re-evaluation belong to the trusted Source plan and hosted runner.

use super::{AgRuleId, AgViolation, AuditOutcome, read_index_text};
use crate::index::IndexSnapshot;
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

const VERIFY: &str = ".source/workflows/verify.ts";
const FREEZE: &str = ".source/workflows/freeze.ts";
const LOCK: &str = ".source/src.lock";

pub(crate) fn check(snapshot: &IndexSnapshot, cwd: &Path, out: &mut AuditOutcome) {
    if !snapshot
        .entries
        .iter()
        .any(|e| e.path.starts_with(".source/") || e.path == ".source")
    {
        return;
    }
    for e in &snapshot.entries {
        if (e.path.starts_with(".source/workflows/") && !matches!(e.path.as_str(), VERIFY | FREEZE))
            || e.path == ".source/.modules"
            || e.path.starts_with(".source/.modules/")
        {
            out.push_diagnostic(
                AgRuleId::AgCi004,
                format!("{}: unsupported Source workflow or vendored module", e.path),
            );
        }
    }
    let mut pins = Vec::new();
    for (path, name, job, branch) in [
        (VERIFY, "verify", "ticket", r"release-[0-9]+-[0-9]+-[0-9]+"),
        (FREEZE, "freeze", "quality", "main"),
    ] {
        match read_index_text(snapshot, cwd, path) {
            None => out.push_violation(AgViolation::new(
                AgRuleId::AgCi001,
                path,
                format!("missing Source {job} lane; restore {path}"),
            )),
            Some(Err(err)) => out.push_diagnostic(AgRuleId::AgCi004, err),
            Some(Ok(text)) => match parse(&text, name, job, branch) {
                Some(pin) => pins.push(pin),
                None => out.push_diagnostic(
                    AgRuleId::AgCi004,
                    format!("{path}: unsupported Source workflow; restore the scoped {name} pullRequest with the pinned shared {job} job"),
                ),
            },
        }
    }
    match read_index_text(snapshot, cwd, LOCK) {
        None => out.push_diagnostic(
            AgRuleId::AgCi004,
            format!("{LOCK}: missing Source import lock"),
        ),
        Some(Err(err)) => out.push_diagnostic(AgRuleId::AgCi004, err),
        Some(Ok(text)) => {
            if !valid_lock(&text, &pins) {
                out.push_diagnostic(AgRuleId::AgCi004, format!("{LOCK}: invalid or stale shared Source job binding; regenerate and verify the pinned module"));
            }
        }
    }
}

fn parse(text: &str, name: &str, job: &str, branch: &str) -> Option<String> {
    let pattern = concat!(
        r"\Aimport \{defineWorkflow,pullRequest\} from '@tanstack-source/ci'\r?\n",
        r"import \{JOB\} from 'src:([A-Za-z0-9_-]+/[A-Za-z0-9_-]+@[a-f0-9]{40})/jobs\.ts'(?: // shared)?\r?\n",
        r"export default defineWorkflow\('NAME',\{on:\[pullRequest\(\{branches:\['BRANCH'\]\}\)\]\}\)\.job\('JOB',JOB\)(?:\r?\n)?\z"
    ).replace("NAME",name).replace("JOB",job).replace("BRANCH",branch);
    Regex::new(&pattern)
        .expect("constant Source grammar")
        .captures(text)
        .map(|m| m[1].to_owned())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    version: u8,
    #[serde(deserialize_with = "single_import")]
    imports: (String, Binding),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    commit: String,
    tree: String,
    hash: String,
}

// Derived struct deserializers also accept positional arrays. Require a map
// at each struct boundary, retaining serde's duplicate-field rejection.
struct Object<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Fields<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Fields<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a Source lock object")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> Result<Self::Value, M::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        de.deserialize_map(Fields(std::marker::PhantomData))
    }
}

// Reject duplicate keys as well as extra imports instead of keeping the last.
fn single_import<'de, D: serde::Deserializer<'de>>(de: D) -> Result<(String, Binding), D::Error> {
    struct One;
    impl<'de> serde::de::Visitor<'de> for One {
        type Value = (String, Binding);
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("one pinned Source module")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            use serde::de::Error;
            let (key, Object(item)) = map
                .next_entry()?
                .ok_or_else(|| M::Error::custom("empty imports"))?;
            if map.next_key::<String>()?.is_some() {
                return Err(M::Error::custom("extra imports"));
            }
            Ok((key, item))
        }
    }
    de.deserialize_map(One)
}
fn valid_lock(text: &str, pins: &[String]) -> bool {
    let Ok(Object(Lock {
        version: 1,
        imports: (key, item),
    })) = serde_json::from_str(text)
    else {
        return false;
    };
    fn hex(s: &str, len: usize) -> bool {
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && s.bytes().any(|b| b != b'0')
    }
    pins.iter().all(|p| p == &key)
        && key
            .rsplit_once('@')
            .is_some_and(|(_, sha)| sha == item.commit)
        && hex(&item.commit, 40)
        && hex(&item.tree, 40)
        && item
            .hash
            .strip_prefix("sha256:")
            .is_some_and(|h| hex(h, 64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::ag::{gate_diff, gate_surface, waiver::IsoDate};
    use crate::index::load_snapshot;
    use std::fs;
    use std::process::Command;

    const SHA: &str = "9e7d332f97bda1973224705bf1c852d643a886ac";
    const VERIFY_TS: &str = "import {defineWorkflow,pullRequest} from '@tanstack-source/ci'\nimport {ticket} from 'src:rebuildup/native-steps-375@9e7d332f97bda1973224705bf1c852d643a886ac/jobs.ts' // shared\nexport default defineWorkflow('verify',{on:[pullRequest({branches:['release-0-1-1']})]}).job('ticket',ticket)\n";
    const BINDING: &str = r#"{
        "version":1,
        "imports":{"rebuildup/native-steps-375@9e7d332f97bda1973224705bf1c852d643a886ac":{
            "commit":"9e7d332f97bda1973224705bf1c852d643a886ac",
            "tree":"9f2b4cb321eb2af856befae03c847d5012c7c165",
            "hash":"sha256:7dddeb9b4936c37ed85277c78a13f8e514e6974d6390e440641af28b99a1107b"
        }}
    }"#;

    #[test]
    fn object_shapes_and_unique_lock_fields_are_required() {
        let mut lock: serde_json::Value = serde_json::from_str(BINDING).unwrap();
        let pins = [format!("rebuildup/native-steps-375@{SHA}")];
        assert!(valid_lock(BINDING, &pins));
        let positional = serde_json::json!([1, lock["imports"]]);
        assert!(!valid_lock(&positional.to_string(), &pins));
        let item = &mut lock["imports"][&pins[0]];
        *item = serde_json::json!([item["commit"], item["tree"], item["hash"]]);
        assert!(!valid_lock(&lock.to_string(), &pins));
        let duplicate =
            BINDING.replace("\"commit\":", &format!("\"commit\":\"{SHA}\",\"commit\":"));
        assert!(!valid_lock(&duplicate, &pins));
        let imports =
            serde_json::from_str::<serde_json::Value>(BINDING).unwrap()["imports"].to_string();
        let pair = &imports[1..imports.len() - 1];
        let repeated = format!(r#"{{"version":1,"imports":{{{pair},{pair}}}}}"#);
        assert!(!valid_lock(&repeated, &pins));
    }

    #[test]
    fn rejects_false_green_and_wrong_sha() {
        for invalid in [
            VERIFY_TS.replace(",ticket)", ",{steps:[{run:'false || true'}]})"),
            VERIFY_TS.replace("release-0-1-1", "main"),
            VERIFY_TS.replace(SHA, "latest"),
            VERIFY_TS.replace(",ticket)", ",checkout('main'))"),
            format!("{VERIFY_TS}doSomething()"),
        ] {
            assert!(
                parse(
                    &invalid,
                    "verify",
                    "ticket",
                    r"release-[0-9]+-[0-9]+-[0-9]+"
                )
                .is_none()
            );
        }
    }

    #[test]
    fn native_index_and_base_diff() {
        let root = std::env::temp_dir().join(format!("guard-native-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir_all(root.join(".source/workflows")).unwrap();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&root)
                    .env("GIT_CONFIG_GLOBAL", root.join("empty-gitconfig"))
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@example.org"]);
        git(&["config", "user.name", "fixture"]);
        let audit = || {
            let mut result = AuditOutcome::empty();
            check(&load_snapshot(&root).unwrap(), &root, &mut result);
            result
        };
        fs::write(root.join(VERIFY), VERIFY_TS).unwrap();
        fs::write(
            root.join(FREEZE),
            VERIFY_TS
                .replace("verify", "freeze")
                .replace("ticket", "quality")
                .replace("release-0-1-1", "main"),
        )
        .unwrap();
        fs::write(root.join(LOCK), BINDING).unwrap();
        let config = ".source/tsconfig.json";
        fs::write(root.join(config), "{}").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "base"]);
        fs::write(root.join(VERIFY), "export default dynamic()").unwrap();
        let clean = audit();
        assert!(clean.diagnostics.is_empty() && clean.violations.is_empty());
        for mode in ["100644", "120000", "160000"] {
            let mut snapshot = load_snapshot(&root).unwrap();
            let mut entry = snapshot.entries[0].clone();
            entry.path = ".source/.modules".into();
            entry.mode = mode.into();
            snapshot.entries.push(entry);
            let mut out = AuditOutcome::empty();
            check(&snapshot, &root, &mut out);
            assert!(
                out.diagnostics
                    .iter()
                    .any(|d| d.required && d.rule_id == "AG-CI-004"),
                "{mode}"
            );
        }
        git(&["add", VERIFY]);
        assert!(
            audit()
                .diagnostics
                .iter()
                .any(|d| d.required && d.rule_id == "AG-CI-004")
        );
        fs::write(root.join(VERIFY), VERIFY_TS).unwrap();
        for invalid in [
            BINDING.replace(SHA, &"b".repeat(40)),
            BINDING.replace("sha256:", ""),
            BINDING.replace("\"version\":1", "\"version\":1,\"version\":1"),
        ] {
            fs::write(root.join(LOCK), invalid).unwrap();
            git(&["add", "-A"]);
            assert!(
                audit()
                    .diagnostics
                    .iter()
                    .any(|d| d.required && d.rule_id == "AG-CI-004")
            );
        }
        fs::remove_file(root.join(FREEZE)).unwrap();
        fs::remove_file(root.join(LOCK)).unwrap();
        fs::write(root.join(config), "{\"include\":[]}").unwrap();
        git(&["add", "-A"]);
        assert!(
            audit()
                .violations
                .iter()
                .any(|v| v.rule_id == AgRuleId::AgCi001 && v.file == FREEZE)
        );
        git(&["commit", "-qm", "candidate"]);
        let (deleted, errors) = gate_diff::check(&root, "HEAD~1", true);
        assert!(errors.is_empty());
        let (changed, errors) =
            gate_surface::check(&root, "HEAD~1", true, IsoDate::parse("2026-12-18").unwrap());
        assert!(errors.is_empty());
        for file in [FREEZE, LOCK] {
            assert!(deleted.iter().any(|v| v.file == file));
        }
        for file in [FREEZE, LOCK, config] {
            assert!(changed.iter().any(|v| v.file == file));
        }
        fs::remove_dir_all(root).unwrap();
    }
}
