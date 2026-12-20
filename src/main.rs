use guard::adapters;
use guard::cache::ConformanceCache;
use guard::checks;
use guard::commands;
use guard::config;
use guard::doctor;
use guard::hook;
use guard::index;
use guard::invocation_log::InvocationLog;
use guard::report::{Format, Report};
use guard::rule::loader;
use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const NAME: &str = env!("CARGO_PKG_NAME");
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    match parse_invocation(&args) {
        Invocation::Help => {
            print_help();
            ExitCode::SUCCESS
        }
        Invocation::Version => {
            println!("{NAME} {VERSION}");
            ExitCode::SUCCESS
        }
        Invocation::Setup { uninstall } => run_setup(uninstall),
        Invocation::Check {
            rules,
            root,
            no_cache,
            all,
            emit_baseline,
            base,
            format,
        } => run_check(
            &rules,
            &root,
            no_cache,
            all,
            emit_baseline.as_deref(),
            base.as_deref(),
            format,
        ),
        Invocation::Status => run_status(),
        Invocation::Doctor => {
            let (out, code) = doctor::run();
            print!("{out}");
            ExitCode::from(code)
        }
        Invocation::Invalid(argument) => {
            eprintln!(
                "error: unrecognized argument `{}`\n\nUsage: {NAME} [--help] [--version] <command>\n\nCommands:\n  setup [--uninstall]  install or remove the global git hook shims\n  check                check the git index against the rule catalog and AG-* rules\n  status               show configuration, catalog, and cache state\n  doctor               diagnose hook, rules, tools, and cache",
                argument.to_string_lossy()
            );
            ExitCode::from(2)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Invocation {
    Help,
    Version,
    Setup {
        uninstall: bool,
    },
    Check {
        rules: Vec<PathBuf>,
        root: PathBuf,
        no_cache: bool,
        all: bool,
        emit_baseline: Option<PathBuf>,
        base: Option<String>,
        format: Format,
    },
    Status,
    Doctor,
    Invalid(OsString),
}

fn parse_invocation(args: &[OsString]) -> Invocation {
    let Some(first) = args.first() else {
        return Invocation::Help;
    };
    if first == "--help" || first == "-h" {
        return if args.len() == 1 {
            Invocation::Help
        } else {
            Invocation::Invalid(args[1].clone())
        };
    }
    if first == "--version" || first == "-V" {
        return if args.len() == 1 {
            Invocation::Version
        } else {
            Invocation::Invalid(args[1].clone())
        };
    }
    match first.to_string_lossy().as_ref() {
        "setup" => parse_setup(&args[1..]),
        "check" => parse_check(&args[1..]),
        "status" => {
            if args.len() == 1 {
                Invocation::Status
            } else {
                Invocation::Invalid(args[1].clone())
            }
        }
        "doctor" => {
            if args.len() == 1 {
                Invocation::Doctor
            } else {
                Invocation::Invalid(args[1].clone())
            }
        }
        _ => Invocation::Invalid(first.clone()),
    }
}

fn parse_setup(args: &[OsString]) -> Invocation {
    match args {
        [] => Invocation::Setup { uninstall: false },
        [a] if a == "--uninstall" => Invocation::Setup { uninstall: true },
        [a] => Invocation::Invalid(a.clone()),
        [a, ..] => Invocation::Invalid(a.clone()),
    }
}

fn parse_check(args: &[OsString]) -> Invocation {
    let mut rules = Vec::new();
    let mut root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut no_cache = false;
    let mut all = false;
    let mut emit_baseline = None;
    let mut base = None;
    let mut format = Format::Text;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_string_lossy().into_owned();
        match arg.as_str() {
            "--rules" | "-r" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Invocation::Invalid(OsString::from("--rules"));
                };
                rules.push(PathBuf::from(v));
            }
            "--root" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Invocation::Invalid(OsString::from("--root"));
                };
                root = PathBuf::from(v);
            }
            "--base" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Invocation::Invalid(OsString::from("--base"));
                };
                // A known option after `--base` means the value is missing;
                // do not consume it as a ref (same as trailing `--base`).
                if matches!(
                    v.to_string_lossy().as_ref(),
                    "--rules"
                        | "-r"
                        | "--root"
                        | "--base"
                        | "--format"
                        | "--no-cache"
                        | "--all"
                        | "--emit-baseline"
                ) {
                    return Invocation::Invalid(OsString::from("--base"));
                }
                base = Some(v.to_string_lossy().into_owned());
            }
            "--format" => {
                i += 1;
                let Some(v) = args.get(i).map(|v| v.to_string_lossy().into_owned()) else {
                    return Invocation::Invalid(OsString::from("--format"));
                };
                format = match v.as_str() {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    other => {
                        return Invocation::Invalid(OsString::from(other));
                    }
                };
            }
            "--no-cache" => no_cache = true,
            "--all" => all = true,
            "--emit-baseline" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Invocation::Invalid(OsString::from("--emit-baseline"));
                };
                emit_baseline = Some(PathBuf::from(v));
            }
            other => return Invocation::Invalid(OsString::from(other)),
        }
        i += 1;
    }
    Invocation::Check {
        rules,
        root,
        no_cache,
        all,
        emit_baseline,
        base,
        format,
    }
}

fn run_setup(uninstall: bool) -> ExitCode {
    let result = if uninstall {
        hook::uninstall()
    } else {
        hook::setup()
    };
    match result {
        Ok(actions) => {
            for a in &actions {
                println!("guard: {a}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("guard: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_check(
    rules: &[PathBuf],
    root: &Path,
    no_cache: bool,
    all: bool,
    emit_baseline: Option<&Path>,
    base: Option<&str>,
    format: Format,
) -> ExitCode {
    let mut operation = InvocationLog::new(root, VERSION);
    let code = run_check_inner(
        rules,
        root,
        no_cache,
        all,
        emit_baseline,
        base,
        format,
        &mut operation,
    );
    if let Err(error) = operation.write() {
        eprintln!("guard: warning: operation log could not be written: {error}");
    }
    code
}

#[allow(clippy::too_many_arguments)] // reason: internal entry-point plumbing, not a test/lint-gate suppression
fn run_check_inner(
    rules: &[PathBuf],
    root: &Path,
    no_cache: bool,
    all: bool,
    emit_baseline: Option<&Path>,
    base: Option<&str>,
    format: Format,
    operation: &mut InvocationLog,
) -> ExitCode {
    let roots = match config::rule_roots(rules) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("guard: {e}");
            operation.diagnostic("rule_roots_unavailable");
            return ExitCode::from(1);
        }
    };
    // Rule-file parsing is registry-independent, so it overlaps the index
    // snapshot; check resolution and the catalog merge run after the
    // registry loads. The required-root adoption check reuses the same
    // per-root outcomes, so rule files are parsed exactly once.
    let (snapshot_git, parse) = std::thread::scope(|s| {
        let snapshot = s.spawn(|| index::load_snapshot_and_git_dir(root));
        let parse = loader::begin_catalog_load(&roots);
        (snapshot.join().unwrap(), parse)
    });
    let (snapshot, git_dir) = match snapshot_git {
        Ok(v) => v,
        Err(e) => {
            eprintln!("guard: index snapshot failed: {e}");
            operation.diagnostic("index_snapshot_failed");
            return ExitCode::from(1);
        }
    };
    let repo_root = std::path::PathBuf::from(&snapshot.root);
    operation.repo_root(&repo_root);
    let registry = match commands::load_registry(&snapshot, &repo_root) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("guard: command registry load failed: {e}");
            operation.diagnostic("command_registry_load_failed");
            return ExitCode::from(1);
        }
    };
    let required = match config::required_rule_roots(rules) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("guard: {e}");
            operation.diagnostic("required_roots_invalid");
            return ExitCode::from(1);
        }
    };
    let load = loader::finish_catalog_load(parse, registry.as_ref());
    let verify_result = loader::verify_required_roots_detailed(&load, &required, registry.as_ref());
    let catalog_result = load.catalog;
    // Adoption contract: config-declared required roots (e.g. the synced
    // common catalog) must each contribute their minimum rules. Explicit
    // --rules runs are manual verification and skip this.
    if !required.is_empty()
        && let Err(e) = verify_result
    {
        eprintln!("guard: required catalog check failed\n{e}");
        operation.diagnostic("required_catalog_check_failed");
        return ExitCode::from(1);
    }
    let catalog = match catalog_result {
        Ok(c) => c,
        Err(e) => {
            eprintln!("guard: rule catalog load failed\n{e}");
            operation.diagnostic("rule_catalog_load_failed");
            return ExitCode::from(1);
        }
    };
    operation.catalog(&catalog.rules);
    let mut runner =
        adapters::ExternalRunner::new(&snapshot, registry).with_git_dir(git_dir.clone());
    // Machine-local conformance cache under the worktree's git dir. A load
    // failure degrades to a full check, never to a wrong result.
    // Baseline emission needs every external finding, including ones a
    // committed baseline would suppress, so it always runs uncached.
    let cache_disabled = no_cache || emit_baseline.is_some();
    let mut cache = if cache_disabled {
        None
    } else {
        Some(ConformanceCache::load(&git_dir))
    };
    let (mut violations, mut diagnostics, baseline_candidates) =
        checks::run_catalog(&catalog.rules, &snapshot, &mut runner, cache.as_mut());

    // AG-* rules (aude-skills enforcement, ADR-0038): always-on builtin
    // audit over the same index snapshot, merged into the same report and
    // exit code. The diff base for AG-GATE-001 is `--base` or, in CI,
    // `GITHUB_BASE_REF`.
    let ag_base = base
        .map(str::to_string)
        .or_else(|| env::var("GITHUB_BASE_REF").ok().filter(|v| !v.is_empty()));
    let audit_input = checks::ag::AuditInput {
        snapshot: &snapshot,
        base: ag_base.as_deref(),
        base_strict: base.is_some(),
        today: checks::ag::waiver::IsoDate::today(),
    };
    let audit = checks::ag::run_audit(&audit_input);
    for v in audit.violations {
        let required = v.required();
        violations.push(crate::checks::Violation {
            rule_id: v.rule_id.as_str().to_string(),
            rule_title: v.rule_id.as_str().to_string(),
            check: "ag".to_string(),
            path: v.file,
            condition: v.message.clone(),
            message: v.message,
            suggestion: None,
            action: Some(v.action.to_string()),
            required,
            line: v.line,
            remediation_ref: Some(v.remediation_ref.to_string()),
        });
    }
    diagnostics.extend(audit.diagnostics);

    if let Some(path) = emit_baseline {
        match guard::checks::baseline::Baseline::to_json(&baseline_candidates).and_then(|body| {
            std::fs::write(path, format!("{body}\n"))
                .map_err(|e| format!("failed to write {}: {e}", path.display()))
        }) {
            Ok(()) => eprintln!(
                "guard: wrote {} baseline entr{} to {} (baselines never apply to \
                 AG-* rules and must not be used to hide technical debt)",
                baseline_candidates.len(),
                if baseline_candidates.len() == 1 {
                    "y"
                } else {
                    "ies"
                },
                path.display()
            ),
            Err(e) => {
                eprintln!("guard: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if let Some(c) = cache.as_mut()
        && let Err(e) = c.save()
    {
        eprintln!("guard: warning: conformance cache save failed: {e}");
    }
    let mut report = Report {
        violations,
        diagnostics,
        format,
    };
    if all {
        report.escalate_all();
    }
    operation.report(&report);
    print!("{}", report.render());
    ExitCode::from(report.exit_code())
}

fn run_status() -> ExitCode {
    let mut out = String::new();
    match config::config_dir() {
        Some(dir) => out.push_str(&format!("config dir: {}\n", dir.display())),
        None => out.push_str("config dir: (unresolved)\n"),
    }
    match config::rule_roots(&[]) {
        Ok(roots) => {
            for r in &roots {
                out.push_str(&format!("rule root: {}\n", r.display()));
            }
            match config::required_rule_roots(&[]) {
                Ok(required) => {
                    for req in &required {
                        out.push_str(&format!(
                            "required root: {} (min {} rule(s))\n",
                            req.path.display(),
                            req.min_rules
                        ));
                    }
                }
                Err(e) => out.push_str(&format!("required roots: {e}\n")),
            }
            let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            if let Ok(snapshot) = index::load_snapshot(&cwd) {
                let repo_root = snapshot.root.clone();
                let registry = commands::load_registry(&snapshot, Path::new(&repo_root))
                    .ok()
                    .flatten();
                match loader::load_catalog_with_registry(&roots, registry.as_ref()) {
                    Ok(cat) => {
                        out.push_str(&format!("catalog: {} rule(s)\n", cat.rules.len()));
                        for line in doctor::tool_report(&roots) {
                            out.push_str(&format!("{line}\n"));
                        }
                    }
                    Err(e) => out.push_str(&format!("catalog: load failed\n{e}")),
                }
                if let Ok(git_dir) = index::git_dir(&cwd) {
                    let cache = ConformanceCache::load(&git_dir);
                    let (rules, snapshots) = cache.stats();
                    out.push_str(&format!(
                        "cache: {} rule(s), {} snapshot(s) at {}\n",
                        rules,
                        snapshots,
                        ConformanceCache::path_for_git_dir(&git_dir).display()
                    ));
                }
            } else {
                out.push_str("repo: (not inside a git worktree)\n");
            }
        }
        Err(e) => out.push_str(&format!("rules: {e}\n")),
    }
    print!("{out}");
    ExitCode::SUCCESS
}

fn print_help() {
    println!(
        "{NAME} {VERSION}\n\n\
         Enforce concrete development rules on the Git index from global git hook shims.\n\n\
         Usage:\n  {NAME} --help\n  {NAME} --version\n  {NAME} setup [--uninstall]\n  \
         {NAME} check [--rules <dir>...] [--root <path>] [--no-cache] [--all] \
         [--emit-baseline <path>] [--base <ref>] [--format text|json]\n  \
         {NAME} status\n  {NAME} doctor\n\n\
         `--emit-baseline` records baseline entries for external rule checks only. \
         Baselines never apply to `AG-*` rules and must not be used to hide \
         technical debt."
    );
}

#[cfg(test)]
mod tests {
    use super::{Invocation, parse_check, parse_invocation};
    use std::ffi::OsString;
    use std::path::PathBuf;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn no_arguments_request_help() {
        assert_eq!(parse_invocation(&[]), Invocation::Help);
    }

    #[test]
    fn help_and_version_flags() {
        assert_eq!(parse_invocation(&args(&["--help"])), Invocation::Help);
        assert_eq!(parse_invocation(&args(&["-V"])), Invocation::Version);
    }

    #[test]
    fn check_requires_rules_dir() {
        assert!(matches!(
            parse_invocation(&args(&["check"])),
            Invocation::Check { .. }
        ));
    }

    #[test]
    fn check_parses_rules_and_root() {
        match parse_invocation(&args(&[
            "check",
            "--rules",
            "rules/common",
            "--rules",
            "rules/repo",
            "--root",
            "/tmp/x",
        ])) {
            Invocation::Check {
                rules,
                root,
                no_cache,
                all,
                emit_baseline,
                ..
            } => {
                assert_eq!(
                    rules,
                    vec![PathBuf::from("rules/common"), PathBuf::from("rules/repo")]
                );
                assert_eq!(root, PathBuf::from("/tmp/x"));
                assert!(!no_cache);
                assert!(!all);
                assert_eq!(emit_baseline, None);
            }
            other => panic!("expected Check, got {other:?}"),
        }
    }

    #[test]
    fn check_parses_all_and_no_cache() {
        match parse_invocation(&args(&["check", "--all", "--no-cache"])) {
            Invocation::Check {
                rules,
                no_cache,
                all,
                ..
            } => {
                assert!(rules.is_empty());
                assert!(no_cache);
                assert!(all);
            }
            other => panic!("expected Check, got {other:?}"),
        }
    }

    #[test]
    fn check_rejects_unknown_flag() {
        assert!(matches!(
            parse_invocation(&args(&["check", "--rules", "r", "--bogus"])),
            Invocation::Invalid(_)
        ));
    }

    #[test]
    fn parse_check_missing_value_is_invalid() {
        assert!(matches!(
            parse_check(&args(&["--rules"])),
            Invocation::Invalid(_)
        ));
    }

    #[test]
    fn check_base_followed_by_known_option_is_invalid() {
        assert!(matches!(
            parse_check(&args(&["--base", "--no-cache"])),
            Invocation::Invalid(_)
        ));
        assert!(matches!(
            parse_check(&args(&["--base"])),
            Invocation::Invalid(_)
        ));
        // A real ref value still parses.
        match parse_check(&args(&["--base", "main", "--no-cache"])) {
            Invocation::Check { base, no_cache, .. } => {
                assert_eq!(base.as_deref(), Some("main"));
                assert!(no_cache);
            }
            other => panic!("expected Check, got {other:?}"),
        }
    }

    #[test]
    fn setup_and_doctor_subcommands() {
        assert_eq!(
            parse_invocation(&args(&["setup"])),
            Invocation::Setup { uninstall: false }
        );
        assert_eq!(
            parse_invocation(&args(&["setup", "--uninstall"])),
            Invocation::Setup { uninstall: true }
        );
        assert_eq!(parse_invocation(&args(&["status"])), Invocation::Status);
        assert_eq!(parse_invocation(&args(&["doctor"])), Invocation::Doctor);
        assert!(matches!(
            parse_invocation(&args(&["setup", "--bogus"])),
            Invocation::Invalid(_)
        ));
    }
}
