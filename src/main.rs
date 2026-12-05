use guard::adapters;
use guard::checks;
use guard::commands;
use guard::index;
use guard::report::Report;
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
        Invocation::Check {
            rules,
            root,
            no_cache,
        } => run_check(&rules, &root, no_cache),
        Invocation::Invalid(argument) => {
            eprintln!(
                "error: unrecognized argument `{}`\n\nUsage: {NAME} [--help] [--version] check --rules <dir> [--rules <dir>...] [--root <path>]",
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
    Check {
        rules: Vec<PathBuf>,
        root: PathBuf,
        no_cache: bool,
    },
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
    if first == "check" {
        return parse_check(&args[1..]);
    }
    Invocation::Invalid(first.clone())
}

fn parse_check(args: &[OsString]) -> Invocation {
    let mut rules = Vec::new();
    let mut root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut no_cache = false;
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
            "--no-cache" => no_cache = true,
            other => return Invocation::Invalid(OsString::from(other)),
        }
        i += 1;
    }
    if rules.is_empty() {
        return Invocation::Invalid(OsString::from("check requires --rules <dir>"));
    }
    Invocation::Check {
        rules,
        root,
        no_cache,
    }
}

fn run_check(rules: &[PathBuf], root: &Path, no_cache: bool) -> ExitCode {
    let snapshot = match index::load_snapshot(root) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("guard: index snapshot failed: {e}");
            return ExitCode::from(1);
        }
    };
    let repo_root = std::path::PathBuf::from(&snapshot.root);
    let registry = match commands::load_registry(&snapshot, &repo_root) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("guard: command registry load failed: {e}");
            return ExitCode::from(1);
        }
    };
    let catalog = match loader::load_catalog_with_registry(rules, registry.as_ref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("guard: rule catalog load failed\n{e}");
            return ExitCode::from(1);
        }
    };
    let mut runner = adapters::ExternalRunner::new(&snapshot, registry);
    // Machine-local conformance cache under the worktree's git dir. A load
    // failure degrades to a full check, never to a wrong result.
    let mut cache = if no_cache {
        None
    } else {
        index::git_dir(root)
            .ok()
            .map(|dir| guard::cache::ConformanceCache::load(&dir))
    };
    let (violations, diagnostics) =
        checks::run_catalog(&catalog.rules, &snapshot, &mut runner, cache.as_mut());
    if let Some(c) = cache.as_mut()
        && let Err(e) = c.save()
    {
        eprintln!("guard: warning: conformance cache save failed: {e}");
    }
    let report = Report {
        violations,
        diagnostics,
    };
    print!("{}", report.render());
    ExitCode::from(report.exit_code())
}

fn print_help() {
    println!(
        "{NAME} {VERSION}\n\nA development scaffold for a Git pre-commit rule enforcement CLI.\n\nUsage:\n  {NAME} --help\n  {NAME} --version\n  {NAME} check --rules <dir> [--rules <dir>...] [--root <path>] [--no-cache]"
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
            Invocation::Invalid(_)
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
            } => {
                assert_eq!(
                    rules,
                    vec![PathBuf::from("rules/common"), PathBuf::from("rules/repo")]
                );
                assert_eq!(root, PathBuf::from("/tmp/x"));
                assert!(!no_cache);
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
}
