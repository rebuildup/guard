use std::env;
use std::ffi::OsString;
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
        Invocation::Invalid(argument) => {
            eprintln!(
                "error: unrecognized argument `{}`\n\nUsage: {NAME} [--help] [--version]",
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
    Invalid(OsString),
}

fn parse_invocation(args: &[OsString]) -> Invocation {
    let Some(first) = args.first() else {
        return Invocation::Help;
    };

    if args.len() != 1 {
        return Invocation::Invalid(args[1].clone());
    }

    if first == "--help" || first == "-h" {
        Invocation::Help
    } else if first == "--version" || first == "-V" {
        Invocation::Version
    } else {
        Invocation::Invalid(first.clone())
    }
}

fn print_help() {
    println!(
        "{NAME} {VERSION}\n\nA development scaffold for a Git pre-commit rule enforcement CLI.\nThe inspection engine is not implemented yet.\n\nUsage:\n  {NAME} --help\n  {NAME} --version"
    );
}

#[cfg(test)]
mod tests {
    use super::{Invocation, parse_invocation};
    use std::ffi::OsString;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn no_arguments_request_help() {
        assert_eq!(parse_invocation(&[]), Invocation::Help);
    }

    #[test]
    fn long_and_short_help_flags_request_help() {
        assert_eq!(parse_invocation(&args(&["--help"])), Invocation::Help);
        assert_eq!(parse_invocation(&args(&["-h"])), Invocation::Help);
    }

    #[test]
    fn long_and_short_version_flags_request_version() {
        assert_eq!(parse_invocation(&args(&["--version"])), Invocation::Version);
        assert_eq!(parse_invocation(&args(&["-V"])), Invocation::Version);
    }

    #[test]
    fn unexpected_arguments_are_invalid() {
        assert_eq!(
            parse_invocation(&args(&["inspect"])),
            Invocation::Invalid(OsString::from("inspect"))
        );
        assert_eq!(
            parse_invocation(&args(&["--help", "extra"])),
            Invocation::Invalid(OsString::from("extra"))
        );
    }
}
