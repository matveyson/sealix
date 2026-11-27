use std::{ffi::OsString, path::PathBuf};

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "sealix",
    version,
    about = "Commit encrypted project secrets, keep configuration readable",
    propagate_version = true,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create .sealixrc.yaml and a passphrase-protected project key.
    Init,

    /// Encrypt configured files; unchanged values are restored without a key.
    Seal(FileArgs),

    /// Decrypt configured files in place. Always asks for the passphrase.
    Reveal(FileArgs),

    /// Run a command with decrypted .env values in its environment.
    Env(EnvArgs),

    /// Show sealed, revealed and mixed configured files.
    Status(FileArgs),

    /// Validate managed files without a key (CI, pre-commit hook).
    Check(CheckArgs),

    /// Change the passphrase; rotates the master key by default.
    Passwd(PasswdArgs),
}

#[derive(Debug, Args)]
pub struct FileArgs {
    /// Configured files to select (default: all configured files).
    #[arg(value_name = "FILE")]
    pub files: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct EnvArgs {
    /// Configured .env file to load (repeatable; default: all configured .env files).
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    pub files: Vec<PathBuf>,

    /// Command to run, after `--`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub command: Vec<OsString>,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Inspect content staged in the Git index instead of the working tree.
    #[arg(long)]
    pub staged: bool,
}

#[derive(Debug, Args)]
pub struct PasswdArgs {
    /// Only rewrap the existing master key; old envelopes in Git history stay usable.
    #[arg(long)]
    pub no_rotate: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("sealix").chain(args.iter().copied()))
    }

    #[test]
    fn definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn seal_defaults_to_all_files() {
        let Command::Seal(args) = parse(&["seal"]).unwrap().command else {
            panic!("expected seal")
        };
        assert!(args.files.is_empty());
    }

    #[test]
    fn reveal_accepts_files() {
        let Command::Reveal(args) = parse(&["reveal", ".env", "config/app.json"])
            .unwrap()
            .command
        else {
            panic!("expected reveal")
        };
        assert_eq!(args.files.len(), 2);
    }

    #[test]
    fn env_preserves_child_arguments() {
        let Command::Env(args) =
            parse(&["env", "-f", ".env", "--", "node", "--inspect", "-e", "1"])
                .unwrap()
                .command
        else {
            panic!("expected env")
        };
        assert_eq!(args.files, [PathBuf::from(".env")]);
        assert_eq!(args.command, ["node", "--inspect", "-e", "1"]);
    }

    #[test]
    fn env_requires_command() {
        assert!(parse(&["env"]).is_err());
    }

    #[test]
    fn check_and_passwd_flags() {
        assert!(matches!(
            parse(&["check", "--staged"]).unwrap().command,
            Command::Check(CheckArgs { staged: true })
        ));
        assert!(matches!(
            parse(&["passwd", "--no-rotate"]).unwrap().command,
            Command::Passwd(PasswdArgs { no_rotate: true })
        ));
    }

    #[test]
    fn no_passphrase_argument() {
        assert!(parse(&["reveal", "--passphrase", "x"]).is_err());
    }
}
