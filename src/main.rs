use std::process::ExitCode;

use clap::Parser;

use sealix::{
    cli::{Cli, Command},
    report::EXIT_ERROR,
};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("sealix: error: {e:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let name = match cli.command {
        Command::Init => "init",
        Command::Seal(_) => "seal",
        Command::Reveal(_) => "reveal",
        Command::Env(_) => "env",
        Command::Status(_) => "status",
        Command::Check(_) => "check",
        Command::Passwd(_) => "passwd",
    };
    anyhow::bail!("`{name}` is not implemented yet")
}
