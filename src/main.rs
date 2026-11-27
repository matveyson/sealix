mod cli;

use std::process::ExitCode;

use clap::Parser;

use cli::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let name = match cli.command {
        Command::Init => "init",
        Command::Seal(_) => "seal",
        Command::Reveal(_) => "reveal",
        Command::Env(_) => "env",
        Command::Status(_) => "status",
        Command::Check(_) => "check",
        Command::Passwd(_) => "passwd",
    };
    eprintln!("sealix {name}: not implemented yet");
    ExitCode::from(1)
}
