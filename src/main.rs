use std::process::ExitCode;

use clap::Parser;

use sealix::{
    cli::{Cli, Command},
    commands::{Context, init, seal},
    prompt::Terminal,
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
    let mut io = Terminal;
    let mut ctx = Context::from_env(&mut io)?;
    let name = match cli.command {
        Command::Init => return init::run(&mut ctx),
        Command::Seal(args) => return seal::run(&mut ctx, &args.files),
        Command::Reveal(_) => "reveal",
        Command::Env(_) => "env",
        Command::Status(_) => "status",
        Command::Check(_) => "check",
        Command::Passwd(_) => "passwd",
    };
    anyhow::bail!("`{name}` is not implemented yet")
}
