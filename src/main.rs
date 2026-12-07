use std::process::ExitCode;

use clap::Parser;

use sealix::{
    cli::{Cli, Command},
    commands::{Context, env, init, passwd, reveal, seal, status},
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
        Command::Reveal(args) => return reveal::run(&mut ctx, &args.files),
        Command::Env(args) => return env::run(&mut ctx, &args.files, &args.command),
        Command::Status(args) => return status::run(&mut ctx, &args.files),
        Command::Check(_) => "check",
        Command::Passwd(args) => return passwd::run(&mut ctx, args.no_rotate),
    };
    anyhow::bail!("`{name}` is not implemented yet")
}
