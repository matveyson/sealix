use std::process::ExitCode;

use clap::Parser;

use sealix::{
    cli::{Cli, Command},
    commands::{Context, check, env, init, passwd, reveal, seal, status},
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
    match cli.command {
        Command::Init => init::run(&mut ctx),
        Command::Seal(args) => seal::run(&mut ctx, &args.files),
        Command::Reveal(args) => reveal::run(&mut ctx, &args.files),
        Command::Env(args) => env::run(&mut ctx, &args.files, &args.command),
        Command::Status(args) => status::run(&mut ctx, &args.files),
        Command::Check(args) => check::run(&mut ctx, args.staged),
        Command::Passwd(args) => passwd::run(&mut ctx, args.no_rotate),
    }
}
