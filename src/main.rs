mod analyzer;
mod cli;
mod error;
mod output;
mod parser;
mod run;
mod sanitizers;
mod sinks;

use clap::Parser;
use cli::Cli;

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    match run::run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::from(2)
        }
    }
}
