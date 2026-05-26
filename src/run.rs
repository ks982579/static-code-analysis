use crate::analyzer::Analyzer;
use crate::cli::{Cli, OutputFormat};
use crate::error::Result;
use crate::output::{json::JsonReporter, terminal::ColoredReporter, Reporter};

pub fn run(cli: Cli) -> Result<std::process::ExitCode> {
    let entry_point = format!(
        "{}{}",
        cli.class.as_deref().map(|c| format!("{c}.")).unwrap_or_default(),
        cli.method
    );

    let findings = Analyzer::run(&cli)?;

    let reporter: Box<dyn Reporter> = match cli.format {
        OutputFormat::Terminal => Box::new(ColoredReporter),
        OutputFormat::Json => Box::new(JsonReporter),
    };

    reporter.report(&findings, &entry_point)?;

    Ok(if findings.is_empty() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    })
}
