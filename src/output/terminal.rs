use colored::Colorize;

use crate::analyzer::taint::Finding;
use crate::error::Result;
use crate::sinks::{Severity, SinkCategory};

use super::Reporter;

pub struct ColoredReporter;

impl Reporter for ColoredReporter {
    fn report(&self, findings: &[Finding], entry_point: &str) -> Result<()> {
        if findings.is_empty() {
            println!("{}", "No findings.".green());
            return Ok(());
        }

        println!(
            "\n{} {} finding(s) in entry point: {}\n",
            "sca".bold(),
            findings.len(),
            entry_point.cyan()
        );

        for (i, finding) in findings.iter().enumerate() {
            print_finding(i + 1, finding);
        }

        // Summary line
        let highs = findings.iter().filter(|f| f.severity == Severity::High).count();
        let meds = findings.iter().filter(|f| f.severity == Severity::Medium).count();
        let lows = findings.iter().filter(|f| f.severity == Severity::Low).count();

        println!(
            "{} {} {} {}",
            format!("Summary: {} total |", findings.len()).bold(),
            format!("{highs} HIGH").red().bold(),
            format!("| {meds} MEDIUM").yellow(),
            format!("| {lows} LOW").white(),
        );

        Ok(())
    }
}

fn print_finding(num: usize, finding: &Finding) {
    let severity_str = match finding.severity {
        Severity::High => format!("[{}]", finding.severity).red().bold(),
        Severity::Medium => format!("[{}]", finding.severity).yellow().bold(),
        Severity::Low => format!("[{}]", finding.severity).white().bold(),
    };

    let category_str = format!("{}", finding.category);
    let category_colored = match finding.category {
        SinkCategory::SqlInjection => category_str.red(),
        SinkCategory::Xss => category_str.yellow(),
        SinkCategory::OpenRedirect => category_str.yellow(),
        SinkCategory::CommandInjection => category_str.red(),
        SinkCategory::Ssrf => category_str.red(),
    };

    println!("  {} {} — {}", severity_str, category_colored, finding.sink_description);
    println!(
        "  {}  {}:{}",
        "Sink:".dimmed(),
        finding.sink_file.cyan(),
        finding.sink_line
    );

    if !finding.taint_path.is_empty() {
        println!("  {}", "Taint path:".bold().underline());
        for (step, hop) in finding.taint_path.iter().enumerate() {
            let is_sink = step + 1 == finding.taint_path.len();
            let line = if is_sink {
                format!("    {:>2}. {}", step + 1, hop.description).red().to_string()
            } else {
                format!("    {:>2}. {}", step + 1, hop.description)
            };
            println!("{}", line);
            if !hop.file.is_empty() && hop.line > 0 {
                println!("        {} {}:{}", "→".dimmed(), hop.file.dimmed(), hop.line);
            }
        }
    }

    println!("  {}", "─".repeat(60).dimmed());
    println!();
}
