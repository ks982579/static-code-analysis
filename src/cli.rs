use clap::{Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "sca",
    about = "Static taint analysis for C# MVC codebases",
    version
)]
pub struct Cli {
    /// Root of the C# project to scan
    #[arg(default_value = ".")]
    pub project_root: PathBuf,

    /// Path to the .cs file containing the entry method
    #[arg(short, long)]
    pub file: PathBuf,

    /// Entry method name (the MVC action to analyze)
    #[arg(short, long)]
    pub method: String,

    /// Class containing the entry method (optional; if omitted all matches are analyzed)
    #[arg(short, long)]
    pub class: Option<String>,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Maximum call graph traversal depth
    #[arg(long, default_value_t = 10)]
    pub max_depth: usize,

    /// Only scan .cs files whose path contains this substring
    #[arg(long)]
    pub include_path: Option<String>,

    /// Exclude .cs files whose path contains this substring
    #[arg(long)]
    pub exclude_path: Option<String>,

    /// Show taint propagation debug trace
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Json,
}
