/// Integration tests: each fixture file is analyzed end-to-end.
///
/// These tests parse a real .cs fixture, run the full taint analysis pipeline,
/// and assert on the findings produced.
use std::path::PathBuf;

use static_code_analysis::analyzer::Analyzer;
use static_code_analysis::cli::{Cli, OutputFormat};
use static_code_analysis::sinks::SinkCategory;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn run_analysis(fixture: &str, method: &str, class: Option<&str>) -> Vec<static_code_analysis::analyzer::taint::Finding> {
    let fixture_path = fixtures_dir().join(fixture);
    let project_root = fixtures_dir();

    let cli = Cli {
        project_root,
        file: fixture_path,
        method: method.to_string(),
        class: class.map(String::from),
        format: OutputFormat::Terminal,
        max_depth: 10,
        include_path: None,
        exclude_path: None,
        verbose: false,
    };

    Analyzer::run(&cli).expect("analysis should succeed")
}

#[test]
fn sql_injection_detected() {
    let findings = run_analysis("sql_injection.cs", "Search", Some("SearchController"));
    assert!(
        !findings.is_empty(),
        "Expected at least 1 SQL injection finding, got 0"
    );
    let sql_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.category == SinkCategory::SqlInjection)
        .collect();
    assert!(
        !sql_findings.is_empty(),
        "Expected a SqlInjection finding, got: {:?}",
        findings.iter().map(|f| &f.category).collect::<Vec<_>>()
    );
}

#[test]
fn xss_response_write_detected() {
    let findings = run_analysis("xss_response_write.cs", "Greet", Some("GreetController"));
    let xss: Vec<_> = findings.iter().filter(|f| f.category == SinkCategory::Xss).collect();
    assert!(
        !xss.is_empty(),
        "Expected an XSS finding, got: {:?}",
        findings.iter().map(|f| &f.category).collect::<Vec<_>>()
    );
}

#[test]
fn open_redirect_detected() {
    let findings = run_analysis("open_redirect.cs", "Login", Some("AuthController"));
    let redirects: Vec<_> = findings.iter().filter(|f| f.category == SinkCategory::OpenRedirect).collect();
    assert!(
        !redirects.is_empty(),
        "Expected an OpenRedirect finding, got: {:?}",
        findings.iter().map(|f| &f.category).collect::<Vec<_>>()
    );
}

#[test]
fn command_injection_detected() {
    let findings = run_analysis("command_injection.cs", "Generate", Some("ReportController"));
    let cmd: Vec<_> = findings.iter().filter(|f| f.category == SinkCategory::CommandInjection).collect();
    assert!(
        !cmd.is_empty(),
        "Expected a CommandInjection finding, got: {:?}",
        findings.iter().map(|f| &f.category).collect::<Vec<_>>()
    );
}

#[test]
fn ssrf_httpclient_detected() {
    let findings = run_analysis("ssrf_httpclient.cs", "Fetch", Some("ProxyController"));
    let ssrf: Vec<_> = findings.iter().filter(|f| f.category == SinkCategory::Ssrf).collect();
    assert!(
        !ssrf.is_empty(),
        "Expected an SSRF finding, got: {:?}",
        findings.iter().map(|f| &f.category).collect::<Vec<_>>()
    );
}

#[test]
fn sanitized_produces_no_sql_finding() {
    let findings = run_analysis("sanitized_clean.cs", "SafeSearch", Some("SafeController"));
    let sql: Vec<_> = findings.iter().filter(|f| f.category == SinkCategory::SqlInjection).collect();
    assert!(
        sql.is_empty(),
        "Expected no SQL injection findings (parameterized query), got: {:?}",
        sql
    );
}

#[test]
fn sanitized_produces_no_xss_finding() {
    let findings = run_analysis("sanitized_clean.cs", "SafeGreet", Some("SafeController"));
    let xss: Vec<_> = findings.iter().filter(|f| f.category == SinkCategory::Xss).collect();
    assert!(
        xss.is_empty(),
        "Expected no XSS findings (HtmlEncoded), got: {:?}",
        xss
    );
}

#[test]
fn inter_procedural_sql_detected() {
    let findings = run_analysis("inter_procedural.cs", "Profile", Some("UserController"));
    let sql: Vec<_> = findings.iter().filter(|f| f.category == SinkCategory::SqlInjection).collect();
    assert!(
        !sql.is_empty(),
        "Expected SQL injection finding traced through BuildQuery() helper, got: {:?}",
        findings
    );
    // Taint path should have more than 1 hop (crosses method boundary)
    let max_hops = sql.iter().map(|f| f.taint_path.len()).max().unwrap_or(0);
    assert!(
        max_hops >= 2,
        "Expected taint path with >= 2 hops for inter-procedural case, got {max_hops}"
    );
}
