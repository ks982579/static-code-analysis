pub mod command;
pub mod redirect;
pub mod sql;
pub mod ssrf;
pub mod xss;

use serde::Serialize;

/// Which vulnerability category a sink belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SinkCategory {
    SqlInjection,
    OpenRedirect,
    Xss,
    CommandInjection,
    Ssrf,
}

impl std::fmt::Display for SinkCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SqlInjection => write!(f, "SQL Injection"),
            Self::OpenRedirect => write!(f, "Open Redirect"),
            Self::Xss => write!(f, "XSS"),
            Self::CommandInjection => write!(f, "Command Injection"),
            Self::Ssrf => write!(f, "SSRF"),
        }
    }
}

/// How taint triggers this sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintedArgSpec {
    /// Any argument being tainted triggers the sink.
    Any,
    /// Only the argument at this zero-based index.
    Position(u8),
    /// The receiver itself was constructed with tainted data.
    Constructor,
}

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::High => write!(f, "HIGH"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::Low => write!(f, "LOW"),
        }
    }
}

/// A single sink pattern — a data row, not logic.
pub struct SinkPattern {
    /// Expected receiver type name (None = match any receiver).
    pub receiver_type: Option<&'static str>,
    /// Method name to match.
    pub method_name: &'static str,
    /// Which argument positions carry dangerous taint.
    pub tainted_arg: TaintedArgSpec,
    pub category: SinkCategory,
    pub severity: Severity,
    pub description: &'static str,
}

/// A confirmed sink match returned by [`SinkRegistry::check`].
#[derive(Debug, Clone)]
pub struct SinkMatch {
    pub category: SinkCategory,
    pub severity: Severity,
    pub method_name: String,
    pub description: String,
}

/// Registry that aggregates all sink patterns from every category module.
pub struct SinkRegistry {
    patterns: Vec<SinkPattern>,
}

impl SinkRegistry {
    pub fn default_csharp() -> Self {
        let mut patterns = Vec::new();
        patterns.extend(sql::patterns());
        patterns.extend(xss::patterns());
        patterns.extend(redirect::patterns());
        patterns.extend(command::patterns());
        patterns.extend(ssrf::patterns());
        Self { patterns }
    }

    /// Check whether a method call with the given receiver type, method name,
    /// and tainted argument positions constitutes a sink hit.
    ///
    /// `receiver_type` — inferred type name of the receiver (best-effort).
    /// `method_name`   — the called method.
    /// `tainted_args`  — which argument positions are tainted (0-indexed).
    /// `receiver_tainted` — whether the receiver itself is tainted.
    pub fn check(
        &self,
        receiver_type: Option<&str>,
        method_name: &str,
        tainted_args: &[usize],
        receiver_tainted: bool,
    ) -> Option<SinkMatch> {
        for pattern in &self.patterns {
            if !method_name_matches(pattern.method_name, method_name) {
                continue;
            }
            if let Some(rt) = pattern.receiver_type {
                // receiver type must match if specified
                if !receiver_type.map(|r| receiver_type_matches(rt, r)).unwrap_or(false) {
                    continue;
                }
            }
            let triggered = match &pattern.tainted_arg {
                TaintedArgSpec::Any => !tainted_args.is_empty() || receiver_tainted,
                TaintedArgSpec::Position(pos) => tainted_args.contains(&(*pos as usize)),
                TaintedArgSpec::Constructor => receiver_tainted,
            };
            if triggered {
                return Some(SinkMatch {
                    category: pattern.category,
                    severity: pattern.severity,
                    method_name: method_name.to_string(),
                    description: pattern.description.to_string(),
                });
            }
        }
        None
    }
}

fn method_name_matches(pattern: &str, actual: &str) -> bool {
    // Support simple wildcard: "Execute*" matches "ExecuteReader", etc.
    if let Some(prefix) = pattern.strip_suffix('*') {
        actual.starts_with(prefix)
    } else {
        pattern == actual
    }
}

fn receiver_type_matches(pattern: &str, actual: &str) -> bool {
    // Match exact type name or qualified name ending with it.
    // e.g. pattern "SqlCommand" matches "System.Data.SqlClient.SqlCommand"
    actual == pattern || actual.ends_with(&format!(".{pattern}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> SinkRegistry {
        SinkRegistry::default_csharp()
    }

    #[test]
    fn detects_sql_execute_non_query() {
        let r = registry();
        let m = r.check(Some("SqlCommand"), "ExecuteNonQuery", &[0], false);
        // tainted arg 0, any arg triggers sql sink
        assert!(m.is_some());
        let m = m.unwrap();
        assert_eq!(m.category, SinkCategory::SqlInjection);
    }

    #[test]
    fn detects_sql_execute_reader() {
        let r = registry();
        let m = r.check(Some("SqlCommand"), "ExecuteReader", &[0], false);
        assert!(m.is_some());
        assert_eq!(m.unwrap().category, SinkCategory::SqlInjection);
    }

    #[test]
    fn detects_open_redirect() {
        let r = registry();
        let m = r.check(Some("HttpResponse"), "Redirect", &[0], false);
        assert!(m.is_some());
        assert_eq!(m.unwrap().category, SinkCategory::OpenRedirect);
    }

    #[test]
    fn detects_response_write_xss() {
        let r = registry();
        let m = r.check(Some("HttpResponse"), "Write", &[0], false);
        assert!(m.is_some());
        assert_eq!(m.unwrap().category, SinkCategory::Xss);
    }

    #[test]
    fn detects_process_start() {
        let r = registry();
        let m = r.check(Some("Process"), "Start", &[0], false);
        assert!(m.is_some());
        assert_eq!(m.unwrap().category, SinkCategory::CommandInjection);
    }

    #[test]
    fn detects_httpclient_get_async() {
        let r = registry();
        let m = r.check(Some("HttpClient"), "GetAsync", &[0], false);
        assert!(m.is_some());
        assert_eq!(m.unwrap().category, SinkCategory::Ssrf);
    }

    #[test]
    fn no_match_when_no_tainted_args() {
        let r = registry();
        // No tainted args, no tainted receiver
        let m = r.check(Some("SqlCommand"), "ExecuteNonQuery", &[], false);
        assert!(m.is_none());
    }

    #[test]
    fn no_match_for_unknown_method() {
        let r = registry();
        let m = r.check(None, "SafeMethod", &[0], false);
        assert!(m.is_none());
    }
}
