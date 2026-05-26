use crate::analyzer::taint::Finding;
use crate::error::Result;

use super::Reporter;

pub struct JsonReporter;

impl Reporter for JsonReporter {
    fn report(&self, findings: &[Finding], entry_point: &str) -> Result<()> {
        use std::collections::HashMap;

        let highs = findings.iter().filter(|f| f.severity == crate::sinks::Severity::High).count();
        let meds = findings.iter().filter(|f| f.severity == crate::sinks::Severity::Medium).count();
        let lows = findings.iter().filter(|f| f.severity == crate::sinks::Severity::Low).count();

        let output = serde_json::json!({
            "tool": "sca",
            "version": env!("CARGO_PKG_VERSION"),
            "entry_point": entry_point,
            "findings": findings,
            "summary": {
                "total": findings.len(),
                "high": highs,
                "medium": meds,
                "low": lows,
            }
        });

        println!("{}", serde_json::to_string_pretty(&output)?);
        Ok(())
    }
}
