use super::{SinkCategory, SinkPattern, Severity, TaintedArgSpec};

pub fn patterns() -> Vec<SinkPattern> {
    vec![
        SinkPattern {
            receiver_type: Some("Process"),
            method_name: "Start",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::CommandInjection,
            severity: Severity::High,
            description: "Tainted value passed to Process.Start()",
        },
        // ProcessStartInfo constructor — first arg is executable path
        SinkPattern {
            receiver_type: Some("ProcessStartInfo"),
            method_name: "new",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::CommandInjection,
            severity: Severity::High,
            description: "Tainted value passed to ProcessStartInfo constructor",
        },
        // Shell execution via cmd.exe
        SinkPattern {
            receiver_type: None,
            method_name: "Shell",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::CommandInjection,
            severity: Severity::High,
            description: "Tainted value passed to Shell execution",
        },
    ]
}
