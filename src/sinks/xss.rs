use super::{SinkCategory, SinkPattern, Severity, TaintedArgSpec};

pub fn patterns() -> Vec<SinkPattern> {
    vec![
        SinkPattern {
            receiver_type: Some("HttpResponse"),
            method_name: "Write",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Xss,
            severity: Severity::High,
            description: "Tainted value written directly to HTTP response via Response.Write()",
        },
        // "Response" is the MVC controller property name for HttpResponse
        SinkPattern {
            receiver_type: Some("Response"),
            method_name: "Write",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Xss,
            severity: Severity::High,
            description: "Tainted value written directly to HTTP response via Response.Write()",
        },
        SinkPattern {
            receiver_type: Some("HttpResponse"),
            method_name: "WriteAsync",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Xss,
            severity: Severity::High,
            description: "Tainted value written directly to HTTP response via Response.WriteAsync()",
        },
        SinkPattern {
            receiver_type: Some("Response"),
            method_name: "WriteAsync",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Xss,
            severity: Severity::High,
            description: "Tainted value written directly to HTTP response via Response.WriteAsync()",
        },
        // MVC Controller.Content()
        SinkPattern {
            receiver_type: None,
            method_name: "Content",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Xss,
            severity: Severity::High,
            description: "Tainted value returned via Controller.Content() without encoding",
        },
        // HtmlHelper.Raw() marks content as safe — tainted input is XSS
        SinkPattern {
            receiver_type: None,
            method_name: "Raw",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Xss,
            severity: Severity::High,
            description: "Tainted value passed to Html.Raw() disables automatic encoding",
        },
    ]
}
