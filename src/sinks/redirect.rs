use super::{SinkCategory, SinkPattern, Severity, TaintedArgSpec};

pub fn patterns() -> Vec<SinkPattern> {
    vec![
        SinkPattern {
            receiver_type: Some("HttpResponse"),
            method_name: "Redirect",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::OpenRedirect,
            severity: Severity::High,
            description: "Tainted URL passed to Response.Redirect()",
        },
        // MVC Controller.Redirect()
        SinkPattern {
            receiver_type: None,
            method_name: "Redirect",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::OpenRedirect,
            severity: Severity::High,
            description: "Tainted URL passed to Controller.Redirect()",
        },
        // RedirectResult constructor
        SinkPattern {
            receiver_type: Some("RedirectResult"),
            method_name: "new",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::OpenRedirect,
            severity: Severity::High,
            description: "Tainted URL passed to RedirectResult constructor",
        },
        SinkPattern {
            receiver_type: None,
            method_name: "RedirectPermanent",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::OpenRedirect,
            severity: Severity::High,
            description: "Tainted URL passed to Controller.RedirectPermanent()",
        },
    ]
}
