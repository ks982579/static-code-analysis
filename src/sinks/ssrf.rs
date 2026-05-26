use super::{SinkCategory, SinkPattern, Severity, TaintedArgSpec};

pub fn patterns() -> Vec<SinkPattern> {
    vec![
        // HttpClient
        SinkPattern {
            receiver_type: Some("HttpClient"),
            method_name: "GetAsync",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to HttpClient.GetAsync()",
        },
        SinkPattern {
            receiver_type: Some("HttpClient"),
            method_name: "PostAsync",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to HttpClient.PostAsync()",
        },
        SinkPattern {
            receiver_type: Some("HttpClient"),
            method_name: "PutAsync",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to HttpClient.PutAsync()",
        },
        SinkPattern {
            receiver_type: Some("HttpClient"),
            method_name: "DeleteAsync",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to HttpClient.DeleteAsync()",
        },
        SinkPattern {
            receiver_type: Some("HttpClient"),
            method_name: "SendAsync",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted request passed to HttpClient.SendAsync()",
        },
        SinkPattern {
            receiver_type: Some("HttpClient"),
            method_name: "GetStringAsync",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to HttpClient.GetStringAsync()",
        },
        // WebClient (legacy)
        SinkPattern {
            receiver_type: Some("WebClient"),
            method_name: "DownloadString",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to WebClient.DownloadString()",
        },
        SinkPattern {
            receiver_type: Some("WebClient"),
            method_name: "DownloadStringAsync",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to WebClient.DownloadStringAsync()",
        },
        SinkPattern {
            receiver_type: Some("WebClient"),
            method_name: "UploadString",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to WebClient.UploadString()",
        },
        SinkPattern {
            receiver_type: Some("WebClient"),
            method_name: "DownloadData",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to WebClient.DownloadData()",
        },
        // WebRequest (legacy)
        SinkPattern {
            receiver_type: Some("WebRequest"),
            method_name: "Create",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to WebRequest.Create()",
        },
        // HttpRequestMessage constructor — URL is arg 1 (method, url)
        SinkPattern {
            receiver_type: Some("HttpRequestMessage"),
            method_name: "new",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::Ssrf,
            severity: Severity::High,
            description: "Tainted URL passed to HttpRequestMessage constructor",
        },
        // RestSharp
        SinkPattern {
            receiver_type: Some("RestClient"),
            method_name: "Execute",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::Ssrf,
            severity: Severity::Medium,
            description: "Tainted request/URL passed to RestClient.Execute()",
        },
        SinkPattern {
            receiver_type: Some("RestClient"),
            method_name: "ExecuteAsync",
            tainted_arg: TaintedArgSpec::Any,
            category: SinkCategory::Ssrf,
            severity: Severity::Medium,
            description: "Tainted request/URL passed to RestClient.ExecuteAsync()",
        },
        SinkPattern {
            receiver_type: Some("RestClient"),
            method_name: "new",
            tainted_arg: TaintedArgSpec::Position(0),
            category: SinkCategory::Ssrf,
            severity: Severity::Medium,
            description: "Tainted base URL passed to RestClient constructor",
        },
    ]
}
