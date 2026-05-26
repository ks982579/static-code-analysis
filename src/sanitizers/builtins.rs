use super::SanitizerPattern;

pub fn patterns() -> Vec<SanitizerPattern> {
    vec![
        // HTML encoding — clears XSS taint
        SanitizerPattern {
            receiver_type: Some("HttpUtility"),
            method_name: "HtmlEncode",
            description: "HTML-encoded via HttpUtility.HtmlEncode()",
        },
        SanitizerPattern {
            receiver_type: Some("Html"),
            method_name: "Encode",
            description: "HTML-encoded via Html.Encode()",
        },
        SanitizerPattern {
            receiver_type: Some("AntiXss"),
            method_name: "HtmlEncode",
            description: "HTML-encoded via AntiXss.HtmlEncode()",
        },
        SanitizerPattern {
            receiver_type: Some("WebUtility"),
            method_name: "HtmlEncode",
            description: "HTML-encoded via WebUtility.HtmlEncode()",
        },
        SanitizerPattern {
            receiver_type: Some("Encoder"),
            method_name: "HtmlEncode",
            description: "HTML-encoded via Encoder.HtmlEncode()",
        },
        // URL encoding — clears open redirect / SSRF taint when full URL is encoded
        SanitizerPattern {
            receiver_type: Some("HttpUtility"),
            method_name: "UrlEncode",
            description: "URL-encoded via HttpUtility.UrlEncode()",
        },
        SanitizerPattern {
            receiver_type: Some("Uri"),
            method_name: "EscapeDataString",
            description: "URL-encoded via Uri.EscapeDataString()",
        },
        SanitizerPattern {
            receiver_type: Some("Uri"),
            method_name: "EscapeUriString",
            description: "URL-encoded via Uri.EscapeUriString()",
        },
        SanitizerPattern {
            receiver_type: Some("WebUtility"),
            method_name: "UrlEncode",
            description: "URL-encoded via WebUtility.UrlEncode()",
        },
        // SQL parameterization — clears SQL injection taint
        SanitizerPattern {
            receiver_type: Some("SqlParameter"),
            method_name: "new",
            description: "Parameterized via SqlParameter constructor",
        },
        SanitizerPattern {
            receiver_type: Some("DbParameter"),
            method_name: "new",
            description: "Parameterized via DbParameter constructor",
        },
        // Type coercion — numeric conversion strips string taint
        SanitizerPattern {
            receiver_type: Some("Convert"),
            method_name: "ToInt32",
            description: "Converted to integer via Convert.ToInt32()",
        },
        SanitizerPattern {
            receiver_type: Some("Convert"),
            method_name: "ToInt64",
            description: "Converted to integer via Convert.ToInt64()",
        },
        SanitizerPattern {
            receiver_type: Some("Convert"),
            method_name: "ToDecimal",
            description: "Converted to decimal via Convert.ToDecimal()",
        },
        SanitizerPattern {
            receiver_type: Some("Convert"),
            method_name: "ToDouble",
            description: "Converted to double via Convert.ToDouble()",
        },
        SanitizerPattern {
            receiver_type: Some("Convert"),
            method_name: "ToBoolean",
            description: "Converted to boolean via Convert.ToBoolean()",
        },
        SanitizerPattern {
            receiver_type: Some("int"),
            method_name: "Parse",
            description: "Parsed to integer via int.Parse()",
        },
        SanitizerPattern {
            receiver_type: Some("int"),
            method_name: "TryParse",
            description: "Parsed to integer via int.TryParse()",
        },
        SanitizerPattern {
            receiver_type: Some("long"),
            method_name: "Parse",
            description: "Parsed to long via long.Parse()",
        },
        SanitizerPattern {
            receiver_type: Some("decimal"),
            method_name: "Parse",
            description: "Parsed to decimal via decimal.Parse()",
        },
        SanitizerPattern {
            receiver_type: Some("Guid"),
            method_name: "Parse",
            description: "Parsed to Guid via Guid.Parse()",
        },
        SanitizerPattern {
            receiver_type: Some("Guid"),
            method_name: "TryParse",
            description: "Parsed to Guid via Guid.TryParse()",
        },
        // Regex escaping — clears command injection taint
        SanitizerPattern {
            receiver_type: Some("Regex"),
            method_name: "Escape",
            description: "Escaped via Regex.Escape()",
        },
        // Allowlist validation helpers
        SanitizerPattern {
            receiver_type: None,
            method_name: "IsLocalUrl",
            description: "Validated as local URL via IsLocalUrl()",
        },
        SanitizerPattern {
            receiver_type: Some("Url"),
            method_name: "IsLocalUrl",
            description: "Validated as local URL via Url.IsLocalUrl()",
        },
    ]
}
