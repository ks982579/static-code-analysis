pub mod builtins;

/// A single sanitizer pattern — describes a method call that clears taint.
pub struct SanitizerPattern {
    /// Expected receiver/class type (None = any).
    pub receiver_type: Option<&'static str>,
    /// Method name.
    pub method_name: &'static str,
    /// Human description shown in the taint path.
    pub description: &'static str,
}

pub struct SanitizerRegistry {
    patterns: Vec<SanitizerPattern>,
}

impl SanitizerRegistry {
    pub fn default_csharp() -> Self {
        Self { patterns: builtins::patterns() }
    }

    /// Returns true if the given call is a known sanitizer.
    pub fn is_sanitizer(&self, receiver_type: Option<&str>, method_name: &str) -> bool {
        for pattern in &self.patterns {
            if !sanitizer_method_matches(pattern.method_name, method_name) {
                continue;
            }
            match pattern.receiver_type {
                None => return true,
                Some(rt) => {
                    if receiver_type.map(|r| sanitizer_receiver_matches(rt, r)).unwrap_or(false) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Returns the description for the first matching sanitizer, for taint-path display.
    pub fn description(&self, receiver_type: Option<&str>, method_name: &str) -> Option<&str> {
        for pattern in &self.patterns {
            if !sanitizer_method_matches(pattern.method_name, method_name) {
                continue;
            }
            let type_match = match pattern.receiver_type {
                None => true,
                Some(rt) => {
                    receiver_type.map(|r| sanitizer_receiver_matches(rt, r)).unwrap_or(false)
                }
            };
            if type_match {
                return Some(pattern.description);
            }
        }
        None
    }
}

fn sanitizer_method_matches(pattern: &str, actual: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        actual.starts_with(prefix)
    } else {
        pattern == actual
    }
}

fn sanitizer_receiver_matches(pattern: &str, actual: &str) -> bool {
    actual == pattern || actual.ends_with(&format!(".{pattern}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> SanitizerRegistry {
        SanitizerRegistry::default_csharp()
    }

    #[test]
    fn html_encode_is_sanitizer() {
        let r = registry();
        assert!(r.is_sanitizer(Some("HttpUtility"), "HtmlEncode"));
        assert!(r.is_sanitizer(Some("Html"), "Encode"));
        assert!(r.is_sanitizer(Some("AntiXss"), "HtmlEncode"));
    }

    #[test]
    fn url_encode_is_sanitizer() {
        let r = registry();
        assert!(r.is_sanitizer(Some("HttpUtility"), "UrlEncode"));
        assert!(r.is_sanitizer(Some("Uri"), "EscapeDataString"));
        assert!(r.is_sanitizer(Some("Uri"), "EscapeUriString"));
    }

    #[test]
    fn sql_parameter_is_sanitizer() {
        let r = registry();
        assert!(r.is_sanitizer(Some("SqlParameter"), "new"));
    }

    #[test]
    fn type_coercion_is_sanitizer() {
        let r = registry();
        assert!(r.is_sanitizer(Some("Convert"), "ToInt32"));
        assert!(r.is_sanitizer(Some("Convert"), "ToInt64"));
        assert!(r.is_sanitizer(Some("int"), "Parse"));
        assert!(r.is_sanitizer(Some("int"), "TryParse"));
    }

    #[test]
    fn regex_escape_is_sanitizer() {
        let r = registry();
        assert!(r.is_sanitizer(Some("Regex"), "Escape"));
    }

    #[test]
    fn unknown_method_is_not_sanitizer() {
        let r = registry();
        assert!(!r.is_sanitizer(Some("Foo"), "Bar"));
        assert!(!r.is_sanitizer(None, "DoSomething"));
    }
}
