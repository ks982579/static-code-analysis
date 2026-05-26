use indexmap::IndexMap;

/// Key for tracking field-level taint: "receiver_name.field_name"
pub fn field_key(receiver: &str, field: &str) -> String {
    format!("{receiver}.{field}")
}

/// Parse a field key back into (receiver, field).
pub fn split_field_key(key: &str) -> Option<(&str, &str)> {
    key.rfind('.').map(|i| (&key[..i], &key[i + 1..]))
}

/// Check whether any field of `receiver` is tainted in the given field map.
pub fn any_field_tainted<V>(fields: &IndexMap<String, V>, receiver: &str) -> bool {
    let prefix = format!("{receiver}.");
    fields.keys().any(|k| k.starts_with(&prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_key_roundtrip() {
        let key = field_key("obj", "Name");
        assert_eq!(key, "obj.Name");
        let (r, f) = split_field_key(&key).unwrap();
        assert_eq!(r, "obj");
        assert_eq!(f, "Name");
    }

    #[test]
    fn any_field_tainted_detects_match() {
        let mut fields: IndexMap<String, i32> = IndexMap::new();
        fields.insert(field_key("dto", "Email"), 1);

        assert!(any_field_tainted(&fields, "dto"));
        assert!(!any_field_tainted(&fields, "other"));
    }

    #[test]
    fn nested_field_key_does_not_collide() {
        let key = field_key("a.b", "c");
        let (r, f) = split_field_key(&key).unwrap();
        assert_eq!(r, "a.b");
        assert_eq!(f, "c");
    }
}
