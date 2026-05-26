use std::collections::HashMap;
use std::path::PathBuf;

use crate::parser::csharp::ast::{MethodDef, SourceFile};

/// Uniquely identifies a method by class + name. No full namespace resolution.
#[derive(Hash, Eq, PartialEq, Clone, Debug)]
pub struct MethodKey {
    pub class_name: String,
    pub method_name: String,
}

impl MethodKey {
    pub fn new(class_name: impl Into<String>, method_name: impl Into<String>) -> Self {
        Self { class_name: class_name.into(), method_name: method_name.into() }
    }
}

impl std::fmt::Display for MethodKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.class_name, self.method_name)
    }
}

#[derive(Clone, Debug)]
pub struct MethodLocation {
    pub file: PathBuf,
    pub class_name: String,
    pub method_def: MethodDef,
}

/// Cross-file index of all parsed methods.
pub struct MethodIndex {
    /// Primary: (ClassName, methodName) → location
    index: HashMap<MethodKey, MethodLocation>,
    /// Secondary: bare method name → all matching keys (for unqualified call resolution)
    by_name: HashMap<String, Vec<MethodKey>>,
}

impl MethodIndex {
    pub fn build(files: &[SourceFile]) -> Self {
        let mut index = HashMap::new();
        let mut by_name: HashMap<String, Vec<MethodKey>> = HashMap::new();

        for file in files {
            for class in &file.classes {
                for method in &class.methods {
                    let key = MethodKey::new(&class.name, &method.name);
                    let loc = MethodLocation {
                        file: file.path.clone(),
                        class_name: class.name.clone(),
                        method_def: method.clone(),
                    };
                    index.insert(key.clone(), loc);
                    by_name.entry(method.name.clone()).or_default().push(key);
                }
            }
        }

        Self { index, by_name }
    }

    /// Resolve a call from within `current_class` to `method_name`.
    ///
    /// Strategy:
    /// 1. Try `(receiver_class, method_name)` if a receiver type is known.
    /// 2. Try `(current_class, method_name)` for calls to `this`.
    /// 3. Fall back to `by_name` — return all candidates (conservative).
    pub fn resolve(
        &self,
        current_class: &str,
        method_name: &str,
        receiver_class: Option<&str>,
    ) -> Vec<&MethodLocation> {
        // 1. Explicit receiver class
        if let Some(rc) = receiver_class {
            let key = MethodKey::new(rc, method_name);
            if let Some(loc) = self.index.get(&key) {
                return vec![loc];
            }
        }

        // 2. Same class (this.Method or plain Method)
        let self_key = MethodKey::new(current_class, method_name);
        if let Some(loc) = self.index.get(&self_key) {
            return vec![loc];
        }

        // 3. By name fallback — all candidates
        self.by_name
            .get(method_name)
            .map(|keys| keys.iter().filter_map(|k| self.index.get(k)).collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::csharp::ast::*;
    use std::path::PathBuf;

    fn make_method(name: &str) -> MethodDef {
        MethodDef {
            name: name.into(),
            parameters: vec![],
            body: vec![],
            span: Span::new(PathBuf::from("test.cs"), 1, 5),
        }
    }

    fn make_file(path: &str, class: &str, methods: &[&str]) -> SourceFile {
        SourceFile {
            path: PathBuf::from(path),
            content: String::new(),
            classes: vec![ClassDef {
                name: class.into(),
                namespace: None,
                methods: methods.iter().map(|m| make_method(m)).collect(),
                fields: vec![],
            }],
        }
    }

    #[test]
    fn resolves_same_class_method() {
        let file = make_file("Foo.cs", "FooController", &["Index", "Helper"]);
        let index = MethodIndex::build(&[file]);

        let results = index.resolve("FooController", "Helper", None);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].method_def.name, "Helper");
    }

    #[test]
    fn resolves_cross_file_by_receiver_class() {
        let file_a = make_file("A.cs", "AController", &["Action"]);
        let file_b = make_file("B.cs", "BService", &["DoWork"]);
        let index = MethodIndex::build(&[file_a, file_b]);

        let results = index.resolve("AController", "DoWork", Some("BService"));
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].class_name, "BService");
    }

    #[test]
    fn fallback_returns_all_candidates_for_ambiguous_name() {
        let file_a = make_file("A.cs", "A", &["Save"]);
        let file_b = make_file("B.cs", "B", &["Save"]);
        let index = MethodIndex::build(&[file_a, file_b]);

        // "Save" exists in both A and B; current class is "C" (neither)
        let results = index.resolve("C", "Save", None);
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn returns_empty_for_missing_method() {
        let file = make_file("Foo.cs", "Foo", &["Bar"]);
        let index = MethodIndex::build(&[file]);

        let results = index.resolve("Foo", "NonExistent", None);
        assert!(results.is_empty());
    }
}
