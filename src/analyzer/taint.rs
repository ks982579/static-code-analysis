use indexmap::IndexMap;
use serde::Serialize;

use crate::parser::csharp::ast::Span;
use crate::sinks::{SinkCategory, Severity};

/// Where taint was first introduced.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind")]
pub enum TaintOrigin {
    Parameter { method: String, param: String, file: String, line: u32 },
    ReturnValue { call_site_file: String, call_site_line: u32 },
    FieldRead { field_path: String, file: String, line: u32 },
}

/// A single step in a taint propagation chain.
#[derive(Debug, Clone, Serialize)]
pub struct TaintHop {
    pub description: String,
    pub file: String,
    pub line: u32,
}

impl TaintHop {
    pub fn new(description: impl Into<String>, span: &Span) -> Self {
        Self {
            description: description.into(),
            file: span.file.display().to_string(),
            line: span.start_line,
        }
    }
}

/// A single tainted value tracked during analysis.
#[derive(Debug, Clone)]
pub struct TaintedValue {
    pub name: String,
    pub origin: TaintOrigin,
    pub path: Vec<TaintHop>,
}

impl TaintedValue {
    pub fn from_parameter(param_name: &str, method_name: &str, span: &Span) -> Self {
        let hop = TaintHop::new(
            format!("Parameter `{param_name}` of `{method_name}()` (user-controlled input)"),
            span,
        );
        Self {
            name: param_name.to_string(),
            origin: TaintOrigin::Parameter {
                method: method_name.to_string(),
                param: param_name.to_string(),
                file: span.file.display().to_string(),
                line: span.start_line,
            },
            path: vec![hop],
        }
    }

    pub fn extend(&self, new_name: &str, description: impl Into<String>, span: &Span) -> Self {
        let mut path = self.path.clone();
        path.push(TaintHop::new(description, span));
        Self { name: new_name.to_string(), origin: self.origin.clone(), path }
    }
}

/// The taint state for one analysis frame.
#[derive(Debug, Clone)]
pub struct TaintState {
    /// Local variable name → tainted value
    pub locals: IndexMap<String, TaintedValue>,
    /// "receiver.field" → tainted value
    pub fields: IndexMap<String, TaintedValue>,
    /// Variable name → declared/constructed type name (best-effort, for sink matching)
    pub var_types: IndexMap<String, String>,
}

impl TaintState {
    pub fn new() -> Self {
        Self { locals: IndexMap::new(), fields: IndexMap::new(), var_types: IndexMap::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.locals.is_empty() && self.fields.is_empty()
    }

    /// Record the inferred type of a local variable.
    pub fn set_type(&mut self, var: &str, type_name: &str) {
        self.var_types.insert(var.to_string(), type_name.to_string());
    }

    /// Look up the inferred type of a variable.
    pub fn get_type(&self, var: &str) -> Option<&str> {
        self.var_types.get(var).map(|s| s.as_str())
    }

    /// Merge `other` into self (union semantics — tainted in either → tainted).
    pub fn merge(&mut self, other: TaintState) {
        for (k, v) in other.locals {
            self.locals.entry(k).or_insert(v);
        }
        for (k, v) in other.fields {
            self.fields.entry(k).or_insert(v);
        }
        for (k, v) in other.var_types {
            self.var_types.entry(k).or_insert(v);
        }
    }
}

/// A confirmed vulnerability finding.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub category: SinkCategory,
    pub sink_method: String,
    pub sink_description: String,
    pub sink_file: String,
    pub sink_line: u32,
    pub taint_path: Vec<TaintHop>,
    pub entry_point: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn span() -> Span {
        Span::new(PathBuf::from("test.cs"), 10, 10)
    }

    #[test]
    fn tainted_value_extends_path() {
        let tv = TaintedValue::from_parameter("id", "Search", &span());
        assert_eq!(tv.path.len(), 1);

        let tv2 = tv.extend("rawId", "assigned to `rawId`", &span());
        assert_eq!(tv2.name, "rawId");
        assert_eq!(tv2.path.len(), 2);
        assert!(tv2.path[1].description.contains("rawId"));
    }

    #[test]
    fn taint_state_merge_union_semantics() {
        let mut state_a = TaintState::new();
        let mut state_b = TaintState::new();

        let tv = TaintedValue::from_parameter("x", "M", &span());
        state_a.locals.insert("x".into(), tv.clone());
        state_b.locals.insert("y".into(), tv);

        state_a.merge(state_b);
        assert!(state_a.locals.contains_key("x"));
        assert!(state_a.locals.contains_key("y"));
    }

    #[test]
    fn taint_state_merge_does_not_overwrite_existing() {
        let mut state_a = TaintState::new();
        let state_b = TaintState::new();

        let tv = TaintedValue::from_parameter("x", "M", &span());
        state_a.locals.insert("x".into(), tv);

        // "x" exists in state_a but not state_b; merge should keep state_a's value
        state_a.merge(state_b);
        assert!(state_a.locals.contains_key("x"));
    }
}
