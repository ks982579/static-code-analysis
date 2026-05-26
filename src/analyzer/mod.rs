pub mod call_graph;
pub mod field_tracker;
pub mod taint;

use std::path::Path;

use indexmap::IndexMap;
use walkdir::WalkDir;

use crate::cli::Cli;
use crate::error::{AppError, Result};
use crate::parser::csharp::ast::*;
use crate::parser::CSharpParser;
use crate::sanitizers::SanitizerRegistry;
use crate::sinks::SinkRegistry;

use call_graph::{MethodIndex, MethodKey};
use taint::{Finding, TaintedValue, TaintState};

pub struct Analyzer {
    pub findings: Vec<Finding>,
    verbose: bool,
    max_depth: usize,
    sink_registry: SinkRegistry,
    sanitizer_registry: SanitizerRegistry,
}

impl Analyzer {
    pub fn new(max_depth: usize, verbose: bool) -> Self {
        Self {
            findings: Vec::new(),
            verbose,
            max_depth,
            sink_registry: SinkRegistry::default_csharp(),
            sanitizer_registry: SanitizerRegistry::default_csharp(),
        }
    }

    pub fn run(cli: &Cli) -> Result<Vec<Finding>> {
        let project_root = &cli.project_root;
        let entry_file = &cli.file;
        let entry_method = &cli.method;
        let entry_class = cli.class.as_deref();

        let mut parser = CSharpParser::new()?;

        // Phase 1: Index all .cs files
        let files = collect_files(project_root, &cli.include_path, &cli.exclude_path)?;
        if cli.verbose {
            eprintln!("[sca] Indexing {} .cs files", files.len());
        }

        let mut source_files = Vec::new();
        for path in &files {
            match parser.parse_file(path) {
                Ok(sf) => source_files.push(sf),
                Err(e) => {
                    if cli.verbose {
                        eprintln!("[sca] Warning: skipping {}: {}", path.display(), e);
                    }
                }
            }
        }

        // Also parse the entry file if not already in the project root scan
        // (e.g. if the user pointed to a file outside project_root)
        if !files.contains(&entry_file.canonicalize().unwrap_or(entry_file.clone())) {
            if let Ok(sf) = parser.parse_file(entry_file) {
                source_files.push(sf);
            }
        }

        let index = MethodIndex::build(&source_files);
        if cli.verbose {
            eprintln!("[sca] Method index: {} methods", index.len());
        }

        // Phase 2: Find entry method(s)
        let entry_class_name = entry_class.map(String::from);
        let candidates: Vec<_> = index
            .resolve(
                entry_class_name.as_deref().unwrap_or(""),
                entry_method,
                entry_class_name.as_deref(),
            )
            .into_iter()
            .cloned()
            .collect();

        // Build a helper to look up class fields by class name
        let class_fields_map: std::collections::HashMap<String, Vec<FieldDef>> = source_files
            .iter()
            .flat_map(|sf| &sf.classes)
            .map(|c| (c.name.clone(), c.fields.clone()))
            .collect();

        if candidates.is_empty() {
            // Try by-name fallback explicitly
            let by_name: Vec<_> = source_files
                .iter()
                .flat_map(|sf| &sf.classes)
                .flat_map(|c| c.methods.iter().map(move |m| (c.name.clone(), c.fields.clone(), m.clone())))
                .filter(|(_, _, m)| m.name == *entry_method)
                .collect();

            if by_name.is_empty() {
                return Err(AppError::MethodNotFound { method: entry_method.clone() });
            }

            let mut analyzer = Analyzer::new(cli.max_depth, cli.verbose);
            for (class_name, fields, method_def) in by_name {
                let entry_key = MethodKey::new(&class_name, &method_def.name);
                analyzer.analyze_entry(&method_def, &class_name, &entry_key, &index, &fields);
            }
            return Ok(analyzer.findings);
        }

        let mut analyzer = Analyzer::new(cli.max_depth, cli.verbose);
        for loc in candidates {
            let entry_key = MethodKey::new(&loc.class_name, &loc.method_def.name);
            let fields = class_fields_map.get(&loc.class_name).cloned().unwrap_or_default();
            analyzer.analyze_entry(&loc.method_def, &loc.class_name, &entry_key, &index, &fields);
        }

        Ok(analyzer.findings)
    }

    fn analyze_entry(
        &mut self,
        method: &MethodDef,
        class_name: &str,
        entry_key: &MethodKey,
        index: &MethodIndex,
        class_fields: &[FieldDef],
    ) {
        // Seed taint: all parameters are user-controlled (this is an MVC endpoint)
        let mut initial_state = TaintState::new();
        for param in &method.parameters {
            let tv = TaintedValue::from_parameter(&param.name, &method.name, &param.span);
            initial_state.locals.insert(param.name.clone(), tv);
        }
        // Seed field types from class definition so sink matching works for field receivers
        for field in class_fields {
            initial_state.set_type(&field.name, &field.type_name);
            // Also record as "this.fieldName" for explicit this. access
            initial_state.set_type(&format!("this.{}", field.name), &field.type_name);
        }

        if self.verbose {
            eprintln!(
                "[sca] Analyzing entry: {}.{} ({} params seeded as tainted)",
                class_name,
                method.name,
                method.parameters.len()
            );
        }

        self.analyze_method(
            method,
            class_name,
            initial_state,
            &[entry_key.clone()],
            index,
            &entry_key.to_string(),
        );
    }

    /// Core recursive method analyzer.
    fn analyze_method(
        &mut self,
        method: &MethodDef,
        class_name: &str,
        state: TaintState,
        call_stack: &[MethodKey],
        index: &MethodIndex,
        entry_point: &str,
    ) -> TaintState {
        let mut state = state;
        for stmt in &method.body {
            state = self.analyze_stmt(stmt, class_name, state, call_stack, index, entry_point);
        }
        state
    }

    fn analyze_stmt(
        &mut self,
        stmt: &Stmt,
        class_name: &str,
        mut state: TaintState,
        call_stack: &[MethodKey],
        index: &MethodIndex,
        entry_point: &str,
    ) -> TaintState {
        match stmt {
            Stmt::LocalDecl { name, init: Some(expr), span } => {
                // Always record the inferred type even if not tainted (needed for sink matching)
                if let Some(type_name) = infer_expr_type(expr, &state) {
                    state.set_type(name, &type_name);
                }
                // Sink check: e.g. var cmd = new SqlCommand(tainted, conn) is itself a sink
                self.analyze_expr_stmt(expr, span, class_name, &mut state, call_stack, index, entry_point);

                if let Some(tv) = self.eval_expr(expr, class_name, &state, call_stack, index) {
                    let tv = tv.extend(
                        name,
                        format!("Assigned to local variable `{name}`"),
                        span,
                    );
                    state.locals.insert(name.clone(), tv);
                }
            }
            Stmt::LocalDecl { .. } => {}

            Stmt::Assign { target, value, span } => {
                // Also check value expression as a potential sink (e.g. assignment to cmd.CommandText)
                self.analyze_expr_stmt(value, span, class_name, &mut state, call_stack, index, entry_point);
                if let Some(tv) = self.eval_expr(value, class_name, &state, call_stack, index) {
                    match target {
                        Expr::Ident(name) => {
                            let tv = tv.extend(
                                name,
                                format!("Assigned to `{name}`"),
                                span,
                            );
                            state.locals.insert(name.clone(), tv);
                        }
                        Expr::FieldAccess { object, field } => {
                            let key = field_key_from_expr(object, field);
                            let tv = tv.extend(
                                &key,
                                format!("Assigned to field `{key}`"),
                                span,
                            );
                            state.fields.insert(key, tv);
                        }
                        Expr::Index { object, index: _ } => {
                            // e.g. ViewData["key"] = tainted
                            let key = format!("{}", expr_to_string(object));
                            let tv = tv.extend(
                                &key,
                                format!("Assigned to index `{}`", expr_to_string(target)),
                                span,
                            );
                            state.fields.insert(key, tv);
                        }
                        _ => {}
                    }
                }
            }

            Stmt::ExprStmt { expr, span } => {
                self.analyze_expr_stmt(expr, span, class_name, &mut state, call_stack, index, entry_point);
            }

            Stmt::Return { value: Some(expr), span } => {
                // Sink check: e.g. return Redirect(tainted) is itself a sink
                self.analyze_expr_stmt(expr, span, class_name, &mut state, call_stack, index, entry_point);
                // Also propagate return taint so callers can pick it up
                if let Some(tv) = self.eval_expr(expr, class_name, &state, call_stack, index) {
                    state.locals.insert("__return__".into(), tv);
                }
            }
            Stmt::Return { .. } => {}

            Stmt::If { cond: _, then_body, else_body, .. } => {
                let mut then_state = state.clone();
                let mut else_state = state.clone();

                for s in then_body {
                    then_state = self.analyze_stmt(s, class_name, then_state, call_stack, index, entry_point);
                }
                for s in else_body {
                    else_state = self.analyze_stmt(s, class_name, else_state, call_stack, index, entry_point);
                }

                // Union: tainted in either branch → tainted
                then_state.merge(else_state);
                state = then_state;
            }

            Stmt::ForEach { var, iter, body, span } => {
                if let Some(tv) = self.eval_expr(iter, class_name, &state, call_stack, index) {
                    let tv = tv.extend(var, format!("Loop variable `{var}` iterates over tainted collection"), span);
                    state.locals.insert(var.clone(), tv);
                }
                // Fixed-point: run body once (conservative — avoids infinite loops)
                for s in body {
                    state = self.analyze_stmt(s, class_name, state, call_stack, index, entry_point);
                }
            }
        }
        state
    }

    fn analyze_expr_stmt(
        &mut self,
        expr: &Expr,
        span: &Span,
        class_name: &str,
        state: &mut TaintState,
        call_stack: &[MethodKey],
        index: &MethodIndex,
        entry_point: &str,
    ) {
        match expr {
            Expr::MethodCall { receiver, method, args } => {
                let receiver_type = infer_receiver_type(receiver.as_deref(), state);
                let receiver_tainted = receiver
                    .as_deref()
                    .and_then(|r| self.eval_expr(r, class_name, state, call_stack, index))
                    .is_some();

                // Evaluate which args are tainted
                let tainted_arg_positions: Vec<usize> = args
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| self.eval_expr(a, class_name, state, call_stack, index).is_some())
                    .map(|(i, _)| i)
                    .collect();

                // 1. Sink check
                if let Some(sink_match) = self.sink_registry.check(
                    receiver_type.as_deref(),
                    method,
                    &tainted_arg_positions,
                    receiver_tainted,
                ) {
                    // Build full taint path from the first tainted arg (or receiver)
                    let taint_path = if let Some(&first_tainted_arg) = tainted_arg_positions.first() {
                        self.eval_expr(&args[first_tainted_arg], class_name, state, call_stack, index)
                            .map(|tv| tv.path)
                            .unwrap_or_default()
                    } else if receiver_tainted {
                        receiver
                            .as_deref()
                            .and_then(|r| self.eval_expr(r, class_name, state, call_stack, index))
                            .map(|tv| tv.path)
                            .unwrap_or_default()
                    } else {
                        vec![]
                    };

                    let mut full_path = taint_path;
                    full_path.push(taint::TaintHop::new(
                        format!("SINK: `{}()` called with tainted value", method),
                        span,
                    ));

                    self.findings.push(Finding {
                        severity: sink_match.severity,
                        category: sink_match.category,
                        sink_method: method.clone(),
                        sink_description: sink_match.description,
                        sink_file: span.file.display().to_string(),
                        sink_line: span.start_line,
                        taint_path: full_path,
                        entry_point: entry_point.to_string(),
                    });
                    return;
                }

                // 2. Sanitizer check — remove sanitized args from state
                if self.sanitizer_registry.is_sanitizer(receiver_type.as_deref(), method) {
                    // The result of this call is clean — callers handle this via eval_expr
                    return;
                }

                // 3. Follow into callee if any arg is tainted
                if !tainted_arg_positions.is_empty() || receiver_tainted {
                    let callee_class = receiver_type.as_deref().unwrap_or(class_name);
                    let candidates =
                        index.resolve(class_name, method, Some(callee_class)).to_vec();

                    for loc in candidates {
                        let callee_key = MethodKey::new(&loc.class_name, &loc.method_def.name);

                        if call_stack.len() >= self.max_depth
                            || call_stack.contains(&callee_key)
                        {
                            if self.verbose {
                                eprintln!(
                                    "[sca] Skipping {callee_key} (depth={}, cycle={})",
                                    call_stack.len(),
                                    call_stack.contains(&callee_key)
                                );
                            }
                            continue;
                        }

                        // Build callee taint state: tainted args → callee params
                        let mut callee_state = TaintState::new();
                        for (param_idx, param) in loc.method_def.parameters.iter().enumerate() {
                            if let Some(arg_idx) = tainted_arg_positions.iter().find(|&&ai| ai == param_idx) {
                                if let Some(tv) = self.eval_expr(&args[*arg_idx], class_name, state, call_stack, index) {
                                    let tv = tv.extend(
                                        &param.name,
                                        format!("Passed as parameter `{}` of `{}()`", param.name, loc.method_def.name),
                                        &param.span,
                                    );
                                    callee_state.locals.insert(param.name.clone(), tv);
                                }
                            }
                        }

                        if callee_state.is_empty() {
                            continue;
                        }

                        let mut new_stack = call_stack.to_vec();
                        new_stack.push(callee_key.clone());

                        let callee_method = loc.method_def.clone();
                        let callee_class_name = loc.class_name.clone();
                        let result_state = self.analyze_method(
                            &callee_method,
                            &callee_class_name,
                            callee_state,
                            &new_stack,
                            index,
                            entry_point,
                        );

                        // If callee returned a tainted value, we could propagate it
                        // to the call-site variable — handled in eval_expr via the same path.
                        let _ = result_state;
                    }
                }
            }

            Expr::ObjectCreation { type_name, args } => {
                let tainted_arg_positions: Vec<usize> = args
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| self.eval_expr(a, class_name, state, call_stack, index).is_some())
                    .map(|(i, _)| i)
                    .collect();

                if let Some(sink_match) = self.sink_registry.check(
                    Some(type_name),
                    "new",
                    &tainted_arg_positions,
                    false,
                ) {
                    let taint_path = tainted_arg_positions
                        .first()
                        .and_then(|&i| self.eval_expr(&args[i], class_name, state, call_stack, index))
                        .map(|tv| tv.path)
                        .unwrap_or_default();

                    let mut full_path = taint_path;
                    full_path.push(taint::TaintHop::new(
                        format!("SINK: `new {type_name}()` constructed with tainted value"),
                        span,
                    ));

                    self.findings.push(Finding {
                        severity: sink_match.severity,
                        category: sink_match.category,
                        sink_method: format!("new {type_name}"),
                        sink_description: sink_match.description,
                        sink_file: span.file.display().to_string(),
                        sink_line: span.start_line,
                        taint_path: full_path,
                        entry_point: entry_point.to_string(),
                    });
                }
            }

            _ => {}
        }
    }

    /// Evaluate an expression and return a TaintedValue if any part is tainted.
    pub fn eval_expr(
        &mut self,
        expr: &Expr,
        class_name: &str,
        state: &TaintState,
        call_stack: &[MethodKey],
        index: &MethodIndex,
    ) -> Option<TaintedValue> {
        match expr {
            Expr::Ident(name) => state.locals.get(name).cloned(),

            Expr::Literal(_) => None,

            Expr::FieldAccess { object, field } => {
                let key = field_key_from_expr(object, field);
                state.fields.get(&key).cloned().or_else(|| {
                    // Also check if the whole object is tainted
                    self.eval_expr(object, class_name, state, call_stack, index)
                        .map(|tv| tv.extend(&key, format!("Field `{field}` of tainted object"), &dummy_span()))
                })
            }

            Expr::BinaryOp { op: BinOp::Add, left, right } => {
                let lt = self.eval_expr(left, class_name, state, call_stack, index);
                let rt = self.eval_expr(right, class_name, state, call_stack, index);
                lt.or(rt).map(|tv| {
                    tv.extend("__concat__", "Taint propagated through string concatenation (+)", &dummy_span())
                })
            }
            Expr::BinaryOp { .. } => None,

            Expr::Interpolation(parts) => {
                parts.iter().find_map(|p| self.eval_expr(p, class_name, state, call_stack, index))
                    .map(|tv| tv.extend("__interp__", "Taint propagated through string interpolation", &dummy_span()))
            }

            Expr::Index { object, index: _ } => {
                self.eval_expr(object, class_name, state, call_stack, index)
                    .map(|tv| tv.extend("__index__", "Taint propagated through index access", &dummy_span()))
            }

            Expr::MethodCall { receiver, method, args } => {
                let receiver_type = infer_receiver_type(receiver.as_deref(), state);

                // Sanitizer → clean
                if self.sanitizer_registry.is_sanitizer(receiver_type.as_deref(), method) {
                    return None;
                }

                // Check args for taint
                let tainted_args: Vec<(usize, TaintedValue)> = args
                    .iter()
                    .enumerate()
                    .filter_map(|(i, a)| {
                        self.eval_expr(a, class_name, state, call_stack, index).map(|tv| (i, tv))
                    })
                    .collect();

                if tainted_args.is_empty() {
                    return None;
                }

                // If callee is indexed and not at max depth, recurse
                let callee_class = receiver_type.as_deref().unwrap_or(class_name);
                let candidates = index.resolve(class_name, method, Some(callee_class)).to_vec();

                for loc in &candidates {
                    let callee_key = MethodKey::new(&loc.class_name, &loc.method_def.name);
                    if call_stack.len() < self.max_depth && !call_stack.contains(&callee_key) {
                        let mut callee_state = TaintState::new();
                        for (arg_idx, tv) in &tainted_args {
                            if let Some(param) = loc.method_def.parameters.get(*arg_idx) {
                                let tv = tv.extend(
                                    &param.name,
                                    format!("Passed as `{}` to `{}()`", param.name, method),
                                    &param.span,
                                );
                                callee_state.locals.insert(param.name.clone(), tv);
                            }
                        }

                        if !callee_state.is_empty() {
                            let mut new_stack = call_stack.to_vec();
                            new_stack.push(callee_key);
                            let callee_method = loc.method_def.clone();
                            let callee_class_name = loc.class_name.clone();
                            let result = self.analyze_method(
                                &callee_method,
                                &callee_class_name,
                                callee_state,
                                &new_stack,
                                index,
                                "__eval__",
                            );
                            if let Some(ret_tv) = result.locals.get("__return__") {
                                return Some(ret_tv.extend(
                                    "__ret__",
                                    format!("Return value of `{method}()` is tainted"),
                                    &dummy_span(),
                                ));
                            }
                        }
                    }
                }

                // Unknown callee with tainted args → conservatively tainted return
                if candidates.is_empty() {
                    let (_, first_tv) = tainted_args.into_iter().next()?;
                    return Some(first_tv.extend(
                        "__unknown_ret__",
                        format!("Return value of unknown `{method}()` conservatively tainted"),
                        &dummy_span(),
                    ));
                }

                None
            }

            Expr::ObjectCreation { args, .. } => {
                // Check if any constructor arg is tainted — return tainted "object"
                args.iter()
                    .find_map(|a| self.eval_expr(a, class_name, state, call_stack, index))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn collect_files(
    root: &Path,
    include_path: &Option<String>,
    exclude_path: &Option<String>,
) -> Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(root).follow_links(true).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("cs") {
            continue;
        }
        let path_str = path.to_string_lossy();
        if let Some(inc) = include_path {
            if !path_str.contains(inc.as_str()) {
                continue;
            }
        }
        if let Some(exc) = exclude_path {
            if path_str.contains(exc.as_str()) {
                continue;
            }
        }
        files.push(path.canonicalize().unwrap_or_else(|_| path.to_path_buf()));
    }
    Ok(files)
}

/// Best-effort: infer the type name of a receiver expression.
/// Uses the `var_types` map in `state` for variables declared with `new T(...)`.
fn infer_receiver_type(receiver: Option<&Expr>, state: &TaintState) -> Option<String> {
    let receiver = receiver?;
    match receiver {
        Expr::Ident(name) => {
            // First check if we recorded the declared type
            if let Some(t) = state.get_type(name) {
                return Some(t.to_string());
            }
            // Fall back to variable name (allows fuzzy matching on common names)
            Some(name.clone())
        }
        Expr::FieldAccess { object, field } => {
            // e.g. this._client → try to look up field type
            if let Expr::Ident(obj_name) = object.as_ref() {
                let field_key = field_tracker::field_key(obj_name, field);
                if let Some(t) = state.get_type(&field_key) {
                    return Some(t.to_string());
                }
            }
            Some(field.clone())
        }
        Expr::ObjectCreation { type_name, .. } => Some(type_name.clone()),
        Expr::MethodCall { method, .. } => Some(method.clone()),
        _ => None,
    }
}

/// Infer the type name produced by an expression (used to populate var_types).
fn infer_expr_type(expr: &Expr, state: &TaintState) -> Option<String> {
    match expr {
        Expr::ObjectCreation { type_name, .. } => Some(type_name.clone()),
        Expr::Ident(name) => state.get_type(name).map(String::from),
        Expr::MethodCall { receiver, method, .. } => {
            // e.g. var reader = cmd.ExecuteReader() → type is unknown, skip
            // But we can infer e.g. new HttpClient() stored then called
            let _ = (receiver, method);
            None
        }
        _ => None,
    }
}

fn field_key_from_expr(object: &Expr, field: &str) -> String {
    match object {
        Expr::Ident(name) => field_tracker::field_key(name, field),
        Expr::FieldAccess { object: inner, field: inner_field } => {
            let inner_key = field_key_from_expr(inner, inner_field);
            field_tracker::field_key(&inner_key, field)
        }
        _ => format!("?.{field}"),
    }
}

fn expr_to_string(expr: &Expr) -> String {
    match expr {
        Expr::Ident(s) => s.clone(),
        Expr::FieldAccess { object, field } => format!("{}.{field}", expr_to_string(object)),
        Expr::Index { object, index } => {
            format!("{}[{}]", expr_to_string(object), expr_to_string(index))
        }
        Expr::Literal(s) => s.clone(),
        _ => "?".into(),
    }
}

fn dummy_span() -> Span {
    Span::new(std::path::PathBuf::from(""), 0, 0)
}
