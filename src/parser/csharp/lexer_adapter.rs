use std::path::Path;
use tree_sitter::{Node, Parser as TsParser};

use super::ast::*;
use crate::error::{AppError, Result};

pub struct TreeSitterAdapter {
    parser: TsParser,
}

impl TreeSitterAdapter {
    pub fn new() -> Result<Self> {
        let mut parser = TsParser::new();
        let language = tree_sitter_c_sharp::LANGUAGE;
        parser.set_language(&language.into()).map_err(|e| AppError::Parse {
            file: "<init>".into(),
            message: e.to_string(),
        })?;
        Ok(Self { parser })
    }

    pub fn parse(&mut self, source: &str, path: &Path) -> Result<SourceFile> {
        let tree = self.parser.parse(source, None).ok_or_else(|| AppError::Parse {
            file: path.display().to_string(),
            message: "tree-sitter returned None".into(),
        })?;

        let root = tree.root_node();
        let classes = extract_classes(root, source, path);

        Ok(SourceFile {
            path: path.to_path_buf(),
            content: source.to_string(),
            classes,
        })
    }
}

// ---------------------------------------------------------------------------
// Class extraction
// ---------------------------------------------------------------------------

fn extract_classes(root: Node, source: &str, path: &Path) -> Vec<ClassDef> {
    let mut classes = Vec::new();
    collect_classes(root, source, path, None, &mut classes);
    classes
}

fn collect_classes(
    node: Node,
    source: &str,
    path: &Path,
    namespace: Option<&str>,
    classes: &mut Vec<ClassDef>,
) {
    match node.kind() {
        "namespace_declaration" | "file_scoped_namespace_declaration" => {
            let ns_name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, source))
                .unwrap_or_default();
            for child in node.children(&mut node.walk()) {
                collect_classes(child, source, path, Some(&ns_name), classes);
            }
        }
        "class_declaration" | "record_declaration" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, source))
                .unwrap_or_default();

            let mut methods = Vec::new();
            let mut fields = Vec::new();

            if let Some(body) = node.child_by_field_name("body") {
                for member in body.children(&mut body.walk()) {
                    match member.kind() {
                        "method_declaration" => {
                            if let Some(m) = extract_method(member, source, path) {
                                methods.push(m);
                            }
                        }
                        "field_declaration" => {
                            fields.extend(extract_field(member, source, path));
                        }
                        "property_declaration" => {
                            fields.extend(extract_property_as_field(member, source, path));
                        }
                        _ => {}
                    }
                }
            }

            classes.push(ClassDef {
                name,
                namespace: namespace.map(String::from),
                methods,
                fields,
            });
        }
        _ => {
            for child in node.children(&mut node.walk()) {
                collect_classes(child, source, path, namespace, classes);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Method extraction
// ---------------------------------------------------------------------------

fn extract_method(node: Node, source: &str, path: &Path) -> Option<MethodDef> {
    let name = node.child_by_field_name("name").map(|n| node_text(n, source))?;
    let start_line = node.start_position().row as u32 + 1;
    let end_line = node.end_position().row as u32 + 1;
    let span = Span::new(path.to_path_buf(), start_line, end_line);

    let parameters = node
        .child_by_field_name("parameters")
        .map(|params| extract_parameters(params, source, path))
        .unwrap_or_default();

    let body = node
        .child_by_field_name("body")
        .map(|b| extract_block(b, source, path))
        .unwrap_or_default();

    Some(MethodDef { name, parameters, body, span })
}

fn extract_parameters(node: Node, source: &str, path: &Path) -> Vec<Parameter> {
    let mut params = Vec::new();
    for child in node.children(&mut node.walk()) {
        if child.kind() == "parameter" {
            let name = child
                .child_by_field_name("name")
                .map(|n| node_text(n, source))
                .unwrap_or_default();
            let type_name = child
                .child_by_field_name("type")
                .map(|n| node_text(n, source))
                .unwrap_or_default();
            let span = Span::new(
                path.to_path_buf(),
                child.start_position().row as u32 + 1,
                child.end_position().row as u32 + 1,
            );
            params.push(Parameter { name, type_name, span });
        }
    }
    params
}

// ---------------------------------------------------------------------------
// Field / property extraction
// ---------------------------------------------------------------------------

fn extract_field(node: Node, source: &str, path: &Path) -> Vec<FieldDef> {
    let mut fields = Vec::new();

    // field_declaration may have a variable_declaration child that holds the type
    let var_decl_opt = node.children(&mut node.walk()).find(|c| c.kind() == "variable_declaration");

    let type_name = var_decl_opt
        .and_then(|vd| vd.child_by_field_name("type"))
        .or_else(|| node.child_by_field_name("type"))
        .map(|n| node_text(n, source))
        .unwrap_or_default();

    if let Some(var_decl) = var_decl_opt {
        for decl in var_decl.children(&mut var_decl.walk()) {
            if decl.kind() == "variable_declarator" {
                let name = decl
                    .child_by_field_name("name")
                    .map(|n| node_text(n, source))
                    .unwrap_or_default();
                let span = Span::new(
                    path.to_path_buf(),
                    decl.start_position().row as u32 + 1,
                    decl.end_position().row as u32 + 1,
                );
                fields.push(FieldDef { name, type_name: type_name.clone(), span });
            }
        }
    }
    fields
}

fn extract_property_as_field(node: Node, source: &str, path: &Path) -> Vec<FieldDef> {
    let name = match node.child_by_field_name("name") {
        Some(n) => node_text(n, source),
        None => return vec![],
    };
    let type_name = node
        .child_by_field_name("type")
        .map(|n| node_text(n, source))
        .unwrap_or_default();
    let span = Span::new(
        path.to_path_buf(),
        node.start_position().row as u32 + 1,
        node.end_position().row as u32 + 1,
    );
    vec![FieldDef { name, type_name, span }]
}

// ---------------------------------------------------------------------------
// Statement extraction
// ---------------------------------------------------------------------------

fn extract_block(node: Node, source: &str, path: &Path) -> Vec<Stmt> {
    let mut stmts = Vec::new();
    for child in node.children(&mut node.walk()) {
        if let Some(stmt) = extract_stmt(child, source, path) {
            stmts.push(stmt);
        }
    }
    stmts
}

fn extract_stmt(node: Node, source: &str, path: &Path) -> Option<Stmt> {
    let span = node_span(node, path);
    match node.kind() {
        "local_declaration_statement" => extract_local_decl(node, source, path, span),
        "expression_statement" => extract_expr_stmt(node, source, path, span),
        "return_statement" => {
            let value = node
                .children(&mut node.walk())
                .find(|c| !matches!(c.kind(), "return" | ";"))
                .and_then(|c| extract_expr(c, source, path));
            Some(Stmt::Return { value, span })
        }
        "if_statement" => extract_if_stmt(node, source, path, span),
        "for_each_statement" => extract_foreach(node, source, path, span),
        "block" => {
            // Inline block — flatten into surrounding context via ExprStmt wrapper trick
            // We return None here and let callers use extract_block directly.
            None
        }
        _ => None,
    }
}

fn extract_local_decl(node: Node, source: &str, path: &Path, span: Span) -> Option<Stmt> {
    // local_declaration_statement → variable_declaration → variable_declarator+
    let var_decl = node.children(&mut node.walk()).find(|c| c.kind() == "variable_declaration")?;

    let mut stmts = Vec::new();
    for child in var_decl.children(&mut var_decl.walk()) {
        if child.kind() == "variable_declarator" {
            let name = child
                .child_by_field_name("name")
                .map(|n| node_text(n, source))
                .unwrap_or_default();

            // In tree-sitter-c-sharp 0.23, variable_declarator children are:
            //   identifier("name"), "=", <expr>   — no equals_value_clause wrapper
            // Try the field "value" first (older grammar), then fall back to direct children.
            let init = child
                .child_by_field_name("value")
                .and_then(|eq| {
                    if eq.kind() == "equals_value_clause" {
                        eq.children(&mut eq.walk())
                            .filter(|c| c.kind() != "=")
                            .collect::<Vec<_>>()
                            .into_iter()
                            .last()
                            .and_then(|c| extract_expr(c, source, path))
                    } else {
                        extract_expr(eq, source, path)
                    }
                })
                .or_else(|| {
                    // Fallback: collect all children, find the one after "="
                    let mut cursor = child.walk();
                    let all: Vec<_> = child.children(&mut cursor).collect();
                    let mut after_eq = false;
                    for c in &all {
                        if c.kind() == "=" {
                            after_eq = true;
                            continue;
                        }
                        if after_eq {
                            return extract_expr(*c, source, path);
                        }
                    }
                    None
                });

            stmts.push(Stmt::LocalDecl { name, init, span: span.clone() });
        }
    }
    stmts.into_iter().next()
}

fn extract_expr_stmt(node: Node, source: &str, path: &Path, span: Span) -> Option<Stmt> {
    // expression_statement → expression ";"
    let expr_node = node
        .children(&mut node.walk())
        .find(|c| c.kind() != ";")?;

    // Assignment at statement level
    if expr_node.kind() == "assignment_expression" {
        let lhs_node = expr_node.child_by_field_name("left")?;
        let rhs_node = expr_node.child_by_field_name("right")?;
        let target = extract_expr(lhs_node, source, path)?;
        let value = extract_expr(rhs_node, source, path)?;
        return Some(Stmt::Assign { target, value, span });
    }

    let expr = extract_expr(expr_node, source, path)?;
    Some(Stmt::ExprStmt { expr, span })
}

fn extract_if_stmt(node: Node, source: &str, path: &Path, span: Span) -> Option<Stmt> {
    let cond = node
        .child_by_field_name("condition")
        .and_then(|c| extract_expr(c, source, path))
        .unwrap_or(Expr::Literal("true".into()));

    let then_body = node
        .child_by_field_name("consequence")
        .map(|b| {
            if b.kind() == "block" {
                extract_block(b, source, path)
            } else {
                extract_stmt(b, source, path).into_iter().collect()
            }
        })
        .unwrap_or_default();

    let else_body = node
        .child_by_field_name("alternative")
        .map(|alt| {
            // else_clause → "else" statement
            let stmt_node = alt.children(&mut alt.walk()).find(|c| c.kind() != "else");
            stmt_node
                .map(|s| {
                    if s.kind() == "block" {
                        extract_block(s, source, path)
                    } else {
                        extract_stmt(s, source, path).into_iter().collect()
                    }
                })
                .unwrap_or_default()
        })
        .unwrap_or_default();

    Some(Stmt::If { cond, then_body, else_body, span })
}

fn extract_foreach(node: Node, source: &str, path: &Path, span: Span) -> Option<Stmt> {
    let var = node
        .child_by_field_name("left")
        .map(|n| node_text(n, source))
        .unwrap_or_default();
    let iter = node
        .child_by_field_name("right")
        .and_then(|n| extract_expr(n, source, path))
        .unwrap_or(Expr::Literal("".into()));
    let body = node
        .child_by_field_name("body")
        .map(|b| {
            if b.kind() == "block" {
                extract_block(b, source, path)
            } else {
                extract_stmt(b, source, path).into_iter().collect()
            }
        })
        .unwrap_or_default();
    Some(Stmt::ForEach { var, iter, body, span })
}

// ---------------------------------------------------------------------------
// Expression extraction
// ---------------------------------------------------------------------------

fn extract_expr(node: Node, source: &str, path: &Path) -> Option<Expr> {
    match node.kind() {
        "identifier" => Some(Expr::Ident(node_text(node, source))),

        "this_expression" => Some(Expr::Ident("this".into())),

        "string_literal" | "verbatim_string_literal" | "character_literal"
        | "integer_literal" | "real_literal" | "boolean_literal" | "null_literal" => {
            Some(Expr::Literal(node_text(node, source)))
        }

        "interpolated_string_expression" => {
            let parts: Vec<Expr> = node
                .children(&mut node.walk())
                .filter(|c| c.kind() == "interpolation")
                .filter_map(|c| {
                    c.children(&mut c.walk())
                        .find(|gc| !matches!(gc.kind(), "{" | "}" | ":"))
                        .and_then(|gc| extract_expr(gc, source, path))
                })
                .collect();
            Some(Expr::Interpolation(parts))
        }

        "binary_expression" => {
            let left = node
                .child_by_field_name("left")
                .and_then(|n| extract_expr(n, source, path))?;
            let right = node
                .child_by_field_name("right")
                .and_then(|n| extract_expr(n, source, path))?;
            let op_text = node
                .child_by_field_name("operator")
                .map(|n| node_text(n, source))
                .unwrap_or_default();
            let op = if op_text == "+" { BinOp::Add } else { BinOp::Other };
            Some(Expr::BinaryOp { op, left: Box::new(left), right: Box::new(right) })
        }

        "member_access_expression" => {
            let obj = node
                .child_by_field_name("expression")
                .and_then(|n| extract_expr(n, source, path))?;
            let field = node
                .child_by_field_name("name")
                .map(|n| node_text(n, source))
                .unwrap_or_default();
            Some(Expr::FieldAccess { object: Box::new(obj), field })
        }

        "invocation_expression" => {
            let func = node.child_by_field_name("function")?;
            let args_node = node.child_by_field_name("arguments");

            let args = args_node
                .map(|a| extract_argument_list(a, source, path))
                .unwrap_or_default();

            match func.kind() {
                "member_access_expression" => {
                    let receiver = func
                        .child_by_field_name("expression")
                        .and_then(|n| extract_expr(n, source, path));
                    let method = func
                        .child_by_field_name("name")
                        .map(|n| node_text(n, source))
                        .unwrap_or_default();
                    Some(Expr::MethodCall {
                        receiver: receiver.map(Box::new),
                        method,
                        args,
                    })
                }
                "identifier" => {
                    let method = node_text(func, source);
                    Some(Expr::MethodCall { receiver: None, method, args })
                }
                _ => {
                    // Generic call expression fallback
                    let text = node_text(func, source);
                    Some(Expr::MethodCall { receiver: None, method: text, args })
                }
            }
        }

        "object_creation_expression" => {
            let type_name = node
                .child_by_field_name("type")
                .map(|n| node_text(n, source))
                .unwrap_or_default();
            let args = node
                .child_by_field_name("arguments")
                .map(|a| extract_argument_list(a, source, path))
                .unwrap_or_default();
            Some(Expr::ObjectCreation { type_name, args })
        }

        "element_access_expression" => {
            let obj = node
                .child_by_field_name("expression")
                .and_then(|n| extract_expr(n, source, path))?;
            let idx = node
                .child_by_field_name("subscript")
                .and_then(|s| {
                    s.children(&mut s.walk())
                        .find(|c| !matches!(c.kind(), "[" | "]"))
                        .and_then(|c| extract_expr(c, source, path))
                })
                .unwrap_or(Expr::Literal("0".into()));
            Some(Expr::Index { object: Box::new(obj), index: Box::new(idx) })
        }

        "parenthesized_expression" => {
            node.children(&mut node.walk())
                .find(|c| !matches!(c.kind(), "(" | ")"))
                .and_then(|c| extract_expr(c, source, path))
        }

        "cast_expression" => {
            // (Type)expr — propagate the inner expression (taint passes through casts)
            node.child_by_field_name("value")
                .and_then(|n| extract_expr(n, source, path))
        }

        "conditional_expression" => {
            // cond ? a : b — we use the true branch as a conservative approximation
            node.child_by_field_name("consequence")
                .and_then(|n| extract_expr(n, source, path))
        }

        "assignment_expression" => {
            // Compound assignment used as expression (e.g. x += y)
            node.child_by_field_name("right")
                .and_then(|n| extract_expr(n, source, path))
        }

        // await expr → pass through to the inner expression
        "await_expression" => {
            node.children(&mut node.walk())
                .find(|c| c.kind() != "await")
                .and_then(|c| extract_expr(c, source, path))
        }

        // prefix_unary_expression (!, -, ~, etc.) → pass through
        "prefix_unary_expression" => {
            node.child_by_field_name("operand")
                .and_then(|n| extract_expr(n, source, path))
        }

        _ => None,
    }
}

fn extract_argument_list(node: Node, source: &str, path: &Path) -> Vec<Expr> {
    node.children(&mut node.walk())
        .filter(|c| c.kind() == "argument")
        .filter_map(|arg| {
            // argument → named_argument or expression
            arg.children(&mut arg.walk())
                .find(|c| !matches!(c.kind(), "," | "ref" | "out" | "in"))
                .and_then(|c| {
                    // named argument: name: value
                    if c.kind() == "name_colon" {
                        // named argument: skip the "name_colon" node, take the value expr
                        arg.children(&mut arg.walk())
                            .filter(|gc| gc.kind() != "name_colon" && gc.kind() != "," )
                            .collect::<Vec<_>>()
                            .into_iter()
                            .last()
                            .and_then(|gc| extract_expr(gc, source, path))
                    } else {
                        extract_expr(c, source, path)
                    }
                })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn node_text(node: Node, source: &str) -> String {
    source[node.byte_range()].to_string()
}

fn node_span(node: Node, path: &Path) -> Span {
    Span::new(
        path.to_path_buf(),
        node.start_position().row as u32 + 1,
        node.end_position().row as u32 + 1,
    )
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_controller_method() {
        let source = r#"
using System.Web.Mvc;
namespace MyApp.Controllers {
    public class HomeController : Controller {
        public ActionResult Search(string query, int page) {
            var sql = "SELECT * FROM items WHERE name = " + query;
            return View();
        }
    }
}
"#;
        let mut adapter = TreeSitterAdapter::new().unwrap();
        let file = adapter.parse(source, Path::new("HomeController.cs")).unwrap();

        assert_eq!(file.classes.len(), 1);
        let cls = &file.classes[0];
        assert_eq!(cls.name, "HomeController");
        assert_eq!(cls.namespace.as_deref(), Some("MyApp.Controllers"));
        assert_eq!(cls.methods.len(), 1);

        let method = &cls.methods[0];
        assert_eq!(method.name, "Search");
        assert_eq!(method.parameters.len(), 2);
        assert_eq!(method.parameters[0].name, "query");
        assert_eq!(method.parameters[1].name, "page");
        assert!(!method.body.is_empty());
    }

    #[test]
    fn parses_method_with_no_params() {
        let source = r#"
public class Foo {
    public void DoWork() {
        var x = "hello";
    }
}
"#;
        let mut adapter = TreeSitterAdapter::new().unwrap();
        let file = adapter.parse(source, Path::new("Foo.cs")).unwrap();
        assert_eq!(file.classes[0].methods[0].parameters.len(), 0);
    }

    #[test]
    fn parses_field_access_expr() {
        let source = r#"
public class Bar {
    public void Act(string input) {
        var url = Request.Url.ToString();
        Response.Redirect(url);
    }
}
"#;
        let mut adapter = TreeSitterAdapter::new().unwrap();
        let file = adapter.parse(source, Path::new("Bar.cs")).unwrap();
        let method = &file.classes[0].methods[0];
        assert!(!method.body.is_empty());
    }

    #[test]
    fn parses_local_decl_with_init_expressions() {
        let source = r#"
using System.Data.SqlClient;
namespace MyApp.Controllers {
    public class SearchController {
        public ActionResult Search(string query) {
            var sql = "SELECT * FROM products WHERE name = '" + query + "'";
            var cmd = new SqlCommand(sql, conn);
            var reader = cmd.ExecuteReader();
            return View(reader);
        }
    }
}
"#;
        let mut adapter = TreeSitterAdapter::new().unwrap();
        let file = adapter.parse(source, Path::new("SearchController.cs")).unwrap();
        let method = &file.classes[0].methods[0];

        // Verify `sql` LocalDecl has a BinaryOp init (not None)
        let sql_decl = method.body.iter().find(|s| matches!(s, Stmt::LocalDecl { name, .. } if name == "sql"));
        assert!(sql_decl.is_some(), "Expected LocalDecl for `sql`");
        if let Some(Stmt::LocalDecl { init: Some(Expr::BinaryOp { .. }), .. }) = sql_decl {
            // expected
        } else {
            panic!("Expected BinaryOp init for `sql`, got: {sql_decl:?}");
        }

        // Verify `cmd` LocalDecl has an ObjectCreation init with type_name = "SqlCommand"
        let cmd_decl = method.body.iter().find(|s| matches!(s, Stmt::LocalDecl { name, .. } if name == "cmd"));
        if let Some(Stmt::LocalDecl { init: Some(Expr::ObjectCreation { type_name, .. }), .. }) = cmd_decl {
            assert_eq!(type_name, "SqlCommand");
        } else {
            panic!("Expected ObjectCreation init for `cmd`, got: {cmd_decl:?}");
        }
    }

    #[test]
    fn parses_class_field_types() {
        let source = r#"
using System.Net.Http;
public class ProxyController {
    private readonly HttpClient _client = new HttpClient();
    public void Act() {}
}
"#;
        let mut adapter = TreeSitterAdapter::new().unwrap();
        let file = adapter.parse(source, Path::new("test.cs")).unwrap();
        let cls = &file.classes[0];
        assert_eq!(cls.fields.len(), 1);
        assert_eq!(cls.fields[0].name, "_client");
        assert_eq!(cls.fields[0].type_name, "HttpClient");
    }
}
