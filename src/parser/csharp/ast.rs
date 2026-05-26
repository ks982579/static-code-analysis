use std::path::PathBuf;

/// Byte-accurate location within a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub file: PathBuf,
    pub start_line: u32,
    pub end_line: u32,
}

impl Span {
    pub fn new(file: PathBuf, start_line: u32, end_line: u32) -> Self {
        Self { file, start_line, end_line }
    }

    pub fn unknown(file: PathBuf) -> Self {
        Self { file, start_line: 0, end_line: 0 }
    }
}

impl std::fmt::Display for Span {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.file.display(), self.start_line)
    }
}

#[derive(Debug, Clone)]
pub struct SourceFile {
    pub path: PathBuf,
    pub content: String,
    pub classes: Vec<ClassDef>,
}

#[derive(Debug, Clone)]
pub struct ClassDef {
    pub name: String,
    pub namespace: Option<String>,
    pub methods: Vec<MethodDef>,
    pub fields: Vec<FieldDef>,
}

#[derive(Debug, Clone)]
pub struct MethodDef {
    pub name: String,
    pub parameters: Vec<Parameter>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Parameter {
    pub name: String,
    pub type_name: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FieldDef {
    pub name: String,
    pub type_name: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    LocalDecl {
        name: String,
        init: Option<Expr>,
        span: Span,
    },
    Assign {
        target: Expr,
        value: Expr,
        span: Span,
    },
    ExprStmt {
        expr: Expr,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        span: Span,
    },
    ForEach {
        var: String,
        iter: Expr,
        body: Vec<Stmt>,
        span: Span,
    },
}

#[derive(Debug, Clone)]
pub enum Expr {
    Ident(String),
    Literal(String),
    FieldAccess {
        object: Box<Expr>,
        field: String,
    },
    MethodCall {
        receiver: Option<Box<Expr>>,
        method: String,
        args: Vec<Expr>,
    },
    BinaryOp {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    /// String interpolation: $"...{expr}..."
    Interpolation(Vec<Expr>),
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    /// Object creation: new T(args)
    ObjectCreation {
        type_name: String,
        args: Vec<Expr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Other,
}

impl Expr {
    /// Returns the identifier name if this expression is a simple Ident.
    pub fn as_ident(&self) -> Option<&str> {
        if let Expr::Ident(name) = self { Some(name) } else { None }
    }
}
