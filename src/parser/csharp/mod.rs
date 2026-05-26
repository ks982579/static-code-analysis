pub mod ast;
pub mod lexer_adapter;

use std::path::Path;

use crate::error::Result;

use self::ast::SourceFile;
use self::lexer_adapter::TreeSitterAdapter;

pub struct CSharpParser {
    adapter: TreeSitterAdapter,
}

impl CSharpParser {
    pub fn new() -> Result<Self> {
        Ok(Self { adapter: TreeSitterAdapter::new()? })
    }

    pub fn parse_file(&mut self, path: &Path) -> Result<SourceFile> {
        let source = std::fs::read_to_string(path).map_err(crate::error::AppError::Io)?;
        self.adapter.parse(&source, path)
    }

    pub fn parse_source(&mut self, source: &str, path: &Path) -> Result<SourceFile> {
        self.adapter.parse(source, path)
    }
}
