pub mod csharp;

use std::path::Path;

use crate::error::Result;

pub use csharp::ast::SourceFile;
pub use csharp::CSharpParser;

/// Language-agnostic parser interface. Implementations wrap a specific language's parser.
pub trait Parser {
    fn parse_file(&mut self, path: &Path) -> Result<SourceFile>;
    fn parse_source(&mut self, source: &str, path: &Path) -> Result<SourceFile>;
}

impl Parser for CSharpParser {
    fn parse_file(&mut self, path: &Path) -> Result<SourceFile> {
        CSharpParser::parse_file(self, path)
    }

    fn parse_source(&mut self, source: &str, path: &Path) -> Result<SourceFile> {
        CSharpParser::parse_source(self, source, path)
    }
}
