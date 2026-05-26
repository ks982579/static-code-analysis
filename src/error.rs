use thiserror::Error;

pub type Result<T> = std::result::Result<T, AppError>;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Parse error in {file}: {message}")]
    Parse { file: String, message: String },

    #[error("Entry method '{method}' not found in project")]
    MethodNotFound { method: String },

    #[error("Analysis error: {0}")]
    Analysis(String),

    #[error("Output error: {0}")]
    Output(#[from] serde_json::Error),
}
