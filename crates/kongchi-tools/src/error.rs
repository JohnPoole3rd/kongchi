use thiserror::Error;

pub type Result<T> = std::result::Result<T, ToolError>;

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("invalid path: {0}")]
    InvalidPath(String),

    #[error("path is outside the task workspace: {0}")]
    OutsideRoot(String),

    #[error("path traverses a symlink: {0}")]
    Symlink(String),

    #[error("path is denied: {0}")]
    Denied(String),

    #[error("not a file: {0}")]
    NotAFile(String),

    #[error("not a directory: {0}")]
    NotADirectory(String),

    #[error("binary file is not supported: {0}")]
    BinaryFile(String),

    #[error("file is too large: {0}")]
    TooLarge(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid regular expression: {0}")]
    Regex(#[from] regex::Error),

    #[error("invalid glob: {0}")]
    Glob(#[from] globset::Error),

    #[error("walk error: {0}")]
    Walk(#[from] walkdir::Error),
}
