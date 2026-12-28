use thiserror::Error;
use vm_security::SecurityError;

#[derive(Debug, Error)]
pub enum DisplayError {
    #[error("security error: {0}")]
    Security(#[from] SecurityError),

    #[error("display proxy error: {0}")]
    Proxy(String),

    #[error("invalid display configuration: {0}")]
    InvalidConfig(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
