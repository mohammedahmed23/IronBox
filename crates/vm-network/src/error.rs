use thiserror::Error;
use vm_security::SecurityError;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("security policy error: {0}")]
    Security(#[from] SecurityError),

    #[error("virtual switch error: {0}")]
    Switch(String),

    #[error("invalid network adapter configuration: {0}")]
    InvalidConfig(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
