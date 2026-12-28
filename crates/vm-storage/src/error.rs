use thiserror::Error;
use vm_security::SecurityError;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("security validation failed: {0}")]
    Security(#[from] SecurityError),

    #[error("qemu-img executable not found or not configured")]
    QemuImgMissing,

    #[error("qemu-img failed ({command}): {stderr}")]
    QemuImgFailed { command: String, stderr: String },

    #[error("disk constraint violation: {0}")]
    ConstraintViolation(String),

    #[error("deletion aborted: {0}")]
    DeletionRefused(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("failed to parse qemu-img JSON output: {0}")]
    ParseError(String),
}
