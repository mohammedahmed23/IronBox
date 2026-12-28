use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("path validation failed: {0}")]
    InvalidPath(String),

    #[error("path escapes allowed root directory: {path}")]
    PathTraversal { path: String },

    #[error("invalid identifier '{value}': {reason}")]
    InvalidIdentifier { value: String, reason: String },

    #[error("non-loopback endpoint rejected by security policy: {0}")]
    NonLoopbackEndpoint(String),

    #[error("invalid network configuration: {0}")]
    InvalidNetworkConfig(String),

    #[error("unsafe process argument rejected: {0}")]
    UnsafeArgument(String),

    #[error("entropy generation failed: {0}")]
    EntropyFailure(String),

    #[error("audit log error: {0}")]
    AuditLog(String),

    #[error("process resource limit error: {0}")]
    ResourceLimit(String),
}
