use thiserror::Error;
use vm_core::CoreError;
use vm_display::DisplayError;
use vm_network::NetworkError;
use vm_security::SecurityError;
use vm_storage::StorageError;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error(
        "hardware virtualization acceleration unavailable: {reason}. Remediation: {remediation}"
    )]
    AccelerationUnavailable { reason: String, remediation: String },

    #[error("QEMU binary not found: {0}")]
    QemuNotFound(String),

    #[error("required firmware missing: {0}")]
    FirmwareMissing(String),

    #[error("TPM 2.0 (swtpm) dependency unavailable: {0}")]
    SwtpmMissing(String),

    #[error("VM '{0}' is already running")]
    AlreadyRunning(String),

    #[error("VM '{0}' is not running")]
    NotRunning(String),

    #[error("QMP protocol error: {0}")]
    Qmp(String),

    #[error("process error: {0}")]
    Process(String),

    #[error("security error: {0}")]
    Security(#[from] SecurityError),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("network error: {0}")]
    Network(#[from] NetworkError),

    #[error("display error: {0}")]
    Display(#[from] DisplayError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
