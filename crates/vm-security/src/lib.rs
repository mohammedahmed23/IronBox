//! Security primitives, boundary validation, secret handling, process sandboxing,
//! and tamper-evident audit logging for IronBox.

pub mod audit;
pub mod error;
pub mod network_guard;
pub mod path;
pub mod process;
pub mod secret;

pub use audit::{AuditEntry, AuditEventType, AuditLogger, AuditOutcome};
pub use error::SecurityError;
pub use network_guard::{
    ensure_loopback_ip, validate_mac_address, validate_non_privileged_port, validate_port_forward,
};
pub use path::{
    canonicalize_for_create, validate_executable_path, validate_host_transfer_file,
    validate_import_disk_path, validate_iso_path, validate_managed_storage_dir,
    validate_named_executable_path, validate_ova_or_ovf_path, validate_path_within_root,
    validate_safe_identifier, validate_shared_folder_path, validate_usb_hex_id,
    validate_vbox_file_path,
};
pub use process::{escape_qemu_opt_value, ProcessJobGuard, SafeCommandSpec};
pub use secret::{constant_time_eq, SecretString};
