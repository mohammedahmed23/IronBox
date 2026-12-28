//! Virtual disk management (QCOW2/Raw via `qemu-img`), disk integrity checks,
//! safe VM data cleanup, and QEMU/QCOW2 snapshot constraint enforcement.

pub mod disk;
pub mod error;
pub mod ova;
pub mod snapshot;
pub mod vbox_import;

pub use disk::{
    calculate_disks_actual_bytes, check_disk, clone_disk, convert_raw_nvram_to_qcow2,
    create_linked_clone_disk, create_qcow2_disk, delete_vm_directory_safely, import_disk_to_qcow2,
    inspect_disk, inspect_external_disk, resize_qcow2_disk, DiskCheckResult, DiskInfo,
    Qcow2SnapshotEntry,
};
pub use error::StorageError;
pub use ova::{
    export_vm_to_ova, extract_ova_disk_to_qcow2, inspect_ova_or_ovf, OvaExportResult, OvaImportSpec,
};
pub use snapshot::{
    apply_offline_snapshot, create_offline_snapshot, delete_offline_snapshot, list_qcow2_snapshots,
    validate_snapshot_constraints, SnapshotCapabilityReport,
};
pub use vbox_import::{align_ram_mb, parse_vbox_file, VboxAdapterSummary, VboxMachineImportSpec};
