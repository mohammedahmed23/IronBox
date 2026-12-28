use std::path::Path;

use serde::{Deserialize, Serialize};
use vm_core::{DiskFormat, FirmwareMode, VmConfig};
use vm_security::{validate_path_within_root, validate_safe_identifier};

use crate::disk::{inspect_disk, run_qemu_img, Qcow2SnapshotEntry};
use crate::error::StorageError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotCapabilityReport {
    pub offline_snapshots_supported: bool,
    pub live_snapshots_supported: bool,
    pub can_upgrade_nvram_to_qcow2: bool,
    pub blocking_reasons: Vec<String>,
    pub notes: Vec<String>,
}

/// Evaluates QEMU & QCOW2 snapshot constraints for a given VM configuration.
///
/// QEMU internal snapshot rules:
/// - All writable disks must be QCOW2 (Raw disks cannot hold internal snapshots).
/// - Live RAM+disk `savevm`/`loadvm` additionally requires UEFI pflash NVRAM to be QCOW2
///   (`efivars.qcow2`, converted via `qemu-img convert -f raw -O qcow2`). New UEFI VMs default
///   to `efivars.qcow2`, and legacy raw `efivars.fd` VMs can be upgraded in one click.
pub fn validate_snapshot_constraints(vm: &VmConfig) -> SnapshotCapabilityReport {
    let mut blocking = Vec::new();
    let mut notes = Vec::new();

    if vm.disks.is_empty() {
        blocking.push("VM has no attached virtual disks.".into());
    }

    let all_qcow2 = vm.disks.iter().all(|d| d.format == DiskFormat::Qcow2);
    if !all_qcow2 {
        blocking.push(
            "Internal snapshots require all writable virtual disks to use the QCOW2 format (Raw disks do not support internal snapshots)."
                .into(),
        );
    }

    let is_uefi = matches!(
        vm.firmware,
        FirmwareMode::Uefi | FirmwareMode::UefiSecureBoot
    );
    let has_raw_pflash = is_uefi
        && vm
            .nvram_path
            .as_ref()
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
            .map(|e| !e.eq_ignore_ascii_case("qcow2"))
            .unwrap_or(true);

    let offline_supported = blocking.is_empty();
    let host_whpx_blocks_live_savevm = cfg!(windows);
    let live_supported = offline_supported && !has_raw_pflash && !host_whpx_blocks_live_savevm;
    let can_upgrade = is_uefi && has_raw_pflash;

    if host_whpx_blocks_live_savevm && offline_supported {
        notes.push(
            "Offline QCOW2 disk snapshots work atomically when the VM is powered off. Upstream QEMU's Windows WHPX accelerator currently blocks live RAM `savevm` ('missing dirty memory tracking support'); shut down the VM to create or restore snapshots safely."
                .into(),
        );
    } else if has_raw_pflash {
        notes.push(
            "This VM currently uses a raw UEFI NVRAM file (efivars.fd), which restricts snapshots to offline mode. Click 'Convert UEFI NVRAM to QCOW2' (while VM is stopped) to unlock live RAM+disk snapshots."
                .into(),
        );
    } else if offline_supported && is_uefi {
        notes.push(
            "QCOW2-backed UEFI NVRAM (efivars.qcow2) is enabled — both offline QCOW2 and live RAM+disk snapshots (`savevm`/`loadvm`) are supported."
                .into(),
        );
    } else if offline_supported {
        notes.push("QCOW2 internal snapshots are supported both offline and live.".into());
    }

    SnapshotCapabilityReport {
        offline_snapshots_supported: offline_supported,
        live_snapshots_supported: live_supported,
        can_upgrade_nvram_to_qcow2: can_upgrade,
        blocking_reasons: blocking,
        notes,
    }
}

pub async fn list_qcow2_snapshots(
    qemu_img: &Path,
    storage_root: &Path,
    disk_path: &Path,
) -> Result<Vec<Qcow2SnapshotEntry>, StorageError> {
    let info = inspect_disk(qemu_img, storage_root, disk_path).await?;
    if !info.format.eq_ignore_ascii_case("qcow2") {
        return Err(StorageError::ConstraintViolation(format!(
            "Disk '{}' has format '{}' and cannot store internal QCOW2 snapshots.",
            info.path.display(),
            info.format
        )));
    }
    Ok(info.snapshots)
}

pub async fn create_offline_snapshot(
    qemu_img: &Path,
    storage_root: &Path,
    disk_path: &Path,
    snapshot_name: &str,
) -> Result<(), StorageError> {
    validate_safe_identifier(snapshot_name, 64)?;
    let canonical = validate_path_within_root(storage_root, disk_path)?;
    let args = vec![
        "snapshot".to_string(),
        "-c".to_string(),
        snapshot_name.to_string(),
        canonical.to_string_lossy().into_owned(),
    ];
    run_qemu_img(qemu_img, &args).await?;
    Ok(())
}

pub async fn apply_offline_snapshot(
    qemu_img: &Path,
    storage_root: &Path,
    disk_path: &Path,
    snapshot_name: &str,
) -> Result<(), StorageError> {
    validate_safe_identifier(snapshot_name, 64)?;
    let canonical = validate_path_within_root(storage_root, disk_path)?;
    let args = vec![
        "snapshot".to_string(),
        "-a".to_string(),
        snapshot_name.to_string(),
        canonical.to_string_lossy().into_owned(),
    ];
    run_qemu_img(qemu_img, &args).await?;
    Ok(())
}

pub async fn delete_offline_snapshot(
    qemu_img: &Path,
    storage_root: &Path,
    disk_path: &Path,
    snapshot_name: &str,
) -> Result<(), StorageError> {
    validate_safe_identifier(snapshot_name, 64)?;
    let canonical = validate_path_within_root(storage_root, disk_path)?;
    let args = vec![
        "snapshot".to_string(),
        "-d".to_string(),
        snapshot_name.to_string(),
        canonical.to_string_lossy().into_owned(),
    ];
    run_qemu_img(qemu_img, &args).await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use vm_core::profiles::{build_vm_from_profile, CreateVmRequest};
    use vm_core::OsGuestProfileId;

    #[test]
    fn uefi_qcow2_nvram_unlocks_live_snapshots_and_raw_nvram_flags_upgrade() {
        let dir = tempdir().unwrap();
        let mut vm = build_vm_from_profile(
            CreateVmRequest {
                name: "Kali".into(),
                description: None,
                os_profile: OsGuestProfileId::KaliLinux,
                vcpus: None,
                ram_mb: None,
                disk_size_gb: None,
                firmware: Some(FirmwareMode::Uefi),
                enable_tpm: None,
                iso_path: None,
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );
        // Default profile now uses efivars.qcow2 -> offline always supported;
        // live savevm supported on Linux KVM (blocked upstream on Windows WHPX).
        let cap = validate_snapshot_constraints(&vm);
        assert!(cap.offline_snapshots_supported);
        assert_eq!(cap.live_snapshots_supported, !cfg!(windows));
        assert!(!cap.can_upgrade_nvram_to_qcow2);

        // Legacy raw efivars.fd -> offline only + upgrade available
        vm.nvram_path = Some(dir.path().join("efivars.fd"));
        let cap_raw = validate_snapshot_constraints(&vm);
        assert!(cap_raw.offline_snapshots_supported);
        assert!(!cap_raw.live_snapshots_supported);
        assert!(cap_raw.can_upgrade_nvram_to_qcow2);
    }

    #[test]
    fn raw_disk_blocks_internal_snapshots() {
        let dir = tempdir().unwrap();
        let mut vm = build_vm_from_profile(
            CreateVmRequest {
                name: "RawVM".into(),
                description: None,
                os_profile: OsGuestProfileId::Debian,
                vcpus: None,
                ram_mb: None,
                disk_size_gb: None,
                firmware: Some(FirmwareMode::Bios),
                enable_tpm: None,
                iso_path: None,
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );
        vm.disks[0].format = DiskFormat::Raw;
        let cap = validate_snapshot_constraints(&vm);
        assert!(!cap.offline_snapshots_supported);
        assert!(!cap.live_snapshots_supported);
    }
}
