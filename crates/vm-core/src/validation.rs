use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use vm_security::{
    validate_iso_path, validate_mac_address, validate_path_within_root, validate_port_forward,
    validate_safe_identifier, validate_shared_folder_path, validate_usb_hex_id,
};

use crate::error::CoreError;
use crate::model::{FirmwareMode, NetworkMode, OsGuestProfileId, VmConfig};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// Strictly validates an untrusted `VmConfig` against security boundaries and hypervisor limits.
pub fn validate_vm_config(
    vm: &VmConfig,
    vm_storage_root: &Path,
    host_logical_cpus: Option<u32>,
    host_total_ram_mb: Option<u64>,
) -> Result<ValidationReport, CoreError> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if let Err(e) = validate_safe_identifier(&vm.id, 64) {
        errors.push(format!("Invalid VM ID: {e}"));
    }

    let trimmed_name = vm.name.trim();
    if trimmed_name.is_empty() || trimmed_name.len() > 80 {
        errors.push("VM name must be between 1 and 80 characters.".into());
    }
    if trimmed_name.chars().any(|c| c.is_control()) {
        errors.push("VM name cannot contain control characters.".into());
    }

    if vm.vcpus == 0 || vm.vcpus > 64 {
        errors.push("vCPU count must be between 1 and 64.".into());
    } else if let Some(host_cpus) = host_logical_cpus {
        if vm.vcpus > host_cpus {
            warnings.push(format!(
                "Allocated vCPUs ({}) exceeds host logical CPUs ({host_cpus}); expect scheduler contention.",
                vm.vcpus
            ));
        }
    }

    if vm.ram_mb < 256 || vm.ram_mb > 262_144 {
        errors.push("RAM must be between 256 MiB and 262,144 MiB (256 GiB).".into());
    } else if vm.ram_mb % 64 != 0 {
        errors.push("RAM allocation must be a multiple of 64 MiB.".into());
    } else if let Some(host_ram) = host_total_ram_mb {
        if vm.ram_mb > (host_ram * 80) / 100 {
            warnings.push(format!(
                "VM RAM ({} MiB) exceeds 80% of host RAM ({host_ram} MiB); host instability may occur.",
                vm.ram_mb
            ));
        }
    }

    if !matches!(vm.machine_type.as_str(), "q35" | "pc") {
        errors.push(format!(
            "Unsupported machine type '{}' (allowed: 'q35', 'pc').",
            vm.machine_type
        ));
    }

    if vm.boot_order.is_empty() {
        errors.push("Boot order must contain at least one device.".into());
    }

    if vm.disks.is_empty() {
        errors.push("At least one virtual disk is required.".into());
    } else if vm.disks.len() > 6 {
        errors.push("A VM may have at most 6 virtual disks.".into());
    }
    let mut disk_ids = HashSet::new();
    for disk in &vm.disks {
        if let Err(e) = validate_safe_identifier(&disk.id, 32) {
            errors.push(format!("Invalid disk id '{}': {e}", disk.id));
        }
        if !disk_ids.insert(disk.id.clone()) {
            errors.push(format!("Duplicate disk id '{}'.", disk.id));
        }
        if disk.size_gb == 0 || disk.size_gb > 16_384 {
            errors.push(format!(
                "Disk '{}' size must be between 1 GiB and 16,384 GiB.",
                disk.id
            ));
        }
        if let Err(e) = validate_path_within_root(vm_storage_root, &disk.path) {
            errors.push(format!("Disk '{}' path rejected: {e}", disk.id));
        }
        if let Some(ref backing) = disk.backing_file {
            if let Err(e) = validate_path_within_root(vm_storage_root, backing) {
                errors.push(format!("Disk '{}' backing file rejected: {e}", disk.id));
            }
        }
    }

    if let Some(nvram) = &vm.nvram_path {
        if let Err(e) = validate_path_within_root(vm_storage_root, nvram) {
            errors.push(format!("UEFI NVRAM path rejected: {e}"));
        }
    }

    if let Some(iso) = &vm.iso_path {
        if let Err(e) = validate_iso_path(iso) {
            errors.push(format!("Primary ISO invalid: {e}"));
        }
    }
    if let Some(iso) = &vm.secondary_iso_path {
        if let Err(e) = validate_iso_path(iso) {
            errors.push(format!("Secondary ISO invalid: {e}"));
        }
    }

    // Display validation
    if !(640..=7680).contains(&vm.display.default_width)
        || !(480..=4320).contains(&vm.display.default_height)
    {
        errors.push("Display default resolution must be within 640x480 to 7680x4320.".into());
    }
    if !(16..=512).contains(&vm.display.vram_mb) {
        errors.push("Display VRAM must be between 16 MiB and 512 MiB.".into());
    }
    if vm.display.input_release_shortcut.trim().is_empty() {
        errors.push("Display input release shortcut cannot be empty.".into());
    }
    if !(1..=4).contains(&vm.display.monitor_count) {
        errors.push("Virtual display monitor count must be between 1 and 4.".into());
    }

    // Shared Folders validation
    if vm.shared_folders.len() > 16 {
        errors.push("A VM may have at most 16 shared folders.".into());
    }
    let mut share_names = HashSet::new();
    for folder in &vm.shared_folders {
        if let Err(e) = validate_safe_identifier(&folder.name, 48) {
            errors.push(format!("Shared folder name '{}' invalid: {e}", folder.name));
        }
        if !share_names.insert(folder.name.to_ascii_lowercase()) {
            errors.push(format!("Duplicate shared folder name '{}'.", folder.name));
        }
        if let Err(e) = validate_shared_folder_path(&folder.host_path) {
            errors.push(format!("Shared folder '{}' rejected: {e}", folder.name));
        }
    }

    // USB passthrough rule validation
    if vm.usb_devices.len() > 16 {
        errors.push("A VM may have at most 16 static USB passthrough rules.".into());
    }
    for usb in &vm.usb_devices {
        if let Err(e) = validate_usb_hex_id(&usb.vendor_id) {
            errors.push(format!("USB rule '{}' vendor ID invalid: {e}", usb.label));
        }
        if let Err(e) = validate_usb_hex_id(&usb.product_id) {
            errors.push(format!("USB rule '{}' product ID invalid: {e}", usb.label));
        }
    }

    // Network adapter validation
    if vm.nics.len() > 8 {
        errors.push("A VM may have at most 8 network adapters.".into());
    }
    let mut macs = HashSet::new();
    let mut nic_ids = HashSet::new();
    let mut host_forwards = HashSet::new();
    for nic in &vm.nics {
        if let Err(e) = validate_safe_identifier(&nic.id, 32) {
            errors.push(format!("Invalid NIC id '{}': {e}", nic.id));
        }
        if !nic_ids.insert(nic.id.clone()) {
            errors.push(format!("Duplicate NIC id '{}'.", nic.id));
        }
        match validate_mac_address(&nic.mac_address) {
            Ok(norm) => {
                if !macs.insert(norm) {
                    errors.push(format!("Duplicate MAC address '{}'.", nic.mac_address));
                }
            }
            Err(e) => errors.push(format!("NIC '{}' MAC invalid: {e}", nic.id)),
        }
        if nic.mode == NetworkMode::Bridged {
            let iface = nic.bridge_interface.as_deref().unwrap_or("").trim();
            if iface.is_empty() {
                errors.push(format!(
                    "NIC '{}' is set to Bridged mode but no TAP-Windows bridge interface name was specified.",
                    nic.id
                ));
            } else if iface.chars().any(|c| c.is_control()) || iface.len() > 128 {
                errors.push(format!(
                    "NIC '{}' bridge interface name contains invalid characters or exceeds 128 chars.",
                    nic.id
                ));
            }
        }
        for rule in &nic.port_forwards {
            if let Err(e) = validate_port_forward(
                &rule.protocol,
                rule.host_ip,
                rule.host_port,
                rule.guest_port,
            ) {
                errors.push(format!(
                    "NIC '{}' port forward '{}': {e}",
                    nic.id, rule.label
                ));
            }
            let fwd_key = (rule.protocol.to_ascii_lowercase(), rule.host_port);
            if !host_forwards.insert(fwd_key) {
                errors.push(format!(
                    "Duplicate host port forward {}:{} on NIC '{}'.",
                    rule.protocol, rule.host_port, nic.id
                ));
            }
        }
    }

    // Windows 11 compatibility advisory
    if vm.os_profile == OsGuestProfileId::Windows11 {
        if !matches!(
            vm.firmware,
            FirmwareMode::Uefi | FirmwareMode::UefiSecureBoot
        ) {
            warnings.push(
                "Windows 11 requires UEFI firmware; BIOS mode will fail standard installer checks."
                    .into(),
            );
        }
        if !vm.tpm.enabled {
            warnings.push(
                "Virtual TPM 2.0 is disabled; unmodified Windows 11 ISOs enforce TPM 2.0 during setup."
                    .into(),
            );
        }
        if vm.ram_mb < 4096 {
            warnings.push("Windows 11 requires at least 4096 MiB RAM.".into());
        }
    }

    Ok(ValidationReport {
        valid: errors.is_empty(),
        errors,
        warnings,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::profiles::{build_vm_from_profile, CreateVmRequest};
    use tempfile::tempdir;

    #[test]
    fn profile_generated_vm_passes_validation() {
        let dir = tempdir().unwrap();
        let vm = build_vm_from_profile(
            CreateVmRequest {
                name: "Kali Lab".into(),
                description: Some("Security lab VM".into()),
                os_profile: OsGuestProfileId::KaliLinux,
                vcpus: Some(4),
                ram_mb: Some(4096),
                disk_size_gb: Some(40),
                firmware: None,
                enable_tpm: None,
                iso_path: None,
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );

        let report = validate_vm_config(&vm, dir.path(), Some(24), Some(32768)).unwrap();
        assert!(report.valid, "errors: {:?}", report.errors);
    }

    #[test]
    fn rejects_invalid_ram_and_traversal_disk() {
        let dir = tempdir().unwrap();
        let mut vm = build_vm_from_profile(
            CreateVmRequest {
                name: "Broken".into(),
                description: None,
                os_profile: OsGuestProfileId::Ubuntu,
                vcpus: Some(0),
                ram_mb: Some(500),
                disk_size_gb: Some(20),
                firmware: None,
                enable_tpm: None,
                iso_path: None,
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );
        vm.disks[0].path = dir.path().join("..").join("evil.qcow2");
        let report = validate_vm_config(&vm, dir.path(), Some(8), Some(16384)).unwrap();
        assert!(!report.valid);
        assert!(report.errors.len() >= 3);
    }

    #[test]
    fn rejects_excess_disks_and_control_char_bridge_interface() {
        let dir = tempdir().unwrap();
        let mut vm = build_vm_from_profile(
            CreateVmRequest {
                name: "Limits".into(),
                description: None,
                os_profile: OsGuestProfileId::Ubuntu,
                vcpus: Some(2),
                ram_mb: Some(2048),
                disk_size_gb: Some(20),
                firmware: None,
                enable_tpm: None,
                iso_path: None,
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );
        for i in 1..7 {
            let mut d = vm.disks[0].clone();
            d.id = format!("disk{i}");
            d.path = dir.path().join(&vm.id).join(format!("disk{i}.qcow2"));
            vm.disks.push(d);
        }
        vm.nics[0].mode = NetworkMode::Bridged;
        vm.nics[0].bridge_interface = Some("tap0\n-evil".into());

        let report = validate_vm_config(&vm, dir.path(), Some(8), Some(16384)).unwrap();
        assert!(!report.valid);
        assert!(report.errors.iter().any(|e| e.contains("at most 6")));
        assert!(report
            .errors
            .iter()
            .any(|e| e.contains("invalid characters")));
    }
}
