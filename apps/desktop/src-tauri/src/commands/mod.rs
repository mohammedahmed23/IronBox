use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use chrono::Utc;
use qemu_backend::{
    check_windows11_readiness as eval_win11_readiness, collect_host_diagnostics,
    discover_host_usb_devices, usb_passthrough_guidance, GuestAgentSnapshot, HostDiagnosticsReport,
    HostUsbDevice, UsbPassthroughGuidance, VmLogEntry, Windows11ReadinessReport,
};
use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use vm_core::profiles::{build_vm_from_profile, CreateVmRequest};
use vm_core::{
    all_guest_profiles, generate_mac_address, get_guest_profile, validate_vm_config,
    AccelerationPolicy, AppPreferences, BootDevice, DiskBus, DiskConfig, DiskFormat,
    DisplayAdapterModel, DisplayConfig, DisplayScalingMode, DisplayTransportMode, FirmwareMode,
    GuestOsProfile, LabGroup, NetworkAdapterConfig, NetworkMode, NicModel, OsGuestProfileId,
    PortForwardRule, SnapshotRecord, TpmConfig, ValidationReport, VirtualNetwork, VmConfig,
    VmRuntimeStatus,
};
use vm_display::{
    display_architecture_summary, list_display_backends as get_display_backends,
    DisplayArchitectureEvaluation, DisplayBackendDescriptor, DisplaySessionTicket,
};
use vm_network::{
    bridged_networking_guidance, discover_host_tap_adapters, BridgedGuidance, HostNetworkAdapter,
    PcapCaptureStatus, ShareSessionTicket, SwitchMetrics,
};
use vm_security::{
    validate_host_transfer_file, validate_iso_path, validate_managed_storage_dir,
    validate_named_executable_path, validate_path_within_root, validate_safe_identifier,
    validate_usb_hex_id, AuditEntry, AuditEventType, AuditOutcome,
};
use vm_storage::{
    align_ram_mb, apply_offline_snapshot, check_disk, clone_disk, convert_raw_nvram_to_qcow2,
    create_linked_clone_disk, create_offline_snapshot, create_qcow2_disk, delete_offline_snapshot,
    delete_vm_directory_safely, export_vm_to_ova, extract_ova_disk_to_qcow2, import_disk_to_qcow2,
    inspect_disk, inspect_external_disk, inspect_ova_or_ovf, list_qcow2_snapshots, parse_vbox_file,
    resize_qcow2_disk, validate_snapshot_constraints, DiskCheckResult, DiskInfo, OvaExportResult,
    SnapshotCapabilityReport, VboxAdapterSummary,
};

use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct VmWithStatus {
    pub config: VmConfig,
    pub runtime: VmRuntimeStatus,
}

#[derive(Debug, Deserialize)]
pub struct CreateNetworkInput {
    pub name: String,
    pub mode: NetworkMode,
    pub cidr: String,
    pub dhcp_enabled: bool,
    pub bridge_interface: Option<String>,
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateSnapshotInput {
    pub vm_id: String,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct DeleteVmInput {
    pub vm_id: String,
    pub delete_disks: bool,
    pub confirmed_name: String,
}

#[derive(Debug, Serialize)]
pub struct ImportSourcePreview {
    pub source_kind: String,
    pub source_path: PathBuf,
    pub primary_disk_path: Option<PathBuf>,
    pub disk_format: Option<String>,
    pub virtual_size_bytes: Option<u64>,
    pub actual_size_bytes: Option<u64>,
    pub dirty_flag: bool,
    pub suggested_name: String,
    pub os_profile: OsGuestProfileId,
    pub vcpus: u32,
    pub ram_mb: u64,
    pub firmware: FirmwareMode,
    pub tpm_enabled: bool,
    pub disk_bus: DiskBus,
    pub rtc_localtime: bool,
    pub adapters: Vec<VboxAdapterSummary>,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ImportVmRequest {
    pub name: String,
    pub description: Option<String>,
    pub source_disk_path: PathBuf,
    pub os_profile: OsGuestProfileId,
    pub vcpus: u32,
    pub ram_mb: u64,
    pub firmware: FirmwareMode,
    pub disk_bus: DiskBus,
    pub enable_tpm: bool,
    pub rtc_localtime: bool,
    pub include_isolated_adapter: bool,
    pub acceleration: Option<AccelerationPolicy>,
}

// ---------------- Internal Security Helpers ----------------

fn normalize_disk_cmp_path(p: &std::path::Path) -> String {
    let resolved = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let s = resolved
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\");
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

/// Returns the names of any other VMs that have a linked-clone disk backed by one of `disk_paths`.
fn find_dependent_linked_clones(
    store: &vm_core::MetadataStore,
    owner_vm_id: &str,
    disk_paths: &[PathBuf],
) -> Vec<String> {
    let target_set: std::collections::HashSet<String> = disk_paths
        .iter()
        .map(|p| normalize_disk_cmp_path(p))
        .collect();
    let mut dependents = Vec::new();
    for other in store.list_vms().unwrap_or_default() {
        if other.id == owner_vm_id {
            continue;
        }
        let depends = other.disks.iter().any(|d| {
            d.backing_file
                .as_deref()
                .map(|b| target_set.contains(&normalize_disk_cmp_path(b)))
                .unwrap_or(false)
        });
        if depends {
            dependents.push(other.name);
        }
    }
    dependents
}

#[cfg(windows)]
fn system32_exe(name: &str) -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join(name))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

// ---------------- Profiles & VMs ----------------

#[tauri::command]
pub async fn list_guest_profiles() -> Result<Vec<GuestOsProfile>, String> {
    Ok(all_guest_profiles())
}

/// Opens the verified, hardcoded official vendor ISO download page for the requested OS profile
/// in the host's default web browser. Accepts only the typed `OsGuestProfileId` enum (never
/// arbitrary user URLs) to maintain strict security boundaries.
#[tauri::command]
pub async fn open_official_os_download(os_profile: OsGuestProfileId) -> Result<String, String> {
    let profile = get_guest_profile(os_profile);
    let url = profile.official_download_url;
    if !url.starts_with("https://") {
        return Err(
            "This custom OS profile does not have a single official ISO URL. Download your ISO directly from your OS vendor."
                .into(),
        );
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new(system32_exe("rundll32.exe"))
            .args(["url.dll,FileProtocolHandler", &url])
            .stdin(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {e}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(&url)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {e}"))?;
    }
    Ok(url)
}

#[tauri::command]
pub async fn list_vms(state: State<'_, AppState>) -> Result<Vec<VmWithStatus>, String> {
    let vms = state.store.list_vms().map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(vms.len());
    for config in vms {
        let runtime = state.runtime.status_of(&config).await;
        out.push(VmWithStatus { config, runtime });
    }
    Ok(out)
}

#[tauri::command]
pub async fn get_vm(state: State<'_, AppState>, vm_id: String) -> Result<VmWithStatus, String> {
    let config = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let runtime = state.runtime.status_of(&config).await;
    Ok(VmWithStatus { config, runtime })
}

#[tauri::command]
pub async fn validate_vm(
    state: State<'_, AppState>,
    vm: VmConfig,
) -> Result<ValidationReport, String> {
    let prefs = state.preferences()?;
    let diag = collect_host_diagnostics(&prefs);
    validate_vm_config(
        &vm,
        &prefs.vm_storage_dir,
        Some(diag.host.logical_cpus),
        Some(diag.host.total_ram_mb),
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn create_vm(
    state: State<'_, AppState>,
    request: CreateVmRequest,
) -> Result<VmWithStatus, String> {
    let prefs = state.preferences()?;
    let diag = collect_host_diagnostics(&prefs);

    let vm = build_vm_from_profile(request, &prefs.vm_storage_dir);
    let report = validate_vm_config(
        &vm,
        &prefs.vm_storage_dir,
        Some(diag.host.logical_cpus),
        Some(diag.host.total_ram_mb),
    )
    .map_err(|e| e.to_string())?;

    if !report.valid {
        let _ = state.audit.record(
            AuditEventType::SecurityViolation,
            AuditOutcome::Denied,
            Some(vm.id.clone()),
            format!("Rejected invalid VM config: {}", report.errors.join("; ")),
        );
        return Err(report.errors.join("\n"));
    }

    let qemu_img = state.resolve_qemu_img(&prefs)?;

    // Create the primary QCOW2 virtual disk via qemu-img before committing SQLite metadata
    for disk in &vm.disks {
        create_qcow2_disk(&qemu_img, &prefs.vm_storage_dir, &disk.path, disk.size_gb)
            .await
            .map_err(|e| {
                format!(
                    "Failed to create virtual disk '{}': {e}",
                    disk.path.display()
                )
            })?;
    }

    // Pre-provision QCOW2-backed UEFI NVRAM (efivars.qcow2) when UEFI template is detected
    // so live RAM+disk snapshots (`savevm`) work out of the box on UEFI VMs.
    if matches!(
        vm.firmware,
        FirmwareMode::Uefi | FirmwareMode::UefiSecureBoot
    ) {
        if let Some(ref nvram_target) = vm.nvram_path {
            let vars_tpl = if vm.firmware == FirmwareMode::UefiSecureBoot {
                diag.qemu.firmware.ovmf_vars_secboot.as_ref().or(diag
                    .qemu
                    .firmware
                    .ovmf_vars
                    .as_ref())
            } else {
                diag.qemu.firmware.ovmf_vars.as_ref()
            };
            if let Some(tpl) = vars_tpl {
                let _ =
                    convert_raw_nvram_to_qcow2(&qemu_img, &prefs.vm_storage_dir, tpl, nvram_target)
                        .await;
            }
        }
    }

    if let Err(e) = state.store.insert_vm(&vm) {
        // Roll back newly created disk directory if DB insert failed (e.g., duplicate name)
        let vm_dir = prefs.vm_storage_dir.join(&vm.id);
        let _ = delete_vm_directory_safely(&prefs.vm_storage_dir, &vm_dir, true);
        return Err(e.to_string());
    }

    let _ = state.audit.record(
        AuditEventType::VmCreated,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        format!(
            "Created VM '{}' ({:?}, {} vCPU, {} MiB RAM, {} GiB QCOW2)",
            vm.name,
            vm.os_profile,
            vm.vcpus,
            vm.ram_mb,
            vm.disks.first().map(|d| d.size_gb).unwrap_or(0)
        ),
    );

    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn update_vm(
    state: State<'_, AppState>,
    mut vm: VmConfig,
) -> Result<VmWithStatus, String> {
    if state.runtime.is_running(&vm.id).await {
        return Err("Stop the VM before modifying hardware configuration (live ISO mount/eject is available from the VM Console).".into());
    }
    let prefs = state.preferences()?;
    let existing = state.store.get_vm(&vm.id).map_err(|e| e.to_string())?;
    let vm_dir = prefs.vm_storage_dir.join(&existing.id);

    // Enforce strict per-VM disk & NVRAM ownership: callers cannot redirect disks to another
    // VM's directory, add unmanaged disk paths, or strip linked-clone backing metadata.
    let existing_disks: std::collections::HashMap<String, DiskConfig> = existing
        .disks
        .iter()
        .map(|d| (d.id.clone(), d.clone()))
        .collect();
    for disk in &mut vm.disks {
        let Some(orig) = existing_disks.get(&disk.id) else {
            return Err(format!(
                "Unknown disk '{}': attach new virtual disks via Add Secondary Disk.",
                disk.id
            ));
        };
        disk.path = orig.path.clone();
        disk.format = orig.format;
        disk.size_gb = orig.size_gb;
        disk.backing_file = orig.backing_file.clone();
        validate_path_within_root(&vm_dir, &disk.path).map_err(|e| {
            format!(
                "Disk '{}' path is outside this VM's managed directory: {e}",
                disk.id
            )
        })?;
    }
    vm.nvram_path = match vm.firmware {
        FirmwareMode::Bios => None,
        FirmwareMode::Uefi | FirmwareMode::UefiSecureBoot => {
            let chosen = existing
                .nvram_path
                .clone()
                .unwrap_or_else(|| vm_dir.join("efivars.qcow2"));
            validate_path_within_root(&vm_dir, &chosen)
                .map_err(|e| format!("UEFI NVRAM path outside VM directory: {e}"))?;
            Some(chosen)
        }
    };
    vm.created_at = existing.created_at;

    let diag = collect_host_diagnostics(&prefs);
    vm.updated_at = Utc::now();

    let report = validate_vm_config(
        &vm,
        &prefs.vm_storage_dir,
        Some(diag.host.logical_cpus),
        Some(diag.host.total_ram_mb),
    )
    .map_err(|e| e.to_string())?;

    if !report.valid {
        return Err(report.errors.join("\n"));
    }

    state.store.update_vm(&vm).map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::VmUpdated,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        format!("Updated configuration for VM '{}'", vm.name),
    );
    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn rename_vm(
    state: State<'_, AppState>,
    vm_id: String,
    new_name: String,
) -> Result<VmWithStatus, String> {
    let trimmed = new_name.trim();
    if trimmed.is_empty() || trimmed.len() > 80 || trimmed.chars().any(|c| c.is_control()) {
        return Err("New VM name must be 1-80 printable characters.".into());
    }
    let mut vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let old_name = vm.name.clone();
    vm.name = trimmed.to_string();
    vm.updated_at = Utc::now();
    state.store.update_vm(&vm).map_err(|e| e.to_string())?;

    let _ = state.audit.record(
        AuditEventType::VmRenamed,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        format!("Renamed VM '{old_name}' -> '{}'", vm.name),
    );
    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn clone_vm(
    state: State<'_, AppState>,
    vm_id: String,
    clone_name: String,
    linked: Option<bool>,
) -> Result<VmWithStatus, String> {
    if state.runtime.is_running(&vm_id).await {
        return Err(
            "Shut down the source VM before cloning to ensure filesystem consistency.".into(),
        );
    }
    let trimmed = clone_name.trim();
    if trimmed.is_empty() || trimmed.len() > 80 || trimmed.chars().any(|c| c.is_control()) {
        return Err("Clone name must be 1-80 printable characters.".into());
    }

    let is_linked = linked.unwrap_or(false);
    let prefs = state.preferences()?;
    let source = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let qemu_img = state.resolve_qemu_img(&prefs).ok();
    if is_linked && qemu_img.is_none() {
        return Err("qemu-img is required to create a QCOW2 linked clone.".into());
    }
    if !is_linked && source.disks.iter().any(|d| d.backing_file.is_some()) && qemu_img.is_none() {
        return Err(
            "qemu-img is required to flatten a linked clone into a standalone full copy.".into(),
        );
    }

    let new_id = Uuid::new_v4().to_string();
    let new_dir = prefs.vm_storage_dir.join(&new_id);
    std::fs::create_dir_all(&new_dir).map_err(|e| e.to_string())?;

    let mut cloned = source.clone();
    cloned.id = new_id.clone();
    cloned.name = trimmed.to_string();
    cloned.created_at = Utc::now();
    cloned.updated_at = cloned.created_at;

    // Clone all virtual disks safely (full copy or instant QCOW2 backing-chain linked clone)
    for disk in &mut cloned.disks {
        let filename = disk
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("system.qcow2");
        let dst = new_dir.join(filename);
        if is_linked {
            let img_bin = qemu_img
                .as_deref()
                .ok_or_else(|| "qemu-img not found".to_string())?;
            let created =
                create_linked_clone_disk(img_bin, &prefs.vm_storage_dir, &disk.path, &dst)
                    .await
                    .map_err(|e| {
                        let _ = delete_vm_directory_safely(&prefs.vm_storage_dir, &new_dir, true);
                        format!("Failed to create linked clone disk: {e}")
                    })?;
            disk.backing_file = Some(disk.path.clone());
            disk.path = created;
        } else {
            clone_disk(qemu_img.as_deref(), &prefs.vm_storage_dir, &disk.path, &dst)
                .await
                .map_err(|e| {
                    let _ = delete_vm_directory_safely(&prefs.vm_storage_dir, &new_dir, true);
                    format!("Failed to clone disk '{}': {e}", disk.path.display())
                })?;
            disk.backing_file = None;
            disk.path = dst;
        }
    }

    // Clone UEFI NVRAM if present (preserving .qcow2 or .fd extension)
    if let Some(src_nvram) = &source.nvram_path {
        let nvram_name = src_nvram
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("efivars.qcow2");
        let dst_nvram = new_dir.join(nvram_name);
        if src_nvram.is_file() {
            let _ = std::fs::copy(src_nvram, &dst_nvram);
        }
        cloned.nvram_path = Some(dst_nvram);
    }

    // Regenerate unique MAC addresses so cloned VMs never collide on Isolated Lab switches!
    for nic in &mut cloned.nics {
        nic.mac_address = generate_mac_address();
    }

    if let Err(e) = state.store.insert_vm(&cloned) {
        let _ = delete_vm_directory_safely(&prefs.vm_storage_dir, &new_dir, true);
        return Err(e.to_string());
    }

    let _ = state.audit.record(
        AuditEventType::VmCloned,
        AuditOutcome::Success,
        Some(cloned.id.clone()),
        format!(
            "{} VM '{}' -> '{}'",
            if is_linked { "Linked-cloned" } else { "Cloned" },
            source.name,
            cloned.name
        ),
    );
    let runtime = state.runtime.status_of(&cloned).await;
    Ok(VmWithStatus {
        config: cloned,
        runtime,
    })
}

/// Inspects a VirtualBox `.vbox` file, an `.ova`/`.ovf` virtual appliance, or a standalone
/// virtual disk image (`.vdi`, `.vmdk`, `.vhd`, `.vhdx`, `.qcow2`, `.raw`) read-only.
#[tauri::command]
pub async fn inspect_import_source(
    state: State<'_, AppState>,
    path: String,
) -> Result<ImportSourcePreview, String> {
    let prefs = state.preferences()?;
    let qemu_img = state.resolve_qemu_img(&prefs)?;
    let input_path = PathBuf::from(path.trim());
    let ext = input_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());

    if matches!(ext.as_deref(), Some("ova") | Some("ovf")) {
        let p_clone = input_path.clone();
        let spec = tokio::task::spawn_blocking(move || inspect_ova_or_ovf(&p_clone))
            .await
            .map_err(|e| format!("Appliance inspection task failed: {e}"))?
            .map_err(|e| e.to_string())?;
        return Ok(ImportSourcePreview {
            source_kind: if spec.is_ova_archive {
                "ova_appliance".into()
            } else {
                "ovf_appliance".into()
            },
            source_path: spec.source_path.clone(),
            primary_disk_path: Some(spec.source_path),
            disk_format: Some(if spec.is_ova_archive {
                "ova".into()
            } else {
                "ovf".into()
            }),
            virtual_size_bytes: spec.disk_size_bytes,
            actual_size_bytes: spec.disk_size_bytes,
            dirty_flag: false,
            suggested_name: spec.name,
            os_profile: spec.os_profile,
            vcpus: spec.vcpus,
            ram_mb: spec.ram_mb,
            firmware: spec.firmware,
            tpm_enabled: false,
            disk_bus: spec.disk_bus,
            rtc_localtime: spec.os_profile.is_windows(),
            adapters: vec![VboxAdapterSummary {
                slot: 0,
                mode: NetworkMode::Nat,
                nic_model: NicModel::E1000e,
                original_mode: "NAT".into(),
            }],
            warnings: spec.warnings,
            notes: spec.notes,
        });
    }

    if ext.as_deref() == Some("vbox") {
        let p_clone = input_path.clone();
        let spec = tokio::task::spawn_blocking(move || parse_vbox_file(&p_clone))
            .await
            .map_err(|e| format!("VirtualBox XML inspection task failed: {e}"))?
            .map_err(|e| e.to_string())?;
        let mut warnings = spec.warnings;
        let mut disk_format = None;
        let mut virtual_size_bytes = None;
        let mut actual_size_bytes = None;
        let mut dirty_flag = false;

        if let Some(ref disk_path) = spec.primary_disk_path {
            match inspect_external_disk(&qemu_img, disk_path).await {
                Ok(info) => {
                    disk_format = Some(info.format);
                    virtual_size_bytes = Some(info.virtual_size_bytes);
                    actual_size_bytes = Some(info.actual_size_bytes);
                    dirty_flag = info.dirty_flag;
                    if info.dirty_flag {
                        warnings.push(
                            "Source disk has its dirty flag set — make sure the VM is completely powered off in VirtualBox before importing."
                                .into(),
                        );
                    }
                }
                Err(e) => {
                    warnings.push(format!(
                        "Could not inspect referenced disk '{}': {e}",
                        disk_path.display()
                    ));
                }
            }
        }

        return Ok(ImportSourcePreview {
            source_kind: "virtualbox_vbox".into(),
            source_path: spec.vbox_path,
            primary_disk_path: spec.primary_disk_path,
            disk_format,
            virtual_size_bytes,
            actual_size_bytes,
            dirty_flag,
            suggested_name: spec.name,
            os_profile: spec.os_profile,
            vcpus: spec.vcpus,
            ram_mb: spec.ram_mb,
            firmware: spec.firmware,
            tpm_enabled: spec.tpm_enabled,
            disk_bus: spec.disk_bus,
            rtc_localtime: spec.rtc_localtime,
            adapters: spec.adapters,
            warnings,
            notes: spec.notes,
        });
    }

    // Standalone virtual disk image (.vdi, .vmdk, .vhd, .vhdx, .qcow2, .raw, .img)
    let info = inspect_external_disk(&qemu_img, &input_path)
        .await
        .map_err(|e| e.to_string())?;
    let mut warnings = Vec::new();
    if info.dirty_flag {
        warnings.push(
            "Source disk has its dirty flag set — power off the source VM before copying to ensure filesystem consistency."
                .into(),
        );
    }
    if info.backing_filename.is_some() {
        warnings.push(
            "Security block: this disk references an external backing file. Flatten/merge snapshots in the source hypervisor before importing into IronBox."
                .into(),
        );
    }

    let suggested_name = info
        .path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Imported VM")
        .chars()
        .take(80)
        .collect();

    Ok(ImportSourcePreview {
        source_kind: "disk_image".into(),
        source_path: info.path.clone(),
        primary_disk_path: Some(info.path),
        disk_format: Some(info.format),
        virtual_size_bytes: Some(info.virtual_size_bytes),
        actual_size_bytes: Some(info.actual_size_bytes),
        dirty_flag: info.dirty_flag,
        suggested_name,
        os_profile: OsGuestProfileId::Ubuntu,
        vcpus: 4,
        ram_mb: 4096,
        firmware: FirmwareMode::Bios,
        tpm_enabled: false,
        disk_bus: DiskBus::Sata,
        rtc_localtime: false,
        adapters: vec![VboxAdapterSummary {
            slot: 0,
            mode: NetworkMode::Nat,
            nic_model: NicModel::E1000e,
            original_mode: "NAT".into(),
        }],
        warnings,
        notes: vec![
            "Original disk file will be read-only and untouched; IronBox converts it into a fresh standalone QCOW2 copy."
                .into(),
        ],
    })
}

/// Safely copies & converts an external virtual disk (`.vdi`, `.vmdk`, `.vhd`, `.vhdx`,
/// `.qcow2`, `.raw`) into a standalone QCOW2 VM inside IronBox without ever modifying the source.
#[tauri::command]
pub async fn import_vm(
    state: State<'_, AppState>,
    request: ImportVmRequest,
) -> Result<VmWithStatus, String> {
    let prefs = state.preferences()?;
    let diag = collect_host_diagnostics(&prefs);
    let qemu_img = state.resolve_qemu_img(&prefs)?;

    let vm_id = Uuid::new_v4().to_string();
    let vm_dir = prefs.vm_storage_dir.join(&vm_id);
    let dest_disk = vm_dir.join("system.qcow2");

    let src_ext = request
        .source_disk_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    let is_ova_or_ovf = matches!(src_ext.as_deref(), Some("ova") | Some("ovf"));

    // Pre-inspect source size before validation
    let virtual_gb = if is_ova_or_ovf {
        let p_clone = request.source_disk_path.clone();
        let spec = tokio::task::spawn_blocking(move || inspect_ova_or_ovf(&p_clone))
            .await
            .map_err(|e| format!("Appliance inspection failed: {e}"))?
            .map_err(|e| e.to_string())?;
        spec.disk_size_bytes
            .unwrap_or(20 * 1024 * 1024 * 1024)
            .div_ceil(1024 * 1024 * 1024)
            .clamp(1, 16_384)
    } else {
        let source_info = inspect_external_disk(&qemu_img, &request.source_disk_path)
            .await
            .map_err(|e| format!("Cannot inspect source virtual disk: {e}"))?;
        source_info
            .virtual_size_bytes
            .div_ceil(1024 * 1024 * 1024)
            .clamp(1, 16_384)
    };

    let mut nics = vec![NetworkAdapterConfig {
        id: "nic0".into(),
        name: "Primary NAT".into(),
        mode: NetworkMode::Nat,
        network_id: Some("net-default-nat".into()),
        nic_model: NicModel::E1000e,
        mac_address: generate_mac_address(),
        link_up: true,
        bridge_interface: None,
        port_forwards: vec![],
    }];
    if request.include_isolated_adapter {
        nics.push(NetworkAdapterConfig {
            id: "nic1".into(),
            name: "Isolated Lab".into(),
            mode: NetworkMode::Isolated,
            network_id: Some("net-cyber-lab".into()),
            nic_model: NicModel::E1000e,
            mac_address: generate_mac_address(),
            link_up: true,
            bridge_interface: None,
            port_forwards: vec![],
        });
    }

    let nvram_path = match request.firmware {
        FirmwareMode::Uefi | FirmwareMode::UefiSecureBoot => Some(vm_dir.join("efivars.qcow2")),
        FirmwareMode::Bios => None,
    };

    let now = Utc::now();
    let mut vm = VmConfig {
        id: vm_id.clone(),
        name: request.name.trim().to_string(),
        description: request.description.unwrap_or_else(|| {
            format!(
                "Standalone QCOW2 copy imported from {}",
                request
                    .source_disk_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("external disk")
            )
        }),
        os_profile: request.os_profile,
        vcpus: request.vcpus,
        ram_mb: align_ram_mb(request.ram_mb),
        machine_type: "q35".into(),
        firmware: request.firmware,
        tpm: TpmConfig {
            enabled: request.enable_tpm,
            version_2_0: true,
        },
        acceleration: request
            .acceleration
            .unwrap_or(AccelerationPolicy::HardwareRequired),
        disks: vec![DiskConfig {
            id: "disk0".into(),
            path: dest_disk.clone(),
            size_gb: virtual_gb,
            format: DiskFormat::Qcow2,
            bus: request.disk_bus,
            read_only: false,
            discard_unmap: true,
            backing_file: None,
        }],
        iso_path: None,
        secondary_iso_path: None,
        boot_order: vec![BootDevice::Disk, BootDevice::Cdrom, BootDevice::Network],
        display: DisplayConfig {
            adapter: DisplayAdapterModel::VirtioVga,
            transport: DisplayTransportMode::EmbeddedVncWs,
            scaling: DisplayScalingMode::AutoResizeGuest,
            default_width: 1920,
            default_height: 1080,
            vram_mb: 64,
            hidpi_enabled: false,
            clipboard_enabled: true,
            input_release_shortcut: prefs.input_release_shortcut.clone(),
            enable_3d_acceleration: false,
            monitor_count: 1,
        },
        nics,
        audio_enabled: true,
        guest_agent_enabled: true,
        rtc_localtime: request.rtc_localtime,
        nvram_path: nvram_path.clone(),
        shared_folders: Vec::new(),
        usb_devices: Vec::new(),
        serial_console_enabled: true,
        lab_id: None,
        created_at: now,
        updated_at: now,
    };

    let report = validate_vm_config(
        &vm,
        &prefs.vm_storage_dir,
        Some(diag.host.logical_cpus),
        Some(diag.host.total_ram_mb),
    )
    .map_err(|e| e.to_string())?;
    if !report.valid {
        return Err(report.errors.join("\n"));
    }

    // Perform the read-only conversion (OVA/OVF extraction or direct disk convert) -> managed QCOW2 copy
    let converted = if is_ova_or_ovf {
        extract_ova_disk_to_qcow2(
            &qemu_img,
            &prefs.vm_storage_dir,
            &request.source_disk_path,
            &dest_disk,
        )
        .await
    } else {
        import_disk_to_qcow2(
            &qemu_img,
            &prefs.vm_storage_dir,
            &request.source_disk_path,
            &dest_disk,
        )
        .await
    }
    .map_err(|e| {
        let _ = delete_vm_directory_safely(&prefs.vm_storage_dir, &vm_dir, true);
        format!("Failed to convert disk image to QCOW2: {e}")
    })?;

    vm.disks[0].path = converted.path;
    vm.disks[0].size_gb = converted
        .virtual_size_bytes
        .div_ceil(1024 * 1024 * 1024)
        .clamp(1, 16_384);

    if matches!(
        vm.firmware,
        FirmwareMode::Uefi | FirmwareMode::UefiSecureBoot
    ) {
        if let Some(ref nvram_target) = vm.nvram_path {
            let vars_tpl = if vm.firmware == FirmwareMode::UefiSecureBoot {
                diag.qemu.firmware.ovmf_vars_secboot.as_ref().or(diag
                    .qemu
                    .firmware
                    .ovmf_vars
                    .as_ref())
            } else {
                diag.qemu.firmware.ovmf_vars.as_ref()
            };
            if let Some(tpl) = vars_tpl {
                let _ =
                    convert_raw_nvram_to_qcow2(&qemu_img, &prefs.vm_storage_dir, tpl, nvram_target)
                        .await;
            }
        }
    }

    if let Err(e) = state.store.insert_vm(&vm) {
        let _ = delete_vm_directory_safely(&prefs.vm_storage_dir, &vm_dir, true);
        return Err(e.to_string());
    }

    let _ = state.audit.record(
        AuditEventType::VmCreated,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        format!(
            "Imported standalone QCOW2 copy '{}' from '{}' ({} vCPU, {} MiB RAM, {:?}, {:?})",
            vm.name,
            request.source_disk_path.display(),
            vm.vcpus,
            vm.ram_mb,
            vm.firmware,
            request.disk_bus
        ),
    );

    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn delete_vm(state: State<'_, AppState>, input: DeleteVmInput) -> Result<(), String> {
    if state.runtime.is_running(&input.vm_id).await {
        return Err("Stop the VM before deleting it.".into());
    }
    let vm = state
        .store
        .get_vm(&input.vm_id)
        .map_err(|e| e.to_string())?;
    if input.confirmed_name.trim() != vm.name {
        let _ = state.audit.record(
            AuditEventType::VmDeleted,
            AuditOutcome::Denied,
            Some(vm.id.clone()),
            format!("Delete confirmation name mismatch for VM '{}'", vm.name),
        );
        return Err(format!(
            "Explicit confirmation required: type the exact VM name '{}' to confirm deletion.",
            vm.name
        ));
    }

    let prefs = state.preferences()?;

    // Protect linked clones (canonical + case-folded on Windows): refuse deleting backing disk files
    // if any other VM depends on them, and delete disk files BEFORE erasing DB metadata so a locked
    // file on Windows cannot orphan gigabytes while vanishing from the UI.
    if input.delete_disks {
        let disk_paths: Vec<PathBuf> = vm.disks.iter().map(|d| d.path.clone()).collect();
        let dependents = find_dependent_linked_clones(&state.store, &vm.id, &disk_paths);
        if !dependents.is_empty() {
            return Err(format!(
                "Cannot delete disk files for '{}' because linked clone(s) [{}] depend on its backing disk. Delete or full-clone those VMs first, or delete '{}' while keeping disk files.",
                vm.name,
                dependents.join(", "),
                vm.name
            ));
        }

        let vm_dir = prefs.vm_storage_dir.join(&vm.id);
        delete_vm_directory_safely(&prefs.vm_storage_dir, &vm_dir, true)
            .map_err(|e| format!("Failed to delete VM disk directory (VM kept in library): {e}"))?;
    }

    state.store.delete_vm(&vm.id).map_err(|e| e.to_string())?;

    let _ = state.audit.record(
        AuditEventType::VmDeleted,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        format!(
            "Deleted VM '{}' (disks_deleted={})",
            vm.name, input.delete_disks
        ),
    );
    Ok(())
}

// ---------------- VM Power & Media Lifecycle ----------------

#[tauri::command]
pub async fn start_vm(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<VmRuntimeStatus, String> {
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let writable_paths: Vec<PathBuf> = vm
        .disks
        .iter()
        .filter(|d| !d.read_only)
        .map(|d| d.path.clone())
        .collect();
    let dependents = find_dependent_linked_clones(&state.store, &vm.id, &writable_paths);
    if !dependents.is_empty() {
        return Err(format!(
            "Cannot boot '{}' while linked clone(s) [{}] depend on its writable backing disk (writing to a backing disk corrupts linked clones). Boot the linked clones, or convert them to full copies first.",
            vm.name,
            dependents.join(", ")
        ));
    }
    let prefs = state.preferences()?;
    let networks = state.store.list_networks().unwrap_or_default();
    match state.runtime.start_vm(&vm, &prefs, &networks).await {
        Ok(status) => {
            let _ = state.audit.record(
                AuditEventType::VmStarted,
                AuditOutcome::Success,
                Some(vm.id.clone()),
                format!(
                    "Started VM '{}' using {}",
                    vm.name,
                    status.accelerator_active.as_deref().unwrap_or("unknown")
                ),
            );
            Ok(status)
        }
        Err(e) => {
            let _ = state.audit.record(
                AuditEventType::VmStarted,
                AuditOutcome::Failed,
                Some(vm.id.clone()),
                format!("Failed to start VM '{}': {e}", vm.name),
            );
            Err(e.to_string())
        }
    }
}

#[tauri::command]
pub async fn graceful_shutdown_vm(state: State<'_, AppState>, vm_id: String) -> Result<(), String> {
    state
        .runtime
        .graceful_shutdown(&vm_id)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::VmStopped,
        AuditOutcome::Success,
        Some(vm_id),
        "Sent ACPI graceful shutdown signal",
    );
    Ok(())
}

#[tauri::command]
pub async fn force_stop_vm(state: State<'_, AppState>, vm_id: String) -> Result<(), String> {
    state
        .runtime
        .force_stop(&vm_id)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::VmStopped,
        AuditOutcome::Success,
        Some(vm_id),
        "Powered off VM immediately",
    );
    Ok(())
}

#[tauri::command]
pub async fn restart_vm(state: State<'_, AppState>, vm_id: String) -> Result<(), String> {
    state
        .runtime
        .restart_vm(&vm_id)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::VmRestarted,
        AuditOutcome::Success,
        Some(vm_id),
        "Sent QMP system_reset to VM",
    );
    Ok(())
}

#[tauri::command]
pub async fn attach_iso(
    state: State<'_, AppState>,
    vm_id: String,
    iso_path: String,
) -> Result<VmWithStatus, String> {
    let canonical =
        validate_iso_path(std::path::Path::new(&iso_path)).map_err(|e| e.to_string())?;
    let mut vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    if state.runtime.is_running(&vm_id).await {
        state
            .runtime
            .change_iso_live(&vm_id, Some(&canonical))
            .await
            .map_err(|e| e.to_string())?;
    }
    vm.iso_path = Some(canonical.clone());
    vm.updated_at = Utc::now();
    state.store.update_vm(&vm).map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::MediaChanged,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        format!("Attached ISO '{}' to '{}'", canonical.display(), vm.name),
    );
    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn eject_iso(state: State<'_, AppState>, vm_id: String) -> Result<VmWithStatus, String> {
    let mut vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    if state.runtime.is_running(&vm_id).await {
        state
            .runtime
            .change_iso_live(&vm_id, None)
            .await
            .map_err(|e| e.to_string())?;
    }
    vm.iso_path = None;
    vm.updated_at = Utc::now();
    state.store.update_vm(&vm).map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::MediaChanged,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        format!("Ejected ISO from '{}'", vm.name),
    );
    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

// ---------------- Storage ----------------

#[tauri::command]
pub async fn inspect_vm_disk(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<DiskInfo, String> {
    let prefs = state.preferences()?;
    let qemu_img = state.resolve_qemu_img(&prefs)?;
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let primary = vm
        .disks
        .first()
        .ok_or_else(|| "VM has no primary disk.".to_string())?;
    inspect_disk(&qemu_img, &prefs.vm_storage_dir, &primary.path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn resize_vm_disk(
    state: State<'_, AppState>,
    vm_id: String,
    new_size_gb: u64,
) -> Result<VmWithStatus, String> {
    if state.runtime.is_running(&vm_id).await {
        return Err("Shut down the VM before resizing its virtual disk.".into());
    }
    let prefs = state.preferences()?;
    let qemu_img = state.resolve_qemu_img(&prefs)?;
    let mut vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let disk_paths: Vec<PathBuf> = vm.disks.iter().map(|d| d.path.clone()).collect();
    let dependents = find_dependent_linked_clones(&state.store, &vm.id, &disk_paths);
    if !dependents.is_empty() {
        return Err(format!(
            "Cannot resize '{}' while linked clone(s) [{}] depend on its backing disk.",
            vm.name,
            dependents.join(", ")
        ));
    }
    let primary = vm
        .disks
        .first_mut()
        .ok_or_else(|| "VM has no primary disk.".to_string())?;
    resize_qcow2_disk(&qemu_img, &prefs.vm_storage_dir, &primary.path, new_size_gb)
        .await
        .map_err(|e| e.to_string())?;
    primary.size_gb = new_size_gb;
    vm.updated_at = Utc::now();
    state.store.update_vm(&vm).map_err(|e| e.to_string())?;
    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn check_vm_disk(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<DiskCheckResult, String> {
    if state.runtime.is_running(&vm_id).await {
        return Err("Shut down the VM before running a QCOW2 integrity check.".into());
    }
    let prefs = state.preferences()?;
    let qemu_img = state.resolve_qemu_img(&prefs)?;
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let primary = vm
        .disks
        .first()
        .ok_or_else(|| "VM has no primary disk.".to_string())?;
    check_disk(&qemu_img, &prefs.vm_storage_dir, &primary.path)
        .await
        .map_err(|e| e.to_string())
}

// ---------------- Display ----------------

#[tauri::command]
pub async fn get_display_session(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<DisplaySessionTicket, String> {
    state
        .runtime
        .display_ticket(&vm_id)
        .await
        .ok_or_else(|| "No active embedded display session for this VM. Start the VM in Embedded Display mode first.".into())
}

#[tauri::command]
pub async fn get_share_session(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<ShareSessionTicket, String> {
    state
        .runtime
        .share_ticket(&vm_id)
        .await
        .ok_or_else(|| "No active shared-folder server for this VM. Start the VM first.".into())
}

/// Persists live viewer display preferences (`scaling`, `hidpi_enabled`) for a VM cleanly
/// even while the VM is running (does not modify QEMU hardware device parameters).
#[tauri::command]
pub async fn update_vm_display_prefs(
    state: State<'_, AppState>,
    vm_id: String,
    scaling: DisplayScalingMode,
    hidpi_enabled: bool,
) -> Result<VmWithStatus, String> {
    let mut vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    vm.display.scaling = scaling;
    vm.display.hidpi_enabled = hidpi_enabled;
    vm.updated_at = Utc::now();
    state.store.update_vm(&vm).map_err(|e| e.to_string())?;
    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

/// Triggers the optional Linux X11/XFCE `xrandr` assist via QEMU Guest Agent (QGA) after
/// RFB `SetDesktopSize` updates `virtio-vga`'s EDID mode. Safe no-op on Windows/Wayland guests.
#[tauri::command]
pub async fn apply_guest_resolution(
    state: State<'_, AppState>,
    vm_id: String,
    width: u32,
    height: u32,
) -> Result<String, String> {
    if !(640..=5120).contains(&width) || !(480..=2880).contains(&height) {
        return Err("Resolution must be between 640x480 and 5120x2880.".into());
    }
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    if vm.os_profile.is_windows() {
        return Ok("Windows guests apply virtio-vga resolutions via viogpudo driver.".into());
    }
    state
        .runtime
        .apply_guest_resolution_qga(&vm_id, width, height)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_display_architecture() -> Result<DisplayArchitectureEvaluation, String> {
    Ok(display_architecture_summary())
}

#[tauri::command]
pub async fn list_display_backends() -> Result<Vec<DisplayBackendDescriptor>, String> {
    Ok(get_display_backends())
}

#[tauri::command]
pub async fn check_windows11_readiness(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<Windows11ReadinessReport, String> {
    let prefs = state.preferences()?;
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let diag = collect_host_diagnostics(&prefs);
    Ok(eval_win11_readiness(&vm, &diag))
}

#[tauri::command]
pub async fn convert_vm_nvram_to_qcow2(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<VmWithStatus, String> {
    if state.runtime.is_running(&vm_id).await {
        return Err("Shut down the VM before converting its UEFI NVRAM to QCOW2.".into());
    }
    let prefs = state.preferences()?;
    let qemu_img = state.resolve_qemu_img(&prefs)?;
    let diag = collect_host_diagnostics(&prefs);
    let mut vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    if !matches!(
        vm.firmware,
        FirmwareMode::Uefi | FirmwareMode::UefiSecureBoot
    ) {
        return Err("VM is using Legacy BIOS and does not have UEFI NVRAM.".into());
    }

    if let Some(ref existing_nvram) = vm.nvram_path {
        let already_qcow2 = existing_nvram
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("qcow2"))
            .unwrap_or(false);
        if already_qcow2 && existing_nvram.is_file() {
            return Err(
                "UEFI NVRAM is already stored as QCOW2 (efivars.qcow2); refusing to overwrite existing EFI variables."
                    .into(),
            );
        }
    }

    let target_qcow2 = prefs.vm_storage_dir.join(&vm.id).join("efivars.qcow2");
    let source_raw = vm
        .nvram_path
        .clone()
        .filter(|p| {
            p.is_file()
                && !p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("qcow2"))
                    .unwrap_or(false)
        })
        .or_else(|| {
            if vm.firmware == FirmwareMode::UefiSecureBoot {
                diag.qemu.firmware.ovmf_vars_secboot.clone().or(diag
                    .qemu
                    .firmware
                    .ovmf_vars
                    .clone())
            } else {
                diag.qemu.firmware.ovmf_vars.clone()
            }
        })
        .ok_or_else(|| {
            "No existing raw efivars.fd or host OVMF_VARS template found to convert.".to_string()
        })?;

    convert_raw_nvram_to_qcow2(&qemu_img, &prefs.vm_storage_dir, &source_raw, &target_qcow2)
        .await
        .map_err(|e| e.to_string())?;

    vm.nvram_path = Some(target_qcow2);
    vm.updated_at = Utc::now();
    state.store.update_vm(&vm).map_err(|e| e.to_string())?;

    let _ = state.audit.record(
        AuditEventType::VmUpdated,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        "Converted UEFI NVRAM to QCOW2 (efivars.qcow2) to enable live RAM+disk snapshots",
    );

    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn enable_localhost_rdp(
    state: State<'_, AppState>,
    vm_id: String,
    host_port: Option<u16>,
) -> Result<VmWithStatus, String> {
    if state.runtime.is_running(&vm_id).await {
        return Err("Stop the VM before adding the loopback RDP port-forward rule.".into());
    }
    let mut vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let port = host_port.unwrap_or(33890);
    if port < 1024 {
        return Err("Loopback RDP host port must be >= 1024.".into());
    }
    let port_conflict = vm.nics.iter().any(|n| {
        n.port_forwards.iter().any(|r| {
            r.guest_port != 3389 && r.protocol.eq_ignore_ascii_case("tcp") && r.host_port == port
        })
    });
    if port_conflict {
        return Err(format!(
            "Host port tcp:{port} is already used by another port-forward rule on this VM."
        ));
    }
    let nat_nic = vm
        .nics
        .iter_mut()
        .find(|n| n.mode == NetworkMode::Nat)
        .ok_or_else(|| {
            "This VM has no NAT adapter. Add or switch a NIC to NAT mode to enable loopback RDP forwarding."
                .to_string()
        })?;
    if let Some(existing) = nat_nic
        .port_forwards
        .iter_mut()
        .find(|r| r.guest_port == 3389)
    {
        existing.host_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        existing.host_port = port;
    } else {
        nat_nic.port_forwards.push(PortForwardRule {
            id: format!("pf-rdp-{port}"),
            label: "Windows RDP (Loopback Only)".into(),
            protocol: "tcp".into(),
            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_port: port,
            guest_port: 3389,
        });
    }

    vm.updated_at = Utc::now();
    state.store.update_vm(&vm).map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::NetworkChanged,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        format!("Configured loopback-only RDP forward 127.0.0.1:{port} -> guest:3389"),
    );
    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn launch_windows_rdp(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<String, String> {
    if !state.runtime.is_running(&vm_id).await {
        return Err("Start the Windows VM first before launching Microsoft RDP.".into());
    }
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let rdp_port = vm
        .nics
        .iter()
        .flat_map(|n| n.port_forwards.iter())
        .find(|r| r.guest_port == 3389 && r.host_ip.is_loopback())
        .map(|r| r.host_port)
        .ok_or_else(|| {
            "No loopback RDP port forward (guest port 3389) configured. Enable Localhost RDP in VM Settings first."
                .to_string()
        })?;

    let target = format!("127.0.0.1:{rdp_port}");
    #[cfg(windows)]
    {
        std::process::Command::new(system32_exe("mstsc.exe"))
            .arg(format!("/v:{target}"))
            .stdin(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to launch mstsc.exe: {e}"))?;
        Ok(format!("Launched Microsoft Remote Desktop -> {target}"))
    }
    #[cfg(not(windows))]
    {
        Ok(format!(
            "Connect your Linux RDP client (e.g., xfreerdp / Remmina) to {target}"
        ))
    }
}

#[tauri::command]
pub async fn launch_external_spice_viewer(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<String, String> {
    let prefs = state.preferences()?;
    let diag = collect_host_diagnostics(&prefs);
    let (spice_port, spice_password) =
        state.runtime.spice_session_of(&vm_id).await.ok_or_else(|| {
            "VM is not running in External SPICE mode. Switch Display Transport to External SPICE in VM Settings and start the VM."
                .to_string()
        })?;
    let viewer = diag.qemu.remote_viewer.ok_or_else(|| {
        format!(
            "remote-viewer (Virt-Viewer) was not detected. Install Virt-Viewer to connect to authenticated SPICE on 127.0.0.1:{spice_port}."
        )
    })?;

    // Write a short-lived Virt-Viewer `.vv` ticket file with `delete-this-file=1` so the per-session
    // SPICE ticket password is never passed on process command-line argv.
    let runtime_dir = state.data_dir.join("runtime");
    std::fs::create_dir_all(&runtime_dir).map_err(|e| e.to_string())?;
    let vv_path = runtime_dir.join(format!("spice-{}-{}.vv", vm_id, Uuid::new_v4()));
    let vv_content = format!(
        "[virt-viewer]\ntype=spice\nhost=127.0.0.1\nport={spice_port}\npassword={spice_password}\ndelete-this-file=1\n"
    );
    std::fs::write(&vv_path, vv_content.as_bytes()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&vv_path, std::fs::Permissions::from_mode(0o600));
    }

    if let Err(e) = std::process::Command::new(&viewer)
        .arg(&vv_path)
        .stdin(std::process::Stdio::null())
        .spawn()
    {
        let _ = std::fs::remove_file(&vv_path);
        return Err(format!("Failed to launch {}: {e}", viewer.display()));
    }
    Ok(format!(
        "Launched authenticated {} -> 127.0.0.1:{spice_port}",
        viewer.display()
    ))
}

#[tauri::command]
pub async fn send_vm_key_combo(
    state: State<'_, AppState>,
    vm_id: String,
    keys: Vec<String>,
) -> Result<(), String> {
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    state
        .runtime
        .send_key_combo(&vm_id, &refs)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn capture_vm_screenshot(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<String, String> {
    let screenshots_dir = state.data_dir.join("screenshots");
    std::fs::create_dir_all(&screenshots_dir).map_err(|e| e.to_string())?;
    let file_path = screenshots_dir.join(format!(
        "{}-{}.png",
        vm_id,
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let out = state
        .runtime
        .capture_screenshot(&vm_id, &file_path)
        .await
        .map_err(|e| e.to_string())?;
    Ok(out.to_string_lossy().into_owned())
}

// ---------------- Snapshots ----------------

#[tauri::command]
pub async fn get_snapshot_capabilities(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<SnapshotCapabilityReport, String> {
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    Ok(validate_snapshot_constraints(&vm))
}

#[tauri::command]
pub async fn list_snapshots(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<Vec<SnapshotRecord>, String> {
    let prefs = state.preferences()?;
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let db_snaps = state
        .store
        .list_snapshots(&vm_id)
        .map_err(|e| e.to_string())?;

    // Reconcile with on-disk QCOW2 snapshot table when VM is stopped and qemu-img is available
    if !state.runtime.is_running(&vm_id).await {
        if let (Ok(qemu_img), Some(primary)) = (state.resolve_qemu_img(&prefs), vm.disks.first()) {
            if let Ok(disk_snaps) =
                list_qcow2_snapshots(&qemu_img, &prefs.vm_storage_dir, &primary.path).await
            {
                let mut merged = Vec::new();
                for ds in disk_snaps {
                    if let Some(existing) = db_snaps.iter().find(|s| s.name == ds.name) {
                        let mut rec = existing.clone();
                        rec.vm_state_bytes = ds.vm_state_size;
                        merged.push(rec);
                    } else {
                        merged.push(SnapshotRecord {
                            id: format!("disk-{}", ds.id),
                            vm_id: vm_id.clone(),
                            name: ds.name,
                            description: "Detected inside QCOW2 disk image".into(),
                            created_at: chrono::DateTime::from_timestamp(ds.date_sec, 0)
                                .unwrap_or_else(Utc::now),
                            is_live: ds.vm_state_size > 0,
                            vm_state_bytes: ds.vm_state_size,
                            parent_name: None,
                        });
                    }
                }
                return Ok(merged);
            }
        }
    }

    Ok(db_snaps)
}

#[tauri::command]
pub async fn create_snapshot(
    state: State<'_, AppState>,
    input: CreateSnapshotInput,
) -> Result<SnapshotRecord, String> {
    validate_safe_identifier(&input.name, 64).map_err(|e| e.to_string())?;
    let prefs = state.preferences()?;
    let vm = state
        .store
        .get_vm(&input.vm_id)
        .map_err(|e| e.to_string())?;
    let cap = validate_snapshot_constraints(&vm);
    let running = state.runtime.is_running(&vm.id).await;

    if running {
        if !cap.live_snapshots_supported {
            return Err(format!(
                "Live snapshots are not supported for this VM configuration: {}",
                cap.notes.join(" ")
            ));
        }
        let resp = state
            .runtime
            .run_live_hmp_snapshot_cmd(&vm.id, &format!("savevm {}", input.name))
            .await
            .map_err(|e| e.to_string())?;
        if !resp.trim().is_empty() {
            return Err(format!("QEMU savevm failed: {}", resp.trim()));
        }
    } else {
        if !cap.offline_snapshots_supported {
            return Err(cap.blocking_reasons.join("\n"));
        }
        let disk_paths: Vec<PathBuf> = vm.disks.iter().map(|d| d.path.clone()).collect();
        let dependents = find_dependent_linked_clones(&state.store, &vm.id, &disk_paths);
        if !dependents.is_empty() {
            return Err(format!(
                "Cannot modify snapshots on '{}' while linked clone(s) [{}] depend on its backing disk.",
                vm.name,
                dependents.join(", ")
            ));
        }
        let qemu_img = state.resolve_qemu_img(&prefs)?;
        let writable_disks: Vec<_> = vm
            .disks
            .iter()
            .filter(|d| !d.read_only && d.format == DiskFormat::Qcow2)
            .collect();
        if writable_disks.is_empty() {
            return Err("VM has no writable QCOW2 disk.".to_string());
        }
        let mut created_paths = Vec::new();
        for disk in writable_disks {
            if let Err(e) =
                create_offline_snapshot(&qemu_img, &prefs.vm_storage_dir, &disk.path, &input.name)
                    .await
            {
                // Roll back snapshot on earlier disks so multi-disk state stays consistent
                for prev_path in created_paths {
                    let _ = delete_offline_snapshot(
                        &qemu_img,
                        &prefs.vm_storage_dir,
                        prev_path,
                        &input.name,
                    )
                    .await;
                }
                return Err(e.to_string());
            }
            created_paths.push(&disk.path);
        }
    }

    let parent_name = state
        .store
        .list_snapshots(&vm.id)
        .ok()
        .and_then(|list| list.first().map(|s| s.name.clone()));

    let record = SnapshotRecord {
        id: Uuid::new_v4().to_string(),
        vm_id: vm.id.clone(),
        name: input.name,
        description: input.description,
        created_at: Utc::now(),
        is_live: running,
        vm_state_bytes: 0,
        parent_name,
    };
    state
        .store
        .insert_snapshot(&record)
        .map_err(|e| e.to_string())?;

    let _ = state.audit.record(
        AuditEventType::SnapshotCreated,
        AuditOutcome::Success,
        Some(vm.id),
        format!("Created snapshot '{}' (live={running})", record.name),
    );
    Ok(record)
}

#[tauri::command]
pub async fn restore_snapshot(
    state: State<'_, AppState>,
    vm_id: String,
    snapshot_name: String,
) -> Result<(), String> {
    validate_safe_identifier(&snapshot_name, 64).map_err(|e| e.to_string())?;
    let prefs = state.preferences()?;
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let cap = validate_snapshot_constraints(&vm);
    let running = state.runtime.is_running(&vm_id).await;

    if running {
        if !cap.live_snapshots_supported {
            return Err("Shut down the VM before restoring an offline QCOW2 snapshot.".into());
        }
        let resp = state
            .runtime
            .run_live_hmp_snapshot_cmd(&vm_id, &format!("loadvm {snapshot_name}"))
            .await
            .map_err(|e| e.to_string())?;
        if !resp.trim().is_empty() {
            return Err(format!("QEMU loadvm failed: {}", resp.trim()));
        }
    } else {
        let disk_paths: Vec<PathBuf> = vm.disks.iter().map(|d| d.path.clone()).collect();
        let dependents = find_dependent_linked_clones(&state.store, &vm.id, &disk_paths);
        if !dependents.is_empty() {
            return Err(format!(
                "Cannot restore snapshot on '{}' while linked clone(s) [{}] depend on its backing disk.",
                vm.name,
                dependents.join(", ")
            ));
        }
        let qemu_img = state.resolve_qemu_img(&prefs)?;
        let writable_disks: Vec<_> = vm
            .disks
            .iter()
            .filter(|d| !d.read_only && d.format == DiskFormat::Qcow2)
            .collect();
        if writable_disks.is_empty() {
            return Err("VM has no writable QCOW2 disk.".to_string());
        }
        // Pre-verify every writable disk contains this snapshot to prevent partial multi-disk split-brain
        for disk in &writable_disks {
            let existing_snaps = list_qcow2_snapshots(&qemu_img, &prefs.vm_storage_dir, &disk.path)
                .await
                .map_err(|e| format!("Failed inspecting snapshots on '{}': {e}", disk.id))?;
            if !existing_snaps.iter().any(|s| s.name == snapshot_name) {
                return Err(format!(
                    "Snapshot '{snapshot_name}' does not exist on disk '{}' (was it attached after this snapshot was taken?). Refusing partial restore to preserve multi-disk consistency.",
                    disk.id
                ));
            }
        }
        for disk in writable_disks {
            apply_offline_snapshot(&qemu_img, &prefs.vm_storage_dir, &disk.path, &snapshot_name)
                .await
                .map_err(|e| format!("Failed restoring snapshot on '{}': {e}", disk.id))?;
        }
    }

    let _ = state.audit.record(
        AuditEventType::SnapshotRestored,
        AuditOutcome::Success,
        Some(vm_id),
        format!("Restored snapshot '{snapshot_name}'"),
    );
    Ok(())
}

#[tauri::command]
pub async fn delete_snapshot(
    state: State<'_, AppState>,
    vm_id: String,
    snapshot_name: String,
) -> Result<(), String> {
    validate_safe_identifier(&snapshot_name, 64).map_err(|e| e.to_string())?;
    let prefs = state.preferences()?;
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let cap = validate_snapshot_constraints(&vm);
    let running = state.runtime.is_running(&vm_id).await;

    if running {
        if !cap.live_snapshots_supported {
            return Err("Shut down the VM before deleting an offline QCOW2 snapshot.".into());
        }
        let resp = state
            .runtime
            .run_live_hmp_snapshot_cmd(&vm_id, &format!("delvm {snapshot_name}"))
            .await
            .map_err(|e| e.to_string())?;
        if !resp.trim().is_empty() {
            return Err(format!("QEMU delvm failed: {}", resp.trim()));
        }
    } else {
        let disk_paths: Vec<PathBuf> = vm.disks.iter().map(|d| d.path.clone()).collect();
        let dependents = find_dependent_linked_clones(&state.store, &vm.id, &disk_paths);
        if !dependents.is_empty() {
            return Err(format!(
                "Cannot delete snapshot on '{}' while linked clone(s) [{}] depend on its backing disk.",
                vm.name,
                dependents.join(", ")
            ));
        }
        let qemu_img = state.resolve_qemu_img(&prefs)?;
        let writable_disks: Vec<_> = vm
            .disks
            .iter()
            .filter(|d| !d.read_only && d.format == DiskFormat::Qcow2)
            .collect();
        if writable_disks.is_empty() {
            return Err("VM has no writable QCOW2 disk.".to_string());
        }
        for (idx, disk) in writable_disks.iter().enumerate() {
            let res = delete_offline_snapshot(
                &qemu_img,
                &prefs.vm_storage_dir,
                &disk.path,
                &snapshot_name,
            )
            .await;
            // Fail if primary disk deletion fails; tolerate missing tag on newly added secondary disks
            if idx == 0 {
                res.map_err(|e| e.to_string())?;
            }
        }
    }

    let _ = state.store.delete_snapshot(&vm_id, &snapshot_name);
    let _ = state.audit.record(
        AuditEventType::SnapshotDeleted,
        AuditOutcome::Success,
        Some(vm_id),
        format!("Deleted snapshot '{snapshot_name}'"),
    );
    Ok(())
}

// ---------------- Networks ----------------

#[tauri::command]
pub async fn list_networks(state: State<'_, AppState>) -> Result<Vec<VirtualNetwork>, String> {
    state.store.list_networks().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn create_network(
    state: State<'_, AppState>,
    input: CreateNetworkInput,
) -> Result<VirtualNetwork, String> {
    let trimmed = input.name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(|c| c.is_control()) {
        return Err("Network name must be 1-64 printable characters.".into());
    }
    let cidr_trimmed = input.cidr.trim();
    if matches!(input.mode, NetworkMode::Nat | NetworkMode::Isolated) {
        let prefix_range = if input.mode == NetworkMode::Isolated && input.dhcp_enabled {
            16..=29
        } else {
            8..=30
        };
        let valid_cidr = cidr_trimmed
            .split_once('/')
            .and_then(|(ip_s, pfx_s)| {
                let _ip: Ipv4Addr = ip_s.parse().ok()?;
                let pfx: u8 = pfx_s.parse().ok()?;
                prefix_range.contains(&pfx).then_some(())
            })
            .is_some();
        if !valid_cidr {
            return Err(format!(
                "Invalid IPv4 CIDR '{cidr_trimmed}'. Expected e.g. '10.66.0.0/24' with prefix /{} to /{}.",
                prefix_range.start(),
                prefix_range.end()
            ));
        }
    }
    let net = VirtualNetwork {
        id: format!("net-{}", &Uuid::new_v4().to_string()[..8]),
        name: trimmed.to_string(),
        mode: input.mode,
        cidr: cidr_trimmed.to_string(),
        dhcp_enabled: input.dhcp_enabled,
        bridge_interface: input.bridge_interface,
        description: input.description.trim().to_string(),
        is_builtin: false,
        created_at: Utc::now(),
    };
    state
        .store
        .insert_network(&net)
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::NetworkChanged,
        AuditOutcome::Success,
        None,
        format!("Created virtual network '{}' ({:?})", net.name, net.mode),
    );
    Ok(net)
}

#[tauri::command]
pub async fn delete_network(state: State<'_, AppState>, network_id: String) -> Result<(), String> {
    // Refuse deleting a network still referenced by any VM adapter or Cyber Lab group
    let attached_vms: Vec<String> = state
        .store
        .list_vms()
        .unwrap_or_default()
        .into_iter()
        .filter(|vm| {
            vm.nics
                .iter()
                .any(|n| n.network_id.as_deref() == Some(network_id.as_str()))
        })
        .map(|vm| vm.name)
        .collect();
    if !attached_vms.is_empty() {
        return Err(format!(
            "Cannot delete virtual network '{network_id}' while still attached to VM(s): {}. Reassign their network adapters first.",
            attached_vms.join(", ")
        ));
    }
    let attached_labs: Vec<String> = state
        .store
        .list_labs()
        .unwrap_or_default()
        .into_iter()
        .filter(|l| l.network_id.as_deref() == Some(network_id.as_str()))
        .map(|l| l.name)
        .collect();
    if !attached_labs.is_empty() {
        return Err(format!(
            "Cannot delete virtual network '{network_id}' while referenced by Cyber Lab(s): {}.",
            attached_labs.join(", ")
        ));
    }

    // Validate & delete from SQLite FIRST so rejected deletes (e.g. built-in networks) never kill a live switch!
    state
        .store
        .delete_network(&network_id)
        .map_err(|e| e.to_string())?;
    state.switches.shutdown_switch(&network_id).await;
    let _ = state.audit.record(
        AuditEventType::NetworkChanged,
        AuditOutcome::Success,
        None,
        format!("Deleted virtual network '{network_id}'"),
    );
    Ok(())
}

#[tauri::command]
pub async fn list_host_adapters() -> Result<Vec<HostNetworkAdapter>, String> {
    Ok(discover_host_tap_adapters())
}

#[tauri::command]
pub async fn get_bridged_guidance() -> Result<BridgedGuidance, String> {
    let adapters = discover_host_tap_adapters();
    Ok(bridged_networking_guidance(&adapters))
}

#[tauri::command]
pub async fn get_switch_metrics(state: State<'_, AppState>) -> Result<Vec<SwitchMetrics>, String> {
    Ok(state.switches.metrics_all().await)
}

// ---------------- Diagnostics, Logs, Preferences ----------------

#[tauri::command]
pub async fn get_host_diagnostics(
    state: State<'_, AppState>,
) -> Result<HostDiagnosticsReport, String> {
    let prefs = state.preferences()?;
    Ok(collect_host_diagnostics(&prefs))
}

#[tauri::command]
pub async fn get_vm_logs(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<Vec<VmLogEntry>, String> {
    Ok(state.runtime.get_logs(&vm_id).await)
}

#[tauri::command]
pub async fn get_audit_log(
    state: State<'_, AppState>,
    limit: Option<usize>,
) -> Result<Vec<AuditEntry>, String> {
    state
        .audit
        .read_recent(limit.unwrap_or(200))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn verify_audit_chain(state: State<'_, AppState>) -> Result<bool, String> {
    state.audit.verify_chain().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_preferences(state: State<'_, AppState>) -> Result<AppPreferences, String> {
    state.preferences()
}

#[tauri::command]
pub async fn save_preferences(
    state: State<'_, AppState>,
    mut prefs: AppPreferences,
) -> Result<AppPreferences, String> {
    if prefs.vm_storage_dir.as_os_str().is_empty() {
        return Err("VM storage directory cannot be empty.".into());
    }
    let clean_dir = validate_managed_storage_dir(&prefs.vm_storage_dir).map_err(|e| {
        let _ = state.audit.record(
            AuditEventType::SecurityViolation,
            AuditOutcome::Denied,
            None,
            format!("Rejected unsafe vm_storage_dir in preferences: {e}"),
        );
        e.to_string()
    })?;

    let temp_dir_canon = std::env::temp_dir().canonicalize().ok();
    let validate_opt_bin =
        |opt: &mut Option<PathBuf>, allowed: &[&str], label: &str| -> Result<(), String> {
            let Some(raw) = opt.as_ref() else {
                return Ok(());
            };
            if raw.to_string_lossy().trim().is_empty() {
                *opt = None;
                return Ok(());
            }
            let canon = validate_named_executable_path(raw, allowed).map_err(|e| {
                let _ = state.audit.record(
                    AuditEventType::SecurityViolation,
                    AuditOutcome::Denied,
                    None,
                    format!("Rejected unsafe {label} binary path: {e}"),
                );
                format!("Invalid {label} binary path: {e}")
            })?;
            // Never allow executing binaries located inside VM storage / guest dropzones or OS temp
            if canon.starts_with(&clean_dir) {
                return Err(format!(
                    "Refusing to configure {label} inside the VM storage directory."
                ));
            }
            if let Some(ref td) = temp_dir_canon {
                if canon.starts_with(td) {
                    return Err(format!(
                        "Refusing to configure {label} inside the OS temporary directory."
                    ));
                }
            }
            *opt = Some(canon);
            Ok(())
        };

    validate_opt_bin(
        &mut prefs.qemu_binary_path,
        &["qemu-system-x86_64.exe", "qemu-system-x86_64"],
        "QEMU",
    )?;
    validate_opt_bin(
        &mut prefs.qemu_img_path,
        &["qemu-img.exe", "qemu-img"],
        "qemu-img",
    )?;
    validate_opt_bin(&mut prefs.swtpm_path, &["swtpm.exe", "swtpm"], "swtpm")?;

    if let Some(ref p) = prefs.firmware_dir {
        if p.to_string_lossy().trim().is_empty() {
            prefs.firmware_dir = None;
        } else {
            let clean_fw = vm_security::canonicalize_for_create(p).map_err(|e| e.to_string())?;
            if !clean_fw.is_dir() {
                return Err(format!(
                    "Configured firmware directory does not exist: {}",
                    clean_fw.display()
                ));
            }
            prefs.firmware_dir = Some(clean_fw);
        }
    }

    std::fs::create_dir_all(&clean_dir).map_err(|e| {
        format!(
            "Cannot create VM storage directory '{}': {e}",
            clean_dir.display()
        )
    })?;
    prefs.vm_storage_dir = clean_dir;

    state
        .store
        .save_preferences(&prefs)
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::PreferencesUpdated,
        AuditOutcome::Success,
        None,
        format!(
            "Updated preferences (storage_dir={})",
            prefs.vm_storage_dir.display()
        ),
    );
    Ok(prefs)
}

// ---------------- v0.2 Power, Storage, Serial, USB, Guest Tools, PCAP, OVA & Labs ----------------

#[derive(Debug, Deserialize)]
pub struct CreateLabInput {
    pub name: String,
    pub description: String,
    pub network_id: Option<String>,
    pub vm_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct FileTransferResult {
    pub filename: String,
    pub dropzone_url: Option<String>,
    pub pushed_via_qga: bool,
    pub guest_path: Option<String>,
}

#[tauri::command]
pub async fn pause_vm(state: State<'_, AppState>, vm_id: String) -> Result<(), String> {
    state
        .runtime
        .pause_vm(&vm_id)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::VmUpdated,
        AuditOutcome::Success,
        Some(vm_id),
        "Paused VM execution in RAM",
    );
    Ok(())
}

#[tauri::command]
pub async fn resume_vm(state: State<'_, AppState>, vm_id: String) -> Result<(), String> {
    state
        .runtime
        .resume_vm(&vm_id)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::VmUpdated,
        AuditOutcome::Success,
        Some(vm_id),
        "Resumed paused VM execution",
    );
    Ok(())
}

#[tauri::command]
pub async fn export_vm_ova(
    state: State<'_, AppState>,
    vm_id: String,
    dest_ova_path: String,
) -> Result<OvaExportResult, String> {
    if state.runtime.is_running(&vm_id).await {
        return Err("Shut down the VM before exporting it to an .ova archive.".into());
    }
    let prefs = state.preferences()?;
    let qemu_img = state.resolve_qemu_img(&prefs)?;
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let primary = vm
        .disks
        .first()
        .ok_or_else(|| "VM has no primary disk.".to_string())?;

    let mut out_path = PathBuf::from(dest_ova_path.trim());
    if out_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| !s.eq_ignore_ascii_case("ova"))
        .unwrap_or(true)
    {
        out_path.set_extension("ova");
    }

    let res = export_vm_to_ova(
        &qemu_img,
        &prefs.vm_storage_dir,
        &vm.name,
        &primary.path,
        vm.vcpus,
        vm.ram_mb,
        vm.os_profile,
        &out_path,
    )
    .await
    .map_err(|e| e.to_string())?;

    let _ = state.audit.record(
        AuditEventType::VmCloned,
        AuditOutcome::Success,
        Some(vm.id),
        format!(
            "Exported VM '{}' to OVA '{}'",
            vm.name,
            res.ova_path.display()
        ),
    );
    Ok(res)
}

#[tauri::command]
pub async fn add_vm_disk(
    state: State<'_, AppState>,
    vm_id: String,
    size_gb: u64,
    bus: DiskBus,
) -> Result<VmWithStatus, String> {
    if state.runtime.is_running(&vm_id).await {
        return Err("Stop the VM before attaching a new virtual hard disk.".into());
    }
    let prefs = state.preferences()?;
    let qemu_img = state.resolve_qemu_img(&prefs)?;
    let mut vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    if vm.disks.len() >= 6 {
        return Err("A VM can have at most 6 virtual disks.".into());
    }

    let next_idx = (1..=16)
        .find(|i| !vm.disks.iter().any(|d| d.id == format!("disk{i}")))
        .ok_or_else(|| "Unable to allocate disk ID.".to_string())?;
    let disk_id = format!("disk{next_idx}");
    let disk_path = prefs
        .vm_storage_dir
        .join(&vm.id)
        .join(format!("{disk_id}.qcow2"));

    let created = create_qcow2_disk(&qemu_img, &prefs.vm_storage_dir, &disk_path, size_gb)
        .await
        .map_err(|e| e.to_string())?;

    vm.disks.push(DiskConfig {
        id: disk_id,
        path: created,
        size_gb,
        format: DiskFormat::Qcow2,
        bus,
        read_only: false,
        discard_unmap: true,
        backing_file: None,
    });
    vm.updated_at = Utc::now();
    state.store.update_vm(&vm).map_err(|e| e.to_string())?;

    let _ = state.audit.record(
        AuditEventType::VmUpdated,
        AuditOutcome::Success,
        Some(vm.id.clone()),
        format!(
            "Attached secondary {size_gb} GiB QCOW2 disk to '{}'",
            vm.name
        ),
    );
    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn remove_vm_disk(
    state: State<'_, AppState>,
    vm_id: String,
    disk_id: String,
    delete_file: bool,
) -> Result<VmWithStatus, String> {
    if state.runtime.is_running(&vm_id).await {
        return Err("Stop the VM before removing a virtual disk.".into());
    }
    let prefs = state.preferences()?;
    let mut vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    if vm.disks.len() <= 1 || vm.disks.first().map(|d| d.id.as_str()) == Some(disk_id.as_str()) {
        return Err("Cannot remove the primary system disk (disk0).".into());
    }

    let pos = vm
        .disks
        .iter()
        .position(|d| d.id == disk_id)
        .ok_or_else(|| format!("Disk '{disk_id}' not found on VM."))?;

    if delete_file {
        let dependents = find_dependent_linked_clones(
            &state.store,
            &vm.id,
            std::slice::from_ref(&vm.disks[pos].path),
        );
        if !dependents.is_empty() {
            return Err(format!(
                "Cannot delete disk '{}' because linked clone(s) [{}] depend on it.",
                disk_id,
                dependents.join(", ")
            ));
        }
    }

    let removed = vm.disks.remove(pos);
    vm.updated_at = Utc::now();
    state.store.update_vm(&vm).map_err(|e| e.to_string())?;

    if delete_file {
        let vm_dir = prefs.vm_storage_dir.join(&vm.id);
        if let Ok(canon) = validate_path_within_root(&vm_dir, &removed.path) {
            if canon.is_file() {
                let _ = std::fs::remove_file(canon);
            }
        }
    }

    let runtime = state.runtime.status_of(&vm).await;
    Ok(VmWithStatus {
        config: vm,
        runtime,
    })
}

#[tauri::command]
pub async fn read_serial_console(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<String, String> {
    Ok(state.runtime.read_serial_console(&vm_id).await)
}

#[tauri::command]
pub async fn send_serial_input(
    state: State<'_, AppState>,
    vm_id: String,
    text: String,
) -> Result<(), String> {
    state
        .runtime
        .send_serial_input(&vm_id, &text)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_host_usb_devices() -> Result<Vec<HostUsbDevice>, String> {
    Ok(discover_host_usb_devices())
}

#[tauri::command]
pub async fn get_usb_guidance() -> Result<UsbPassthroughGuidance, String> {
    Ok(usb_passthrough_guidance())
}

#[tauri::command]
pub async fn list_attached_usb(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<Vec<String>, String> {
    Ok(state.runtime.attached_usb_ids(&vm_id).await)
}

#[tauri::command]
pub async fn attach_usb_live(
    state: State<'_, AppState>,
    vm_id: String,
    vendor_id: String,
    product_id: String,
) -> Result<String, String> {
    let vid = validate_usb_hex_id(&vendor_id).map_err(|e| e.to_string())?;
    let pid = validate_usb_hex_id(&product_id).map_err(|e| e.to_string())?;
    let id = state
        .runtime
        .attach_usb_live(&vm_id, &vid, &pid)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::VmUpdated,
        AuditOutcome::Success,
        Some(vm_id),
        format!("Hot-plugged USB {vid}:{pid} (id={id})"),
    );
    Ok(id)
}

#[tauri::command]
pub async fn detach_usb_live(
    state: State<'_, AppState>,
    vm_id: String,
    device_id: String,
) -> Result<(), String> {
    validate_safe_identifier(&device_id, 64).map_err(|e| e.to_string())?;
    state
        .runtime
        .detach_usb_live(&vm_id, &device_id)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::VmUpdated,
        AuditOutcome::Success,
        Some(vm_id),
        format!("Detached USB device id={device_id}"),
    );
    Ok(())
}

#[tauri::command]
pub async fn refresh_guest_telemetry(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<GuestAgentSnapshot, String> {
    Ok(state.runtime.refresh_guest_agent(&vm_id).await)
}

#[tauri::command]
pub async fn transfer_file_to_vm(
    state: State<'_, AppState>,
    vm_id: String,
    host_file_path: String,
) -> Result<FileTransferResult, String> {
    let prefs = state.preferences()?;
    let vm = state.store.get_vm(&vm_id).map_err(|e| e.to_string())?;
    let src = PathBuf::from(host_file_path.trim());
    let canonical = validate_host_transfer_file(&src).map_err(|e| {
        let _ = state.audit.record(
            AuditEventType::SecurityViolation,
            AuditOutcome::Denied,
            Some(vm.id.clone()),
            format!("Blocked sensitive host file transfer: {e}"),
        );
        e.to_string()
    })?;
    let meta = tokio::fs::metadata(&canonical)
        .await
        .map_err(|e| e.to_string())?;
    if meta.len() > 256 * 1024 * 1024 {
        return Err(
            "File exceeds the 256 MiB direct transfer limit; use a Shared Folder instead.".into(),
        );
    }

    let filename = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("dropped-file")
        .to_string();

    // Always place a copy inside the VM's managed WebDAV dropzone share (validated within root)
    let dropzone_dir = prefs.vm_storage_dir.join(&vm.id).join("dropzone");
    tokio::fs::create_dir_all(&dropzone_dir)
        .await
        .map_err(|e| e.to_string())?;
    let dst = validate_path_within_root(&dropzone_dir, &dropzone_dir.join(&filename))
        .map_err(|e| format!("Invalid dropped filename: {e}"))?;
    if normalize_disk_cmp_path(&canonical) != normalize_disk_cmp_path(&dst) {
        tokio::fs::copy(&canonical, &dst)
            .await
            .map_err(|e| e.to_string())?;
    }

    let encoded_name = percent_encode_url_segment(&filename);
    let share_port = state.runtime.share_port_of(&vm.id).await;
    let dropzone_url = share_port.map(|p| format!("http://10.0.2.2:{p}/dropzone/{encoded_name}"));

    // If QEMU Guest Agent is running inside the guest, also push directly into guest temp/Downloads!
    let mut pushed_via_qga = false;
    let mut guest_path = None;
    if state.runtime.is_running(&vm.id).await && meta.len() <= 32 * 1024 * 1024 {
        let target_in_guest = if vm.os_profile.is_windows() {
            format!("C:\\Users\\Public\\Downloads\\{filename}")
        } else {
            format!("/tmp/{filename}")
        };
        if let Ok(bytes) = tokio::fs::read(&canonical).await {
            if state
                .runtime
                .push_file_via_qga(&vm.id, &target_in_guest, &bytes)
                .await
                .is_ok()
            {
                pushed_via_qga = true;
                guest_path = Some(target_in_guest);
            }
        }
    }

    Ok(FileTransferResult {
        filename,
        dropzone_url,
        pushed_via_qga,
        guest_path,
    })
}

fn percent_encode_url_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Opens Fedora's verified official signed `virtio-win.iso` download URL in the host browser.
#[tauri::command]
pub async fn open_virtio_win_download() -> Result<String, String> {
    let url = "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso";
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new(system32_exe("rundll32.exe"))
            .args(["url.dll,FileProtocolHandler", url])
            .stdin(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {e}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {e}"))?;
    }
    Ok(url.into())
}

#[tauri::command]
pub async fn start_network_pcap(
    state: State<'_, AppState>,
    network_id: String,
) -> Result<PcapCaptureStatus, String> {
    validate_safe_identifier(&network_id, 64).map_err(|e| e.to_string())?;
    let captures_dir = state.data_dir.join("captures");
    std::fs::create_dir_all(&captures_dir).map_err(|e| e.to_string())?;
    let file_path = captures_dir.join(format!(
        "{}-{}.pcap",
        network_id,
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let status = state
        .switches
        .start_pcap_capture(&network_id, &file_path)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::NetworkChanged,
        AuditOutcome::Success,
        None,
        format!(
            "Started live PCAP capture on '{}' -> '{}'",
            network_id,
            file_path.display()
        ),
    );
    Ok(status)
}

#[tauri::command]
pub async fn stop_network_pcap(
    state: State<'_, AppState>,
    network_id: String,
) -> Result<PcapCaptureStatus, String> {
    validate_safe_identifier(&network_id, 64).map_err(|e| e.to_string())?;
    let status = state
        .switches
        .stop_pcap_capture(&network_id)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::NetworkChanged,
        AuditOutcome::Success,
        None,
        format!(
            "Stopped PCAP capture on '{}' ({} packets)",
            network_id, status.packets
        ),
    );
    Ok(status)
}

// ---------------- Cyber Labs Orchestrator ----------------

#[tauri::command]
pub async fn list_labs(state: State<'_, AppState>) -> Result<Vec<LabGroup>, String> {
    state.store.list_labs().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn create_lab(
    state: State<'_, AppState>,
    input: CreateLabInput,
) -> Result<LabGroup, String> {
    let trimmed = input.name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(|c| c.is_control()) {
        return Err("Lab name must be 1-64 printable characters.".into());
    }
    let lab = LabGroup {
        id: format!("lab-{}", &Uuid::new_v4().to_string()[..8]),
        name: trimmed.to_string(),
        description: input.description.trim().to_string(),
        network_id: input.network_id,
        vm_ids: input.vm_ids,
        created_at: Utc::now(),
    };
    state.store.insert_lab(&lab).map_err(|e| e.to_string())?;
    let _ = state.audit.record(
        AuditEventType::VmCreated,
        AuditOutcome::Success,
        None,
        format!(
            "Created Cyber Lab '{}' ({} VMs)",
            lab.name,
            lab.vm_ids.len()
        ),
    );
    Ok(lab)
}

#[tauri::command]
pub async fn update_lab(state: State<'_, AppState>, mut lab: LabGroup) -> Result<LabGroup, String> {
    let trimmed = lab.name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(|c| c.is_control()) {
        return Err("Lab name must be 1-64 printable characters.".into());
    }
    lab.name = trimmed.to_string();
    lab.description = lab.description.trim().to_string();
    state.store.update_lab(&lab).map_err(|e| e.to_string())?;
    Ok(lab)
}

#[tauri::command]
pub async fn delete_lab(state: State<'_, AppState>, lab_id: String) -> Result<(), String> {
    state.store.delete_lab(&lab_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn start_lab(state: State<'_, AppState>, lab_id: String) -> Result<Vec<String>, String> {
    let lab = state.store.get_lab(&lab_id).map_err(|e| e.to_string())?;
    let prefs = state.preferences()?;
    let networks = state.store.list_networks().unwrap_or_default();
    let mut results = Vec::new();
    for vid in &lab.vm_ids {
        if state.runtime.is_running(vid).await {
            results.push(format!("{vid}: already running"));
            continue;
        }
        match state.store.get_vm(vid) {
            Ok(vm) => {
                let writable_paths: Vec<PathBuf> = vm
                    .disks
                    .iter()
                    .filter(|d| !d.read_only)
                    .map(|d| d.path.clone())
                    .collect();
                let dependents =
                    find_dependent_linked_clones(&state.store, &vm.id, &writable_paths);
                if !dependents.is_empty() {
                    results.push(format!(
                        "{}: skipped (backing disk used by linked clone(s): {})",
                        vm.name,
                        dependents.join(", ")
                    ));
                    continue;
                }
                match state.runtime.start_vm(&vm, &prefs, &networks).await {
                    Ok(_) => results.push(format!("{}: started", vm.name)),
                    Err(e) => results.push(format!("{}: failed ({e})", vm.name)),
                }
            }
            Err(e) => results.push(format!("{vid}: missing ({e})")),
        }
    }
    Ok(results)
}

#[tauri::command]
pub async fn stop_lab(state: State<'_, AppState>, lab_id: String) -> Result<Vec<String>, String> {
    let lab = state.store.get_lab(&lab_id).map_err(|e| e.to_string())?;
    let mut results = Vec::new();
    for vid in &lab.vm_ids {
        if state.runtime.is_running(vid).await {
            let label = state
                .store
                .get_vm(vid)
                .map(|v| v.name)
                .unwrap_or_else(|_| vid.clone());
            let _ = state.runtime.force_stop(vid).await;
            results.push(format!("{label}: stopped"));
        }
    }
    Ok(results)
}

#[tauri::command]
pub async fn snapshot_lab(
    state: State<'_, AppState>,
    lab_id: String,
    name: String,
    description: String,
) -> Result<Vec<String>, String> {
    validate_safe_identifier(&name, 64).map_err(|e| e.to_string())?;
    let lab = state.store.get_lab(&lab_id).map_err(|e| e.to_string())?;
    let prefs = state.preferences()?;
    let qemu_img = state.resolve_qemu_img(&prefs)?;
    let mut results = Vec::new();
    for vid in &lab.vm_ids {
        let vm = match state.store.get_vm(vid) {
            Ok(v) => v,
            Err(_) => {
                results.push(format!("{vid}: skipped (VM not found)"));
                continue;
            }
        };
        if state.runtime.is_running(vid).await {
            results.push(format!(
                "{}: skipped (stop VM first for offline QCOW2 snapshot)",
                vm.name
            ));
            continue;
        }
        let disk_paths: Vec<PathBuf> = vm.disks.iter().map(|d| d.path.clone()).collect();
        let dependents = find_dependent_linked_clones(&state.store, &vm.id, &disk_paths);
        if !dependents.is_empty() {
            results.push(format!(
                "{}: skipped (backing disk used by linked clones)",
                vm.name
            ));
            continue;
        }
        let writable_disks: Vec<_> = vm
            .disks
            .iter()
            .filter(|d| !d.read_only && d.format == DiskFormat::Qcow2)
            .collect();
        if writable_disks.is_empty() {
            results.push(format!("{}: skipped (no writable QCOW2 disk)", vm.name));
            continue;
        }
        let mut created = Vec::new();
        let mut snap_err = None;
        for disk in writable_disks {
            if let Err(e) =
                create_offline_snapshot(&qemu_img, &prefs.vm_storage_dir, &disk.path, &name).await
            {
                for prev in created {
                    let _ = delete_offline_snapshot(&qemu_img, &prefs.vm_storage_dir, prev, &name)
                        .await;
                }
                snap_err = Some(e);
                break;
            }
            created.push(&disk.path);
        }
        if let Some(e) = snap_err {
            results.push(format!("{}: failed ({e})", vm.name));
        } else {
            let parent_name = state
                .store
                .list_snapshots(&vm.id)
                .ok()
                .and_then(|l| l.first().map(|s| s.name.clone()));
            let _ = state.store.insert_snapshot(&SnapshotRecord {
                id: Uuid::new_v4().to_string(),
                vm_id: vm.id.clone(),
                name: name.clone(),
                description: description.clone(),
                created_at: Utc::now(),
                is_live: false,
                vm_state_bytes: 0,
                parent_name,
            });
            let _ = state.audit.record(
                AuditEventType::SnapshotCreated,
                AuditOutcome::Success,
                Some(vm.id.clone()),
                format!("Lab '{}' snapshotted '{}' as '{name}'", lab.name, vm.name),
            );
            results.push(format!("{}: snapshotted '{name}'", vm.name));
        }
    }
    Ok(results)
}

#[tauri::command]
pub async fn restore_lab_snapshot(
    state: State<'_, AppState>,
    lab_id: String,
    snapshot_name: String,
) -> Result<Vec<String>, String> {
    validate_safe_identifier(&snapshot_name, 64).map_err(|e| e.to_string())?;
    let lab = state.store.get_lab(&lab_id).map_err(|e| e.to_string())?;
    let prefs = state.preferences()?;
    let qemu_img = state.resolve_qemu_img(&prefs)?;
    let mut results = Vec::new();
    for vid in &lab.vm_ids {
        if state.runtime.is_running(vid).await {
            let _ = state.runtime.force_stop(vid).await;
        }
        if let Ok(vm) = state.store.get_vm(vid) {
            let disk_paths: Vec<PathBuf> = vm.disks.iter().map(|d| d.path.clone()).collect();
            let dependents = find_dependent_linked_clones(&state.store, &vm.id, &disk_paths);
            if !dependents.is_empty() {
                results.push(format!(
                    "{}: skipped (backing disk used by linked clones)",
                    vm.name
                ));
                continue;
            }
            let writable_disks: Vec<_> = vm
                .disks
                .iter()
                .filter(|d| !d.read_only && d.format == DiskFormat::Qcow2)
                .collect();
            if writable_disks.is_empty() {
                continue;
            }
            // Pre-verify snapshot exists on every writable disk before reverting any disk
            let mut missing_disk = None;
            for disk in &writable_disks {
                let has_snap = list_qcow2_snapshots(&qemu_img, &prefs.vm_storage_dir, &disk.path)
                    .await
                    .map(|list| list.iter().any(|s| s.name == snapshot_name))
                    .unwrap_or(false);
                if !has_snap {
                    missing_disk = Some(disk.id.clone());
                    break;
                }
            }
            if let Some(disk_id) = missing_disk {
                results.push(format!(
                    "{}: skipped (snapshot '{snapshot_name}' missing on disk '{disk_id}')",
                    vm.name
                ));
                continue;
            }
            let mut err_msg = None;
            for disk in writable_disks {
                if let Err(e) = apply_offline_snapshot(
                    &qemu_img,
                    &prefs.vm_storage_dir,
                    &disk.path,
                    &snapshot_name,
                )
                .await
                {
                    err_msg = Some(e);
                    break;
                }
            }
            match err_msg {
                None => {
                    let _ = state.audit.record(
                        AuditEventType::SnapshotRestored,
                        AuditOutcome::Success,
                        Some(vm.id.clone()),
                        format!(
                            "Lab '{}' reverted '{}' to '{snapshot_name}'",
                            lab.name, vm.name
                        ),
                    );
                    results.push(format!("{}: reverted to '{snapshot_name}'", vm.name));
                }
                Some(e) => results.push(format!("{}: failed ({e})", vm.name)),
            }
        }
    }
    Ok(results)
}
