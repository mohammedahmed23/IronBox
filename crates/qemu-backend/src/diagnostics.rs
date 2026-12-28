use std::path::Path;

use serde::{Deserialize, Serialize};
use sysinfo::{Disks, System};
use vm_core::{AccelerationPolicy, AppPreferences, BackendKind, HostResourceSnapshot};

use crate::discovery::{discover_qemu_installation, QemuDiscovery};
use crate::error::BackendError;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckSeverity {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub id: String,
    pub title: String,
    pub severity: CheckSeverity,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhpxProbeResult {
    pub platform: String,
    pub dll_loaded: bool,
    pub hypervisor_present: bool,
    pub features_bitmask: Option<u64>,
    pub kvm_device_accessible: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostDiagnosticsReport {
    pub host: HostResourceSnapshot,
    pub whpx_probe: WhpxProbeResult,
    pub qemu: QemuDiscovery,
    pub hardware_acceleration_ready: bool,
    pub recommended_backend: Option<BackendKind>,
    pub checks: Vec<DiagnosticCheck>,
}

/// Probes hardware virtualization availability natively on Windows (via dynamic `WinHvPlatform.dll`
/// `WHvGetCapability` FFI) or Linux (`/dev/kvm` accessibility).
pub fn probe_hardware_virtualization() -> WhpxProbeResult {
    #[cfg(windows)]
    {
        probe_windows_whpx()
    }
    #[cfg(target_os = "linux")]
    {
        probe_linux_kvm()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        WhpxProbeResult {
            platform: std::env::consts::OS.to_string(),
            dll_loaded: false,
            hypervisor_present: false,
            features_bitmask: None,
            kvm_device_accessible: false,
            detail: "Neither Windows WHPX nor Linux KVM is available on this host OS.".into(),
        }
    }
}

#[cfg(windows)]
fn probe_windows_whpx() -> WhpxProbeResult {
    use std::ffi::c_void;

    const WHV_CAPABILITY_CODE_HYPERVISOR_PRESENT: u32 = 0x0000_0000;
    const WHV_CAPABILITY_CODE_FEATURES: u32 = 0x0000_0001;

    type WhvGetCapabilityFn = unsafe extern "system" fn(
        capability_code: u32,
        capability_buffer: *mut c_void,
        capability_buffer_size_in_bytes: u32,
        written_size_in_bytes: *mut u32,
    ) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
        fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: isize) -> i32;
    }

    let dll_name: Vec<u16> = "WinHvPlatform.dll\0".encode_utf16().collect();

    // SAFETY: Dynamically loads Microsoft's documented `WinHvPlatform.dll`, resolves
    // `WHvGetCapability` by exact C symbol name, passes stack-allocated buffers with exact
    // byte sizes, and frees the module handle before returning.
    #[allow(unsafe_code)]
    unsafe {
        let module = LoadLibraryW(dll_name.as_ptr());
        if module == 0 {
            return WhpxProbeResult {
                platform: "windows".into(),
                dll_loaded: false,
                hypervisor_present: false,
                features_bitmask: None,
                kvm_device_accessible: false,
                detail: "WinHvPlatform.dll is not installed. Enable the 'Windows Hypervisor Platform' Windows optional feature.".into(),
            };
        }

        let proc = GetProcAddress(module, c"WHvGetCapability".as_ptr().cast::<u8>());
        if proc.is_null() {
            FreeLibrary(module);
            return WhpxProbeResult {
                platform: "windows".into(),
                dll_loaded: true,
                hypervisor_present: false,
                features_bitmask: None,
                kvm_device_accessible: false,
                detail: "WinHvPlatform.dll loaded, but WHvGetCapability entry point was not found."
                    .into(),
            };
        }

        let whv_get_cap: WhvGetCapabilityFn = std::mem::transmute(proc);
        let mut present: u32 = 0;
        let mut written: u32 = 0;
        let hr_present = whv_get_cap(
            WHV_CAPABILITY_CODE_HYPERVISOR_PRESENT,
            (&mut present as *mut u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
            &mut written,
        );

        let mut features: u64 = 0;
        let mut feat_written: u32 = 0;
        let hr_feat = whv_get_cap(
            WHV_CAPABILITY_CODE_FEATURES,
            (&mut features as *mut u64).cast::<c_void>(),
            std::mem::size_of::<u64>() as u32,
            &mut feat_written,
        );

        FreeLibrary(module);

        let is_present = hr_present == 0 && present != 0;
        let features_opt = (hr_feat == 0).then_some(features);
        let detail = if is_present {
            format!(
                "WHvGetCapability succeeded: Windows Hypervisor Platform is active (features=0x{:x}).",
                features_opt.unwrap_or(0)
            )
        } else {
            format!(
                "WinHvPlatform.dll present, but WHPX hypervisor reported inactive (HRESULT=0x{:08x}, present={present}). Verify VT-x/AMD-V in UEFI BIOS and enable Windows Hypervisor Platform.",
                hr_present as u32
            )
        };

        WhpxProbeResult {
            platform: "windows".into(),
            dll_loaded: true,
            hypervisor_present: is_present,
            features_bitmask: features_opt,
            kvm_device_accessible: false,
            detail,
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_kvm() -> WhpxProbeResult {
    let kvm_path = Path::new("/dev/kvm");
    let exists = kvm_path.exists();
    let accessible = exists
        && std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(kvm_path)
            .is_ok();
    let detail = if accessible {
        "Linux /dev/kvm is present and read/write accessible for hardware acceleration.".into()
    } else if exists {
        "Linux /dev/kvm exists, but current user lacks read/write permissions (add user to 'kvm' group).".into()
    } else {
        "Linux /dev/kvm not found (running without exposed KVM device, e.g. nested container or virtualization disabled in BIOS).".into()
    };

    WhpxProbeResult {
        platform: "linux".into(),
        dll_loaded: false,
        hypervisor_present: accessible,
        features_bitmask: None,
        kvm_device_accessible: accessible,
        detail,
    }
}

fn collect_host_resources(storage_dir: &Path) -> HostResourceSnapshot {
    let mut sys = System::new_all();
    sys.refresh_memory();
    sys.refresh_cpu_all();

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown x86_64 CPU".into());

    let physical_cores = sys.physical_core_count().unwrap_or(1) as u32;
    let logical_cpus = sys.cpus().len().max(1) as u32;
    let total_ram_mb = sys.total_memory() / (1024 * 1024);
    let available_ram_mb = sys.available_memory() / (1024 * 1024);

    let disks = Disks::new_with_refreshed_list();
    let mut best_match_len = 0usize;
    let mut free_gb = 0u64;
    let mut total_gb = 0u64;
    for disk in &disks {
        let mount = disk.mount_point();
        if storage_dir.starts_with(mount) {
            let len = mount.as_os_str().len();
            if len >= best_match_len {
                best_match_len = len;
                free_gb = disk.available_space() / (1024 * 1024 * 1024);
                total_gb = disk.total_space() / (1024 * 1024 * 1024);
            }
        }
    }
    if best_match_len == 0 {
        if let Some(first) = disks.first() {
            free_gb = first.available_space() / (1024 * 1024 * 1024);
            total_gb = first.total_space() / (1024 * 1024 * 1024);
        }
    }

    HostResourceSnapshot {
        os_name: System::name().unwrap_or_else(|| std::env::consts::OS.to_string()),
        os_version: System::os_version().unwrap_or_else(|| "Unknown".into()),
        cpu_brand,
        physical_cores,
        logical_cpus,
        total_ram_mb,
        available_ram_mb,
        storage_dir_free_gb: free_gb,
        storage_dir_total_gb: total_gb,
    }
}

/// Runs full host diagnostics covering CPU virtualization, WHPX/KVM, QEMU, EDK2/OVMF,
/// swtpm, available RAM, and disk free space.
pub fn collect_host_diagnostics(prefs: &AppPreferences) -> HostDiagnosticsReport {
    let host = collect_host_resources(&prefs.vm_storage_dir);
    let whpx_probe = probe_hardware_virtualization();
    let qemu = discover_qemu_installation(prefs);

    let mut checks = Vec::new();

    // 1. Hardware acceleration (WHPX on Windows / KVM on Linux)
    let qemu_has_whpx = qemu.supported_accelerators.iter().any(|a| a == "whpx");
    let qemu_has_kvm = qemu.supported_accelerators.iter().any(|a| a == "kvm");

    let (hw_ready, recommended_backend) = if cfg!(windows) {
        let ready =
            whpx_probe.hypervisor_present && (qemu.qemu_system_x86_64.is_none() || qemu_has_whpx);
        checks.push(DiagnosticCheck {
            id: "whpx".into(),
            title: "Windows Hypervisor Platform (WHPX)".into(),
            severity: if whpx_probe.hypervisor_present {
                CheckSeverity::Pass
            } else {
                CheckSeverity::Fail
            },
            detail: whpx_probe.detail.clone(),
            remediation: if whpx_probe.hypervisor_present {
                None
            } else {
                Some("Run in an elevated PowerShell: `DISM /Online /Enable-Feature /FeatureName:HypervisorPlatform /All`, enable Intel VT-x / AMD-V in UEFI BIOS, and reboot.".into())
            },
        });
        (
            ready && whpx_probe.hypervisor_present,
            ready.then_some(BackendKind::QemuWhpx),
        )
    } else {
        let ready =
            whpx_probe.kvm_device_accessible && (qemu.qemu_system_x86_64.is_none() || qemu_has_kvm);
        checks.push(DiagnosticCheck {
            id: "kvm".into(),
            title: "Linux KVM Hardware Acceleration".into(),
            severity: if whpx_probe.kvm_device_accessible {
                CheckSeverity::Pass
            } else {
                CheckSeverity::Warn
            },
            detail: whpx_probe.detail.clone(),
            remediation: if whpx_probe.kvm_device_accessible {
                None
            } else {
                Some("Ensure virtualization is enabled in BIOS and add your user to the `kvm` group (`sudo usermod -aG kvm $USER`).".into())
            },
        });
        (ready, ready.then_some(BackendKind::QemuKvm))
    };

    // 2. QEMU Installation
    checks.push(match (&qemu.qemu_system_x86_64, &qemu.qemu_img) {
        (Some(bin), Some(_)) => DiagnosticCheck {
            id: "qemu".into(),
            title: "QEMU Virtualization Engine".into(),
            severity: CheckSeverity::Pass,
            detail: format!(
                "{} ({}) — accelerators: [{}]",
                qemu.qemu_version.as_deref().unwrap_or("QEMU detected"),
                bin.display(),
                qemu.supported_accelerators.join(", ")
            ),
            remediation: None,
        },
        _ => DiagnosticCheck {
            id: "qemu".into(),
            title: "QEMU Virtualization Engine".into(),
            severity: CheckSeverity::Fail,
            detail: "qemu-system-x86_64 or qemu-img was not found in standard directories or PATH.".into(),
            remediation: Some("Install official 64-bit QEMU for Windows (`winget install SoftwareFreedomConservancy.QEMU` or https://qemu.weilnetz.de/w64/) and restart IronBox, or set the binary path in Preferences.".into()),
        },
    });

    // 3. UEFI / OVMF Firmware
    checks.push(match (&qemu.firmware.ovmf_code, &qemu.firmware.ovmf_vars) {
        (Some(code), Some(vars)) => DiagnosticCheck {
            id: "uefi_firmware".into(),
            title: "EDK2 / OVMF UEFI Firmware".into(),
            severity: CheckSeverity::Pass,
            detail: format!(
                "Found UEFI code ({}) and persistent NVRAM template ({}). Secure Boot code: {}.",
                code.display(),
                vars.display(),
                if qemu.firmware.ovmf_code_secboot.is_some() {
                    "Available"
                } else {
                    "Not detected"
                }
            ),
            remediation: None,
        },
        (Some(code), None) => DiagnosticCheck {
            id: "uefi_firmware".into(),
            title: "EDK2 / OVMF UEFI Firmware".into(),
            severity: CheckSeverity::Pass,
            detail: format!(
                "Found UEFI code ({}) — Secure Boot code: {}. Note: host QEMU omits edk2-i386-vars.fd, so IronBox boots UEFI using OVMF's in-memory EMU Variable FVB (Linux/Windows ISOs boot normally).",
                code.display(),
                if qemu.firmware.ovmf_code_secboot.is_some() {
                    "Available"
                } else {
                    "Not detected"
                }
            ),
            remediation: Some("Optional: place an OVMF_VARS.fd / OVMF_VARS.ms.fd template in Preferences -> Firmware Directory if you need persistent EFI boot entries across cold boots.".into()),
        },
        (None, _) => DiagnosticCheck {
            id: "uefi_firmware".into(),
            title: "EDK2 / OVMF UEFI Firmware".into(),
            severity: CheckSeverity::Warn,
            detail: "EDK2/OVMF UEFI firmware files (edk2-x86_64-code.fd / OVMF_CODE.fd) were not detected.".into(),
            remediation: Some("Install QEMU with bundled `share/edk2-x86_64-code.fd`, or point Preferences -> Firmware Directory to your EDK2/OVMF folder.".into()),
        },
    });

    // 4. Optional swtpm for Windows 11 vTPM 2.0
    checks.push(DiagnosticCheck {
        id: "swtpm".into(),
        title: "Virtual TPM 2.0 (swtpm — Optional for Windows 11)".into(),
        severity: if qemu.swtpm.is_some() {
            CheckSeverity::Pass
        } else {
            CheckSeverity::Warn
        },
        detail: match &qemu.swtpm {
            Some(p) => format!("swtpm detected at {}. Windows 11 vTPM 2.0 is available.", p.display()),
            None => "swtpm was not found. Linux VMs and Windows 10 do not need swtpm; unmodified Windows 11 installs require swtpm (or MSYS2 swtpm) for vTPM 2.0.".into(),
        },
        remediation: if qemu.swtpm.is_some() {
            None
        } else {
            Some("See BUILDING.md / TROUBLESHOOTING.md for installing swtpm on Windows via MSYS2 or disabling TPM for non-Win11 lab VMs.".into())
        },
    });

    // 5. Available RAM
    checks.push(DiagnosticCheck {
        id: "ram".into(),
        title: "Host Memory Headroom".into(),
        severity: if host.available_ram_mb >= 4096 {
            CheckSeverity::Pass
        } else if host.available_ram_mb >= 2048 {
            CheckSeverity::Warn
        } else {
            CheckSeverity::Fail
        },
        detail: format!(
            "{} MiB available of {} MiB total host RAM ({} logical CPUs on {}).",
            host.available_ram_mb, host.total_ram_mb, host.logical_cpus, host.cpu_brand
        ),
        remediation: if host.available_ram_mb < 4096 {
            Some("Close memory-heavy host applications before launching 4+ GiB desktop VMs.".into())
        } else {
            None
        },
    });

    // 6. Storage Free Space
    checks.push(DiagnosticCheck {
        id: "disk_space".into(),
        title: "VM Storage Free Space".into(),
        severity: if host.storage_dir_free_gb >= 40 {
            CheckSeverity::Pass
        } else if host.storage_dir_free_gb >= 15 {
            CheckSeverity::Warn
        } else {
            CheckSeverity::Fail
        },
        detail: format!(
            "{} GiB free of {} GiB on target storage volume ({}).",
            host.storage_dir_free_gb,
            host.storage_dir_total_gb,
            prefs.vm_storage_dir.display()
        ),
        remediation: if host.storage_dir_free_gb < 40 {
            Some("Free disk space or change the default VM Storage Directory in Preferences to a drive with >= 50 GiB free.".into())
        } else {
            None
        },
    });

    HostDiagnosticsReport {
        host,
        whpx_probe,
        qemu,
        hardware_acceleration_ready: hw_ready,
        recommended_backend,
        checks,
    }
}

/// Enforces the strict no-silent-TCG-fallback rule:
/// - If `HardwareRequired` (the default) and WHPX/KVM is unavailable, returns a clear `AccelerationUnavailable` error.
/// - Only selects `BackendKind::QemuTcg` when the user explicitly opted into `AllowSoftwareFallback`.
pub fn resolve_accelerator(
    policy: AccelerationPolicy,
    diag: &HostDiagnosticsReport,
) -> Result<BackendKind, BackendError> {
    if let Some(hw) = diag.recommended_backend {
        if diag.hardware_acceleration_ready {
            return Ok(hw);
        }
    }

    match policy {
        AccelerationPolicy::HardwareRequired => Err(BackendError::AccelerationUnavailable {
            reason: diag.whpx_probe.detail.clone(),
            remediation: if cfg!(windows) {
                "Enable Windows Hypervisor Platform (`DISM /Online /Enable-Feature /FeatureName:HypervisorPlatform /All`), enable Intel VT-x/AMD-V in BIOS, and install QEMU with WHPX support. IronBox refuses to silently fall back to slow software emulation unless you explicitly opt in under VM Settings.".into()
            } else {
                "Ensure /dev/kvm is accessible to your user, or explicitly enable software fallback (TCG) in VM Settings for testing.".into()
            },
        }),
        AccelerationPolicy::AllowSoftwareFallback => Ok(BackendKind::QemuTcg),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Windows11ReadinessReport {
    pub ready_for_unmodified_iso: bool,
    pub checks: Vec<DiagnosticCheck>,
}

/// Evaluates all hardware, firmware, and host dependencies required by unmodified Windows 11 ISOs.
pub fn check_windows11_readiness(
    vm: &vm_core::VmConfig,
    diag: &HostDiagnosticsReport,
) -> Windows11ReadinessReport {
    let mut checks = Vec::new();
    let disk_gb = vm.disks.first().map(|d| d.size_gb).unwrap_or(0);

    checks.push(DiagnosticCheck {
        id: "win11_cpu_ram".into(),
        title: "Minimum Compute (2+ vCPU, 4+ GiB RAM)".into(),
        severity: if vm.vcpus >= 2 && vm.ram_mb >= 4096 {
            CheckSeverity::Pass
        } else {
            CheckSeverity::Fail
        },
        detail: format!("Configured {} vCPU, {} MiB RAM.", vm.vcpus, vm.ram_mb),
        remediation: (vm.vcpus < 2 || vm.ram_mb < 4096)
            .then(|| "Allocate at least 2 vCPUs and 4096 MiB RAM in VM Settings.".into()),
    });

    checks.push(DiagnosticCheck {
        id: "win11_disk".into(),
        title: "Minimum Disk Capacity (64+ GiB)".into(),
        severity: if disk_gb >= 64 {
            CheckSeverity::Pass
        } else {
            CheckSeverity::Fail
        },
        detail: format!("Primary disk capacity is {disk_gb} GiB."),
        remediation: (disk_gb < 64).then(|| "Grow primary QCOW2 disk to at least 64 GiB.".into()),
    });

    let uefi_ok = matches!(
        vm.firmware,
        vm_core::FirmwareMode::Uefi | vm_core::FirmwareMode::UefiSecureBoot
    );
    let secboot_fw = diag.qemu.firmware.ovmf_code_secboot.is_some();
    checks.push(DiagnosticCheck {
        id: "win11_uefi".into(),
        title: "UEFI & Secure Boot Firmware".into(),
        severity: if uefi_ok && secboot_fw {
            CheckSeverity::Pass
        } else if uefi_ok {
            CheckSeverity::Warn
        } else {
            CheckSeverity::Fail
        },
        detail: if uefi_ok && secboot_fw {
            "UEFI + Secure Boot EDK2 firmware detected.".into()
        } else if uefi_ok {
            "UEFI enabled, but dedicated OVMF_CODE.secboot.fd was not detected (using standard OVMF).".into()
        } else {
            "VM is configured for Legacy BIOS; Windows 11 requires UEFI.".into()
        },
        remediation: (!uefi_ok || !secboot_fw).then(|| {
            "Select UEFI + Secure Boot in VM Settings and ensure OVMF_CODE.secboot.fd is present in Preferences -> Firmware Directory.".into()
        }),
    });

    let tpm_ok = vm.tpm.enabled && diag.qemu.swtpm.is_some();
    checks.push(DiagnosticCheck {
        id: "win11_tpm".into(),
        title: "Virtual TPM 2.0 (swtpm)".into(),
        severity: if tpm_ok {
            CheckSeverity::Pass
        } else {
            CheckSeverity::Fail
        },
        detail: if tpm_ok {
            "vTPM 2.0 enabled and host swtpm binary is ready.".into()
        } else if !vm.tpm.enabled {
            "vTPM 2.0 is disabled in VM Settings.".into()
        } else {
            "vTPM 2.0 is enabled, but host swtpm binary was not detected.".into()
        },
        remediation: (!tpm_ok).then(|| {
            "Install swtpm (e.g., via MSYS2 on Windows) and configure Preferences -> swtpm Path, or disable TPM only for custom/lab images.".into()
        }),
    });

    let ready = checks.iter().all(|c| c.severity != CheckSeverity::Fail);
    Windows11ReadinessReport {
        ready_for_unmodified_iso: ready,
        checks,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn refuses_silent_tcg_fallback_when_hardware_required() {
        let prefs = AppPreferences::default();
        let mut diag = collect_host_diagnostics(&prefs);
        diag.hardware_acceleration_ready = false;
        diag.recommended_backend = None;

        let err = resolve_accelerator(AccelerationPolicy::HardwareRequired, &diag).unwrap_err();
        assert!(matches!(err, BackendError::AccelerationUnavailable { .. }));

        let explicit =
            resolve_accelerator(AccelerationPolicy::AllowSoftwareFallback, &diag).unwrap();
        assert_eq!(explicit, BackendKind::QemuTcg);
    }
}
