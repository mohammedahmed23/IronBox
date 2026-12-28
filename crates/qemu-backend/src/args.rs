use std::path::{Path, PathBuf};

use vm_core::{BackendKind, BootDevice, DiskBus, DiskFormat, FirmwareMode, VmConfig};
use vm_display::build_qemu_display_args;
use vm_network::{build_qemu_nic_args, ResolvedNicEndpoints};
use vm_security::{
    escape_qemu_opt_value, validate_iso_path, validate_path_within_root, validate_usb_hex_id,
    SafeCommandSpec,
};

use crate::discovery::QemuDiscovery;
use crate::error::BackendError;

/// Cross-platform swtpm control endpoint: Unix domain socket on Linux, loopback TCP on Windows.
#[derive(Debug, Clone)]
pub enum SwtpmEndpoint {
    UnixSocket(PathBuf),
    TcpLoopback { port: u16 },
}

#[derive(Debug, Clone, Default)]
pub struct AuxRuntimePorts {
    pub qga_port: Option<u16>,
    pub serial_port: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct QemuLaunchPlan {
    pub command: SafeCommandSpec,
    pub accelerator: BackendKind,
    pub qmp_port: u16,
    pub vnc_port: Option<u16>,
    pub spice_port: Option<u16>,
    pub warnings: Vec<String>,
}

/// Ensures a per-VM writable UEFI NVRAM (`efivars.qcow2` or legacy `efivars.fd`) exists
/// without ever mutating the host EDK2/OVMF template file. Returns `(path, qemu_format)`.
fn prepare_vm_nvram(
    storage_root: &Path,
    nvram_target: &Path,
    vars_template: &Path,
    qemu_img: Option<&Path>,
) -> Result<(PathBuf, &'static str), BackendError> {
    let canonical_target = validate_path_within_root(storage_root, nvram_target)?;
    let wants_qcow2 = canonical_target
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("qcow2"))
        .unwrap_or(false);

    if canonical_target.exists() {
        let fmt = if wants_qcow2 { "qcow2" } else { "raw" };
        return Ok((canonical_target, fmt));
    }

    if let Some(parent) = canonical_target.parent() {
        std::fs::create_dir_all(parent)?;
    }

    if wants_qcow2 {
        if let Some(img_bin) = qemu_img {
            let mut img_cmd = std::process::Command::new(img_bin);
            img_cmd
                .args([
                    "convert",
                    "-f",
                    "raw",
                    "-O",
                    "qcow2",
                    &vars_template.to_string_lossy(),
                    &canonical_target.to_string_lossy(),
                ])
                .stdin(std::process::Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                img_cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let status = img_cmd.output();
            if let Ok(out) = status {
                if out.status.success() {
                    return Ok((canonical_target, "qcow2"));
                }
            }
        }
        // Safe fallback to raw copy alongside target if qemu-img is unavailable (e.g. unit tests)
        let raw_fallback = canonical_target.with_extension("fd");
        if !raw_fallback.exists() {
            std::fs::copy(vars_template, &raw_fallback)?;
        }
        return Ok((raw_fallback, "raw"));
    }

    std::fs::copy(vars_template, &canonical_target)?;
    Ok((canonical_target, "raw"))
}

/// Builds a validated, shell-free QEMU command line for launching `vm`.
#[allow(clippy::too_many_arguments)]
pub fn build_qemu_command(
    vm: &VmConfig,
    discovery: &QemuDiscovery,
    storage_root: &Path,
    accelerator: BackendKind,
    qmp_port: u16,
    vnc_port: Option<u16>,
    spice_port: Option<u16>,
    nic_endpoints: &ResolvedNicEndpoints,
    swtpm_endpoint: Option<&SwtpmEndpoint>,
) -> Result<QemuLaunchPlan, BackendError> {
    build_qemu_command_with_aux(
        vm,
        discovery,
        storage_root,
        accelerator,
        qmp_port,
        vnc_port,
        spice_port,
        nic_endpoints,
        swtpm_endpoint,
        &AuxRuntimePorts::default(),
    )
}

/// Builds a validated, shell-free QEMU command line including optional QGA, Serial Console, and USB host devices.
#[allow(clippy::too_many_arguments)]
pub fn build_qemu_command_with_aux(
    vm: &VmConfig,
    discovery: &QemuDiscovery,
    storage_root: &Path,
    accelerator: BackendKind,
    qmp_port: u16,
    vnc_port: Option<u16>,
    spice_port: Option<u16>,
    nic_endpoints: &ResolvedNicEndpoints,
    swtpm_endpoint: Option<&SwtpmEndpoint>,
    aux: &AuxRuntimePorts,
) -> Result<QemuLaunchPlan, BackendError> {
    let qemu_bin = discovery.qemu_system_x86_64.as_ref().ok_or_else(|| {
        BackendError::QemuNotFound(
            "qemu-system-x86_64 not found. Install QEMU or set its path in Preferences.".into(),
        )
    })?;

    let mut cmd = SafeCommandSpec::new(qemu_bin)?;
    let mut warnings = Vec::new();

    cmd.flag_value(
        "-name",
        format!(
            "guest={},process=ironbox-{}",
            escape_qemu_opt_value(&vm.name)?,
            vm.id
        ),
    )?;
    cmd.flag_value("-machine", format!("{},usb=on", vm.machine_type))?;

    // Accelerator & CPU model
    match accelerator {
        BackendKind::QemuWhpx => {
            // Enable WHPX in-kernel APIC (`kernel-irqchip=on`) so timer interrupts and multi-vCPU
            // IPIs stay inside the Windows hypervisor without exiting to QEMU's userspace BQL.
            cmd.flag_value("-accel", "whpx,kernel-irqchip=on")?;
            // Disable nested VMX exposure on hybrid Intel CPUs to avoid WHPX feature mismatch crashes.
            cmd.flag_value("-cpu", "max,vmx=off")?;
        }
        BackendKind::QemuKvm => {
            cmd.flag_value("-accel", "kvm")?;
            cmd.flag_value("-cpu", "host")?;
        }
        BackendKind::QemuTcg => {
            cmd.flag_value("-accel", "tcg,thread=multi")?;
            cmd.flag_value("-cpu", "max")?;
            warnings.push(
                "Running under slow software emulation (TCG) by explicit user opt-in.".into(),
            );
        }
    }

    cmd.flag_value(
        "-smp",
        format!("cpus={},sockets=1,cores={},threads=1", vm.vcpus, vm.vcpus),
    )?;
    cmd.flag_value("-m", format!("{}M", vm.ram_mb))?;

    // Clock configuration (Windows expects localtime; Linux expects UTC)
    cmd.flag_value(
        "-rtc",
        if vm.rtc_localtime {
            "base=localtime,clock=host"
        } else {
            "base=utc,clock=host"
        },
    )?;

    // Firmware (UEFI / Secure Boot / Legacy BIOS)
    match vm.firmware {
        FirmwareMode::Uefi => {
            let code = discovery.firmware.ovmf_code.as_ref().ok_or_else(|| {
                BackendError::FirmwareMissing(
                    "UEFI firmware (edk2-x86_64-code.fd / OVMF_CODE.fd) not found. Configure Firmware Directory in Preferences or switch VM firmware to BIOS.".into(),
                )
            })?;
            cmd.flag_value(
                "-drive",
                format!(
                    "if=pflash,format=raw,unit=0,readonly=on,file={}",
                    escape_qemu_opt_value(&code.to_string_lossy())?
                ),
            )?;
            if let Some(vars_tpl) = discovery.firmware.ovmf_vars.as_ref() {
                let nvram_target = vm
                    .nvram_path
                    .clone()
                    .unwrap_or_else(|| storage_root.join(&vm.id).join("efivars.qcow2"));
                let (nvram_file, nvram_fmt) = prepare_vm_nvram(
                    storage_root,
                    &nvram_target,
                    vars_tpl,
                    discovery.qemu_img.as_deref(),
                )?;
                cmd.flag_value(
                    "-drive",
                    format!(
                        "if=pflash,format={nvram_fmt},unit=1,file={}",
                        escape_qemu_opt_value(&nvram_file.to_string_lossy())?
                    ),
                )?;
            } else {
                // Official Windows QEMU 11.x installers ship edk2-x86_64-code.fd without edk2-i386-vars.fd.
                // OVMF automatically enables its in-memory EMU Variable FVB when only unit=0 code pflash is attached.
                warnings.push(
                    "Host QEMU installation does not include edk2-i386-vars.fd / OVMF_VARS.fd; booting UEFI with OVMF in-memory emulated NVRAM (standard OS ISOs boot normally; add OVMF_VARS.fd in Preferences for persistent EFI variables)."
                        .into(),
                );
            }
        }
        FirmwareMode::UefiSecureBoot => {
            let code = discovery
                .firmware
                .ovmf_code_secboot
                .as_ref()
                .or(discovery.firmware.ovmf_code.as_ref())
                .ok_or_else(|| {
                    BackendError::FirmwareMissing(
                        "UEFI Secure Boot firmware (edk2-x86_64-secure-code.fd / OVMF_CODE.secboot.fd) not found.".into(),
                    )
                })?;
            if discovery.firmware.ovmf_code_secboot.is_none() {
                warnings.push(
                    "Dedicated Secure Boot OVMF image was not found; using standard OVMF_CODE.fd. Windows 11 Secure Boot enforcement may require OVMF_CODE.secboot.fd.".into(),
                );
            }
            cmd.flag_value(
                "-drive",
                format!(
                    "if=pflash,format=raw,unit=0,readonly=on,file={}",
                    escape_qemu_opt_value(&code.to_string_lossy())?
                ),
            )?;
            let vars_tpl = discovery
                .firmware
                .ovmf_vars_secboot
                .as_ref()
                .or(discovery.firmware.ovmf_vars.as_ref());
            if let Some(tpl) = vars_tpl {
                let nvram_target = vm
                    .nvram_path
                    .clone()
                    .unwrap_or_else(|| storage_root.join(&vm.id).join("efivars.qcow2"));
                let (nvram_file, nvram_fmt) = prepare_vm_nvram(
                    storage_root,
                    &nvram_target,
                    tpl,
                    discovery.qemu_img.as_deref(),
                )?;
                cmd.flag_value(
                    "-drive",
                    format!(
                        "if=pflash,format={nvram_fmt},unit=1,file={}",
                        escape_qemu_opt_value(&nvram_file.to_string_lossy())?
                    ),
                )?;
            } else {
                warnings.push(
                    "Host QEMU installation omits OVMF_VARS.fd; booting UEFI with OVMF in-memory EMU Variable FVB. For persistent Windows 11 Secure Boot keys, supply an enrolled OVMF_VARS.ms.fd in Preferences."
                        .into(),
                );
            }
        }
        FirmwareMode::Bios => {}
    }

    // Virtual TPM 2.0 via swtpm socket when enabled (Unix socket on Linux, loopback TCP on Windows)
    if vm.tpm.enabled {
        let Some(ep) = swtpm_endpoint else {
            return Err(BackendError::SwtpmMissing(
                "Virtual TPM 2.0 is enabled on this VM, but swtpm is not installed or running. Install swtpm (e.g., via MSYS2 on Windows) or disable TPM in VM Settings.".into(),
            ));
        };
        let chardev_arg = match ep {
            SwtpmEndpoint::UnixSocket(sock) => format!(
                "socket,id=chrtpm,path={}",
                escape_qemu_opt_value(&sock.to_string_lossy())?
            ),
            SwtpmEndpoint::TcpLoopback { port } => {
                format!("socket,id=chrtpm,host=127.0.0.1,port={port}")
            }
        };
        cmd.flag_value("-chardev", chardev_arg)?;
        cmd.flag_value("-tpmdev", "emulator,id=tpm0,chardev=chrtpm")?;
        cmd.flag_value("-device", "tpm-crb,tpmdev=tpm0")?;
    }

    // Determine boot indices (1-based) so UEFI and BIOS both respect configured boot_order
    let boot_index_for = |dev: BootDevice| -> Option<usize> {
        vm.boot_order.iter().position(|&b| b == dev).map(|i| i + 1)
    };
    let disk_boot_idx = boot_index_for(BootDevice::Disk);
    let cdrom_boot_idx = boot_index_for(BootDevice::Cdrom);

    let uses_ahci_disk = |bus: DiskBus| -> bool {
        bus == DiskBus::Sata || (bus == DiskBus::Ide && vm.machine_type == "q35")
    };
    let has_sata_disks = vm.disks.iter().any(|d| uses_ahci_disk(d.bus));
    if has_sata_disks {
        cmd.flag_value("-device", "ahci,id=ahci0")?;
    }
    // Dedicated AHCI controller for optical drives so up to 6 SATA disks on ahci0.0..5
    // can never collide with primary/secondary CD-ROM slots.
    cmd.flag_value("-device", "ahci,id=ahci_cd")?;
    if vm.disks.iter().any(|d| d.bus == DiskBus::VirtioScsi) {
        cmd.flag_value("-device", "virtio-scsi-pci,id=scsi0")?;
    }

    // Storage disks
    let mut sata_slot: usize = 0;
    for (idx, disk) in vm.disks.iter().enumerate() {
        let canonical_disk = validate_path_within_root(storage_root, &disk.path)?;
        let fmt = match disk.format {
            DiskFormat::Qcow2 => "qcow2",
            DiskFormat::Raw => "raw",
        };
        let drive_id = format!("drive_{}", disk.id);
        let discard_opt = if disk.discard_unmap {
            ",discard=unmap"
        } else {
            ""
        };
        let ro_opt = if disk.read_only { ",readonly=on" } else { "" };
        cmd.flag_value(
            "-drive",
            format!(
                "id={drive_id},if=none,format={fmt},cache=writeback{discard_opt}{ro_opt},file={}",
                escape_qemu_opt_value(&canonical_disk.to_string_lossy())?
            ),
        )?;

        let boot_suffix = if idx == 0 {
            disk_boot_idx
                .map(|b| format!(",bootindex={b}"))
                .unwrap_or_default()
        } else {
            String::new()
        };

        let dev_arg = match disk.bus {
            DiskBus::VirtioBlk => format!("virtio-blk-pci,drive={drive_id}{boot_suffix}"),
            DiskBus::VirtioScsi => format!("scsi-hd,bus=scsi0.0,drive={drive_id}{boot_suffix}"),
            DiskBus::Sata => {
                let slot = sata_slot;
                sata_slot += 1;
                format!("ide-hd,bus=ahci0.{slot},drive={drive_id}{boot_suffix}")
            }
            DiskBus::Ide => {
                if vm.machine_type == "q35" {
                    let slot = sata_slot;
                    sata_slot += 1;
                    format!("ide-hd,bus=ahci0.{slot},drive={drive_id}{boot_suffix}")
                } else {
                    format!("ide-hd,drive={drive_id}{boot_suffix}")
                }
            }
        };
        cmd.flag_value("-device", dev_arg)?;
    }

    // Primary optical drive (always present on dedicated ahci_cd.0 so hot ISO attach/eject works via QMP)
    let cd_boot_suffix = cdrom_boot_idx
        .map(|b| format!(",bootindex={b}"))
        .unwrap_or_default();
    if let Some(ref iso) = vm.iso_path {
        let canonical_iso = validate_iso_path(iso)?;
        cmd.flag_value(
            "-drive",
            format!(
                "id=cdrom0,if=none,media=cdrom,readonly=on,file={}",
                escape_qemu_opt_value(&canonical_iso.to_string_lossy())?
            ),
        )?;
    } else {
        cmd.flag_value("-drive", "id=cdrom0,if=none,media=cdrom,readonly=on")?;
    }
    cmd.flag_value(
        "-device",
        format!("ide-cd,id=cdrom0_dev,bus=ahci_cd.0,drive=cdrom0{cd_boot_suffix}"),
    )?;

    // Optional secondary ISO (e.g., Fedora virtio-win driver ISO for Windows installs)
    if let Some(ref iso2) = vm.secondary_iso_path {
        let canonical_iso2 = validate_iso_path(iso2)?;
        cmd.flag_value(
            "-drive",
            format!(
                "id=cdrom1,if=none,media=cdrom,readonly=on,file={}",
                escape_qemu_opt_value(&canonical_iso2.to_string_lossy())?
            ),
        )?;
        cmd.flag_value("-device", "ide-cd,id=cdrom1_dev,bus=ahci_cd.1,drive=cdrom1")?;
    }

    // Boot menu enabled for interactive UEFI/BIOS boot selection
    cmd.flag_value("-boot", "menu=on,strict=off")?;

    // Display, USB tablet pointer, VirGL KVM 3D (when eligible), and qemu-vdagent clipboard channel
    let display_args = build_qemu_display_args(
        &vm.display,
        vm.guest_agent_enabled,
        vnc_port,
        spice_port,
        discovery.qemu_vdagent_supported,
        discovery.virgl_3d_supported,
        accelerator == BackendKind::QemuKvm,
    )?;
    for arg in display_args {
        cmd.arg(arg)?;
    }

    // Virtual NICs
    let nic_args = build_qemu_nic_args(&vm.nics, nic_endpoints)?;
    for arg in nic_args {
        cmd.arg(arg)?;
    }

    // Virtual audio (QEMU 8+ requires an explicit `-audiodev` backend for `hda-duplex`)
    if vm.audio_enabled {
        #[cfg(windows)]
        let audiodev = "dsound,id=snd0";
        #[cfg(not(windows))]
        let audiodev = "none,id=snd0";

        cmd.flag_value("-audiodev", audiodev)?;
        cmd.flag_value("-device", "intel-hda")?;
        cmd.flag_value("-device", "hda-duplex,audiodev=snd0")?;
    }

    // Hardware RNG via QEMU's cross-platform host CSPRNG backend (BCryptGenRandom on Windows)
    cmd.flag_value("-object", "rng-builtin,id=rng0")?;
    cmd.flag_value("-device", "virtio-rng-pci,rng=rng0")?;

    // QEMU Guest Agent (QGA) channel over virtio-serial, strictly bound to 127.0.0.1
    if vm.guest_agent_enabled {
        if let Some(qga_port) = aux.qga_port {
            cmd.flag_value(
                "-chardev",
                format!("socket,id=qga0,host=127.0.0.1,port={qga_port},server=on,wait=off"),
            )?;
            cmd.flag_value(
                "-device",
                "virtserialport,bus=vser0.0,chardev=qga0,name=org.qemu.guest_agent.0",
            )?;
        }
    }

    // Virtual Serial Console (ttyS0) bound strictly to 127.0.0.1 for server/kernel debugging
    if vm.serial_console_enabled {
        if let Some(serial_port) = aux.serial_port {
            cmd.flag_value(
                "-chardev",
                format!("socket,id=serial0,host=127.0.0.1,port={serial_port},server=on,wait=off"),
            )?;
            cmd.flag_value("-serial", "chardev:serial0")?;
        }
    }

    // Configured USB Passthrough devices attached to XHCI bus (`xhci.0`)
    for (idx, usb) in vm.usb_devices.iter().enumerate() {
        let vid = validate_usb_hex_id(&usb.vendor_id)?;
        let pid = validate_usb_hex_id(&usb.product_id)?;
        cmd.flag_value(
            "-device",
            format!("usb-host,bus=xhci.0,vendorid=0x{vid},productid=0x{pid},id=usbpass_{idx}"),
        )?;
    }

    // QMP control channel strictly bound to loopback 127.0.0.1
    cmd.flag_value(
        "-qmp",
        format!("tcp:127.0.0.1:{qmp_port},server=on,wait=off"),
    )?;

    // Disable default legacy devices (parallel, floppy) to reduce guest attack surface
    cmd.arg("-nodefaults")?;

    Ok(QemuLaunchPlan {
        command: cmd,
        accelerator,
        qmp_port,
        vnc_port,
        spice_port,
        warnings,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tempfile::tempdir;
    use vm_core::profiles::{build_vm_from_profile, CreateVmRequest};
    use vm_core::OsGuestProfileId;

    use crate::discovery::FirmwarePaths;

    #[test]
    fn builds_complete_whpx_uefi_qemu_command_line() {
        let dir = tempdir().unwrap();
        let fake_qemu = dir.path().join("qemu-system-x86_64.exe");
        let fake_code = dir.path().join("edk2-x86_64-code.fd");
        let fake_vars = dir.path().join("edk2-i386-vars.fd");
        let fake_iso = dir.path().join("kali-linux.iso");
        std::fs::write(&fake_qemu, b"bin").unwrap();
        std::fs::write(&fake_code, b"code").unwrap();
        std::fs::write(&fake_vars, b"vars").unwrap();
        std::fs::write(&fake_iso, b"iso").unwrap();

        let vm = build_vm_from_profile(
            CreateVmRequest {
                name: "Kali Lab".into(),
                description: None,
                os_profile: OsGuestProfileId::KaliLinux,
                vcpus: Some(4),
                ram_mb: Some(4096),
                disk_size_gb: Some(40),
                firmware: Some(FirmwareMode::Uefi),
                enable_tpm: Some(false),
                iso_path: Some(fake_iso),
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );

        let discovery = QemuDiscovery {
            qemu_system_x86_64: Some(fake_qemu),
            qemu_img: None,
            swtpm: None,
            remote_viewer: None,
            qemu_version: Some("QEMU 9.2.0".into()),
            supported_accelerators: vec!["whpx".into(), "tcg".into()],
            qemu_vdagent_supported: true,
            spice_supported: false,
            virgl_3d_supported: false,
            firmware: FirmwarePaths {
                ovmf_code: Some(fake_code),
                ovmf_vars: Some(fake_vars),
                ovmf_code_secboot: None,
                ovmf_vars_secboot: None,
                searched_dirs: vec![],
            },
        };

        let plan = build_qemu_command(
            &vm,
            &discovery,
            dir.path(),
            BackendKind::QemuWhpx,
            14500,
            Some(5912),
            None,
            &ResolvedNicEndpoints {
                isolated_switch_ports: HashMap::new(),
            },
            None,
        )
        .unwrap();

        let args = plan.command.args();
        assert!(args.iter().any(|a| a == "whpx,kernel-irqchip=on"));
        assert!(args.iter().any(|a| a == "max,vmx=off"));
        assert!(args.iter().any(|a| a == "127.0.0.1:12,password=on"));
        assert!(args
            .iter()
            .any(|a| a == "tcp:127.0.0.1:14500,server=on,wait=off"));
        assert!(args
            .iter()
            .any(|a| a.contains("virtio-vga,xres=1920,yres=1080,edid=on")));
        assert!(args.iter().any(|a| a.contains("rng-builtin,id=rng0")));
        // Per-VM NVRAM fallback (.fd when qemu_img is None) must exist without modifying host template
        assert!(vm.nvram_path.unwrap().with_extension("fd").exists());
    }

    #[test]
    fn six_sata_disks_and_two_isos_never_collide_on_ahci_slots() {
        let dir = tempdir().unwrap();
        let fake_qemu = dir.path().join("qemu-system-x86_64.exe");
        let fake_iso1 = dir.path().join("os.iso");
        let fake_iso2 = dir.path().join("drivers.iso");
        std::fs::write(&fake_qemu, b"bin").unwrap();
        std::fs::write(&fake_iso1, b"iso1").unwrap();
        std::fs::write(&fake_iso2, b"iso2").unwrap();

        let mut vm = build_vm_from_profile(
            CreateVmRequest {
                name: "MultiSATA".into(),
                description: None,
                os_profile: OsGuestProfileId::Ubuntu,
                vcpus: Some(2),
                ram_mb: Some(2048),
                disk_size_gb: Some(20),
                firmware: Some(FirmwareMode::Bios),
                enable_tpm: Some(false),
                iso_path: Some(fake_iso1),
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );
        vm.secondary_iso_path = Some(fake_iso2);
        vm.disks[0].bus = DiskBus::Sata;
        for i in 1..6 {
            vm.disks.push(vm_core::DiskConfig {
                id: format!("disk{i}"),
                path: dir.path().join(&vm.id).join(format!("disk{i}.qcow2")),
                size_gb: 10,
                format: DiskFormat::Qcow2,
                bus: DiskBus::Sata,
                read_only: false,
                discard_unmap: true,
                backing_file: None,
            });
        }

        let discovery = QemuDiscovery {
            qemu_system_x86_64: Some(fake_qemu),
            qemu_img: None,
            swtpm: None,
            remote_viewer: None,
            qemu_version: Some("QEMU 11.2.0".into()),
            supported_accelerators: vec!["whpx".into()],
            qemu_vdagent_supported: true,
            spice_supported: false,
            virgl_3d_supported: false,
            firmware: FirmwarePaths {
                ovmf_code: None,
                ovmf_vars: None,
                ovmf_code_secboot: None,
                ovmf_vars_secboot: None,
                searched_dirs: vec![],
            },
        };

        let plan = build_qemu_command(
            &vm,
            &discovery,
            dir.path(),
            BackendKind::QemuWhpx,
            14501,
            Some(5913),
            None,
            &ResolvedNicEndpoints {
                isolated_switch_ports: HashMap::new(),
            },
            None,
        )
        .unwrap();

        let args = plan.command.args();
        assert!(args.iter().any(|a| a.contains("bus=ahci0.5")));
        assert!(args.iter().any(|a| a.contains("bus=ahci_cd.0")));
        assert!(args.iter().any(|a| a.contains("bus=ahci_cd.1")));
    }

    #[test]
    fn ide_disk_on_q35_routes_to_ahci0_without_colliding_with_cdrom() {
        let dir = tempdir().unwrap();
        let fake_qemu = dir.path().join("qemu-system-x86_64.exe");
        std::fs::write(&fake_qemu, b"bin").unwrap();

        let mut vm = build_vm_from_profile(
            CreateVmRequest {
                name: "LegacyIDE".into(),
                description: None,
                os_profile: OsGuestProfileId::Ubuntu,
                vcpus: Some(2),
                ram_mb: Some(2048),
                disk_size_gb: Some(20),
                firmware: Some(FirmwareMode::Bios),
                enable_tpm: Some(false),
                iso_path: None,
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );
        vm.machine_type = "q35".into();
        vm.disks[0].bus = DiskBus::Ide;

        let discovery = QemuDiscovery {
            qemu_system_x86_64: Some(fake_qemu),
            qemu_img: None,
            swtpm: None,
            remote_viewer: None,
            qemu_version: Some("QEMU 11.2.0".into()),
            supported_accelerators: vec!["whpx".into()],
            qemu_vdagent_supported: true,
            spice_supported: false,
            virgl_3d_supported: false,
            firmware: FirmwarePaths::default(),
        };

        let plan = build_qemu_command(
            &vm,
            &discovery,
            dir.path(),
            BackendKind::QemuWhpx,
            14502,
            Some(5914),
            None,
            &ResolvedNicEndpoints::default(),
            None,
        )
        .unwrap();

        let args = plan.command.args();
        assert!(args.iter().any(|a| a == "ahci,id=ahci0"));
        assert!(args
            .iter()
            .any(|a| a.starts_with("ide-hd,bus=ahci0.0,drive=drive_disk0")));
        assert!(args
            .iter()
            .any(|a| a.starts_with("ide-cd,id=cdrom0_dev,bus=ahci_cd.0")));
    }
}
