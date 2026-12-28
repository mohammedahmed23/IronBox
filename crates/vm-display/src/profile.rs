use serde::{Deserialize, Serialize};
use vm_core::{DisplayAdapterModel, DisplayConfig, DisplayTransportMode};

use crate::error::DisplayError;

/// Extension point for future display transports (such as native SPICE, Direct3D/DXGI
/// zero-copy surface sharing, or Linux VirGL/Venus 3D acceleration).
pub trait DisplayBackendExtension: Send + Sync {
    fn protocol_id(&self) -> &'static str;
    fn supports_embedded_canvas(&self) -> bool;
    fn supports_dynamic_guest_resize(&self) -> bool;
    fn supports_bidirectional_clipboard(&self) -> bool;
    fn supports_hardware_3d(&self) -> bool;
}

/// Built-in RFB (VNC) over authenticated loopback WebSocket + `virtio-vga` + `qemu-vdagent`.
pub struct EmbeddedRfbWsBackend;

impl DisplayBackendExtension for EmbeddedRfbWsBackend {
    fn protocol_id(&self) -> &'static str {
        "rfb-3.8-ws-loopback"
    }
    fn supports_embedded_canvas(&self) -> bool {
        true
    }
    fn supports_dynamic_guest_resize(&self) -> bool {
        true
    }
    fn supports_bidirectional_clipboard(&self) -> bool {
        true
    }
    fn supports_hardware_3d(&self) -> bool {
        false
    }
}

/// Linux KVM hardware-accelerated 3D display backend via `virtio-vga-gl` + VirGL + EGL headless.
pub struct LinuxKvmVirglBackend;

impl DisplayBackendExtension for LinuxKvmVirglBackend {
    fn protocol_id(&self) -> &'static str {
        "linux-kvm-virgl-egl"
    }
    fn supports_embedded_canvas(&self) -> bool {
        true
    }
    fn supports_dynamic_guest_resize(&self) -> bool {
        true
    }
    fn supports_bidirectional_clipboard(&self) -> bool {
        true
    }
    fn supports_hardware_3d(&self) -> bool {
        true
    }
}

/// External SPICE loopback backend for `remote-viewer` / Virt-Viewer integration.
pub struct ExternalSpiceBackend;

impl DisplayBackendExtension for ExternalSpiceBackend {
    fn protocol_id(&self) -> &'static str {
        "spice-loopback-external"
    }
    fn supports_embedded_canvas(&self) -> bool {
        false
    }
    fn supports_dynamic_guest_resize(&self) -> bool {
        true
    }
    fn supports_bidirectional_clipboard(&self) -> bool {
        true
    }
    fn supports_hardware_3d(&self) -> bool {
        cfg!(target_os = "linux")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayBackendDescriptor {
    pub protocol_id: String,
    pub supports_embedded_canvas: bool,
    pub supports_dynamic_guest_resize: bool,
    pub supports_bidirectional_clipboard: bool,
    pub supports_hardware_3d: bool,
}

pub fn list_display_backends() -> Vec<DisplayBackendDescriptor> {
    let impls: Vec<Box<dyn DisplayBackendExtension>> = vec![
        Box::new(EmbeddedRfbWsBackend),
        Box::new(LinuxKvmVirglBackend),
        Box::new(ExternalSpiceBackend),
    ];
    impls
        .into_iter()
        .map(|b| DisplayBackendDescriptor {
            protocol_id: b.protocol_id().to_string(),
            supports_embedded_canvas: b.supports_embedded_canvas(),
            supports_dynamic_guest_resize: b.supports_dynamic_guest_resize(),
            supports_bidirectional_clipboard: b.supports_bidirectional_clipboard(),
            supports_hardware_3d: b.supports_hardware_3d(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayOptionEvaluation {
    pub name: String,
    pub windows_host_status: String,
    pub embedded_in_app: bool,
    pub auto_resize: String,
    pub clipboard: String,
    pub hardware_3d_on_windows_whpx: String,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayArchitectureEvaluation {
    pub primary_transport: String,
    pub native_vs_scaled_explanation: String,
    pub gpu_3d_honesty_statement: String,
    pub options: Vec<DisplayOptionEvaluation>,
}

/// Returns the documented Windows host display protocol evaluation shown in Diagnostics & docs.
pub fn display_architecture_summary() -> DisplayArchitectureEvaluation {
    DisplayArchitectureEvaluation {
        primary_transport: "Embedded RFB 3.8 (VNC) over Authenticated Loopback WebSocket + virtio-vga + qemu-vdagent".into(),
        native_vs_scaled_explanation: "Native 1:1 mode maps each guest framebuffer pixel to 1 physical display pixel (sharpest text at 1080p/1440p/4K). Scaled Fit mode resamples the guest framebuffer to fit the window. Auto-Resize mode sends RFB SetDesktopSize to virtio-vga so the guest OS changes its native resolution dynamically without stretching.".into(),
        gpu_3d_honesty_statement: "virtio-vga / virtio-gpu-pci under QEMU + Windows WHPX provides fast 2D paravirtualized display output and dynamic resolution switching, NOT hardware NVIDIA RTX 4060 3D acceleration inside guests. OpenGL/Direct3D inside guests runs on CPU software rendering (llvmpipe/WARP) until a future VirGL/Venus/Direct3D host backend or GPU passthrough extension is integrated.".into(),
        options: vec![
            DisplayOptionEvaluation {
                name: "Embedded RFB (VNC) + WebSocket Proxy + virtio-vga + qemu-vdagent".into(),
                windows_host_status: "Universal across all Windows QEMU builds (Stefan Weil & MSYS2).".into(),
                embedded_in_app: true,
                auto_resize: "Supported via RFB ExtendedDesktopSize / SetDesktopSize -> virtio-vga KMS (Linux OOB; Windows with virtio-win viogpudo).".into(),
                clipboard: "Supported via RFB CutText + qemu-vdagent chardev (requires spice-vdagent in guest).".into(),
                hardware_3d_on_windows_whpx: "No (2D paravirtualized framebuffer).".into(),
                verdict: "Selected primary embedded architecture for IronBox v0.1.".into(),
            },
            DisplayOptionEvaluation {
                name: "QEMU Native SDL2 Window (-display sdl)".into(),
                windows_host_status: "Stable in Windows QEMU builds.".into(),
                embedded_in_app: false,
                auto_resize: "Supported with virtio-vga on window resize.".into(),
                clipboard: "Limited / requires vdagent.".into(),
                hardware_3d_on_windows_whpx: "No (2D surface blitting on Windows WHPX).".into(),
                verdict: "Available as optional External SDL launch mode for raw latency comparison.".into(),
            },
            DisplayOptionEvaluation {
                name: "SPICE (-spice port=...) + External remote-viewer".into(),
                windows_host_status: "Compiled in 64-bit Weilnetz builds as 'untested'; requires external virt-viewer/remote-viewer binary on Windows.".into(),
                embedded_in_app: false,
                auto_resize: "Supported with spice-vdagent.".into(),
                clipboard: "Supported with spice-vdagent.".into(),
                hardware_3d_on_windows_whpx: "No (VirGL 3D requires Linux DRM/GBM/EGL DMA-BUF).".into(),
                verdict: "Available as optional External SPICE loopback mode; not embedded due to missing native Win32/WebView2 SPICE client.".into(),
            },
            DisplayOptionEvaluation {
                name: "QEMU GTK (-display gtk)".into(),
                windows_host_status: "Fragile on Windows (DLL dependencies, HiDPI scaling issues).".into(),
                embedded_in_app: false,
                auto_resize: "Inconsistent on Windows hosts.".into(),
                clipboard: "Limited.".into(),
                hardware_3d_on_windows_whpx: "No.".into(),
                verdict: "Not recommended on Windows hosts.".into(),
            },
        ],
    }
}

/// Builds QEMU CLI flags for virtual GPU, USB tablet pointer, clipboard vdagent, and display endpoint.
///
/// Enforces honest 3D acceleration gating: `display.enable_3d_acceleration` is only permitted
/// on Linux KVM hosts where QEMU advertises `virtio-vga-gl` and `/dev/dri/renderD*` is present.
#[allow(clippy::too_many_arguments)]
pub fn build_qemu_display_args(
    display: &DisplayConfig,
    guest_agent_enabled: bool,
    vnc_port: Option<u16>,
    spice_port: Option<u16>,
    qemu_vdagent_supported: bool,
    virgl_3d_available: bool,
    is_kvm_host: bool,
) -> Result<Vec<String>, DisplayError> {
    let mut args = Vec::new();

    if display.enable_3d_acceleration && (!is_kvm_host || !virgl_3d_available) {
        return Err(DisplayError::InvalidConfig(
            "Hardware 3D acceleration (virtio-vga-gl / VirGL) is only supported on Linux KVM hosts with an accessible DRM render node (/dev/dri/renderD128) and QEMU virtio-vga-gl support. On Windows WHPX, disable 3D acceleration to use fast 2D virtio-vga output."
                .into(),
        ));
    }

    // Disable legacy implicit VGA so our explicit device owns the PCI slot cleanly.
    args.push("-vga".into());
    args.push("none".into());

    // VESA CVT/EDID horizontal active pixels must be a multiple of 8 (and height even) so
    // Xorg `modesetting` and XFCE (`xfsettingsd`) accept the boot EDID mode cleanly.
    let aligned_xres = ((display.default_width / 8) * 8).clamp(640, 7680);
    let aligned_yres = ((display.default_height / 2) * 2).clamp(480, 4320);

    match display.adapter {
        DisplayAdapterModel::VirtioVga => {
            args.push("-device".into());
            let driver = if display.enable_3d_acceleration {
                "virtio-vga-gl"
            } else {
                "virtio-vga"
            };
            let outputs = if display.monitor_count > 1 {
                format!(",max_outputs={}", display.monitor_count.clamp(1, 4))
            } else {
                String::new()
            };
            args.push(format!(
                "{driver},xres={aligned_xres},yres={aligned_yres},edid=on{outputs}",
            ));
        }
        DisplayAdapterModel::VirtioGpuPci => {
            args.push("-device".into());
            let driver = if display.enable_3d_acceleration {
                "virtio-gpu-gl-pci"
            } else {
                "virtio-gpu-pci"
            };
            let outputs = if display.monitor_count > 1 {
                format!(",max_outputs={}", display.monitor_count.clamp(1, 4))
            } else {
                String::new()
            };
            args.push(format!(
                "{driver},xres={aligned_xres},yres={aligned_yres},edid=on{outputs}",
            ));
        }
        DisplayAdapterModel::StdVga => {
            args.push("-device".into());
            args.push(format!("VGA,vgamem_mb={}", display.vram_mb));
        }
        DisplayAdapterModel::BochsDisplay => {
            args.push("-device".into());
            args.push(format!(
                "bochs-display,vgamem={}",
                u64::from(display.vram_mb) * 1024 * 1024
            ));
        }
    }

    // Seamless absolute pointer via USB XHCI (8 USB2 + 8 USB3 ports for tablet + passthrough devices).
    args.push("-device".into());
    args.push("qemu-xhci,id=xhci,p2=8,p3=8".into());
    args.push("-device".into());
    args.push("usb-tablet,bus=xhci.0".into());

    // Always expose a single virtio-serial bus when guest agents (vdagent / QGA) are enabled.
    if guest_agent_enabled {
        args.push("-device".into());
        args.push("virtio-serial-pci,id=vser0".into());
        if display.clipboard_enabled && qemu_vdagent_supported {
            args.push("-chardev".into());
            args.push("qemu-vdagent,id=vdagent0,name=vdagent,clipboard=on".into());
            args.push("-device".into());
            args.push("virtserialport,bus=vser0.0,chardev=vdagent0,name=com.redhat.spice.0".into());
        }
    }

    match display.transport {
        DisplayTransportMode::EmbeddedVncWs => {
            let port = vnc_port.ok_or_else(|| {
                DisplayError::InvalidConfig(
                    "VNC port must be allocated for EmbeddedVncWs mode".into(),
                )
            })?;
            if port < 5900 {
                return Err(DisplayError::InvalidConfig(format!(
                    "VNC port {port} must be >= 5900 for QEMU display numbering"
                )));
            }
            let display_num = port - 5900;
            args.push("-display".into());
            if display.enable_3d_acceleration {
                args.push("egl-headless,rendernode=/dev/dri/renderD128".into());
            } else {
                args.push("none".into());
            }
            // Bound strictly to 127.0.0.1 with password authentication required (set via QMP, never argv).
            args.push("-vnc".into());
            args.push(format!("127.0.0.1:{display_num},password=on"));
        }
        DisplayTransportMode::ExternalSdl => {
            args.push("-display".into());
            if display.enable_3d_acceleration {
                args.push("sdl,gl=on,grab-mod=rctrl".into());
            } else {
                args.push("sdl,grab-mod=rctrl".into());
            }
        }
        DisplayTransportMode::ExternalSpice => {
            let port = spice_port.ok_or_else(|| {
                DisplayError::InvalidConfig(
                    "SPICE port must be allocated for ExternalSpice mode".into(),
                )
            })?;
            args.push("-display".into());
            if display.enable_3d_acceleration {
                args.push("egl-headless,rendernode=/dev/dri/renderD128".into());
            } else {
                args.push("none".into());
            }
            args.push("-spice".into());
            // Ticketing (password authentication) stays enabled by default; the per-session
            // CSPRNG password is injected via QMP `set_password` and never exposed on argv.
            args.push(format!("addr=127.0.0.1,port={port}"));
        }
    }

    Ok(args)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn builds_embedded_vnc_virtio_vga_and_vdagent_args() {
        let cfg = DisplayConfig::default();
        let args =
            build_qemu_display_args(&cfg, true, Some(5905), None, true, false, false).unwrap();
        assert!(args
            .iter()
            .any(|a| a == "virtio-vga,xres=1920,yres=1080,edid=on"));
        assert!(args.iter().any(|a| a == "127.0.0.1:5,password=on"));
        assert!(args.iter().any(|a| a.contains("qemu-vdagent")));
    }

    #[test]
    fn omits_vdagent_when_host_qemu_lacks_support() {
        let cfg = DisplayConfig::default();
        let args =
            build_qemu_display_args(&cfg, true, Some(5910), None, false, false, false).unwrap();
        assert!(!args.iter().any(|a| a.contains("qemu-vdagent")));
    }

    #[test]
    fn gates_virgl_3d_strictly_to_linux_kvm_and_rejects_on_whpx() {
        let cfg = DisplayConfig {
            enable_3d_acceleration: true,
            ..DisplayConfig::default()
        };
        assert!(build_qemu_display_args(&cfg, true, Some(5905), None, true, false, false).is_err());
        let args = build_qemu_display_args(&cfg, true, Some(5905), None, true, true, true).unwrap();
        assert!(args.iter().any(|a| a.starts_with("virtio-vga-gl,")));
        assert!(args.iter().any(|a| a.starts_with("egl-headless,")));
    }

    #[test]
    fn aligns_boot_edid_xres_to_multiple_of_8_and_even_yres() {
        let cfg = DisplayConfig {
            default_width: 1462,
            default_height: 915,
            ..DisplayConfig::default()
        };
        let args =
            build_qemu_display_args(&cfg, true, Some(5905), None, true, false, false).unwrap();
        assert!(args
            .iter()
            .any(|a| a == "virtio-vga,xres=1456,yres=914,edid=on"));
    }
}
