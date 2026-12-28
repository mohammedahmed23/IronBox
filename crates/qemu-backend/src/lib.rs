//! QEMU virtualization backend: Windows WHPX & Linux KVM diagnostics, QEMU & EDK2/OVMF
//! discovery, shell-free CLI generation, async QMP 1.0 JSON-RPC client, and VM process supervisor.

pub mod args;
pub mod diagnostics;
pub mod discovery;
pub mod error;
pub mod manager;
pub mod qga;
pub mod qmp;
pub mod usb;

pub use args::{
    build_qemu_command, build_qemu_command_with_aux, AuxRuntimePorts, QemuLaunchPlan, SwtpmEndpoint,
};
pub use diagnostics::{
    check_windows11_readiness, collect_host_diagnostics, resolve_accelerator, CheckSeverity,
    DiagnosticCheck, HostDiagnosticsReport, WhpxProbeResult, Windows11ReadinessReport,
};
pub use discovery::{discover_qemu_installation, FirmwarePaths, QemuDiscovery};
pub use error::BackendError;
pub use manager::{VmLogEntry, VmRuntimeManager};
pub use qga::{push_file_via_guest_agent, query_guest_agent, GuestAgentSnapshot};
pub use qmp::{QmpClient, QmpStatus};
pub use usb::{
    discover_host_usb_devices, usb_passthrough_guidance, HostUsbDevice, UsbPassthroughGuidance,
};
