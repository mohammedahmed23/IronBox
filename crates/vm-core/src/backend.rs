use serde::{Deserialize, Serialize};

/// Supported hypervisor acceleration backends. Keeping this modular allows Linux KVM
/// (and future Hyper-V / Apple Virtualization backends) to coexist cleanly with Windows WHPX.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    QemuWhpx,
    QemuKvm,
    QemuTcg,
}

impl BackendKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::QemuWhpx => "QEMU + Windows Hypervisor Platform (WHPX)",
            Self::QemuKvm => "QEMU + Linux KVM",
            Self::QemuTcg => "QEMU Software Emulation (TCG - Slow)",
        }
    }

    pub fn is_hardware_accelerated(self) -> bool {
        matches!(self, Self::QemuWhpx | Self::QemuKvm)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendCapabilities {
    pub backend: BackendKind,
    pub hardware_acceleration: bool,
    pub supports_uefi: bool,
    pub supports_secure_boot: bool,
    pub supports_tpm2: bool,
    pub supports_live_snapshots: bool,
    pub supports_auto_resize: bool,
    pub supports_3d_acceleration: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResourceSnapshot {
    pub os_name: String,
    pub os_version: String,
    pub cpu_brand: String,
    pub physical_cores: u32,
    pub logical_cpus: u32,
    pub total_ram_mb: u64,
    pub available_ram_mb: u64,
    pub storage_dir_free_gb: u64,
    pub storage_dir_total_gb: u64,
}
