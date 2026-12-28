use std::net::IpAddr;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum OsGuestProfileId {
    KaliLinux,
    Ubuntu,
    Debian,
    Fedora,
    ArchLinux,
    ParrotOs,
    Windows10,
    Windows11,
    WindowsServer,
    CustomLinux,
    CustomOther,
}

impl OsGuestProfileId {
    pub fn is_windows(self) -> bool {
        matches!(
            self,
            Self::Windows10 | Self::Windows11 | Self::WindowsServer
        )
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::KaliLinux => "Kali Linux",
            Self::Ubuntu => "Ubuntu Desktop / Server",
            Self::Debian => "Debian",
            Self::Fedora => "Fedora Workstation",
            Self::ArchLinux => "Arch Linux",
            Self::ParrotOs => "Parrot OS",
            Self::Windows10 => "Windows 10",
            Self::Windows11 => "Windows 11",
            Self::WindowsServer => "Windows Server",
            Self::CustomLinux => "Custom Linux",
            Self::CustomOther => "Custom OS",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareMode {
    Uefi,
    UefiSecureBoot,
    Bios,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccelerationPolicy {
    /// Require hardware virtualization (WHPX on Windows, KVM on Linux). Never silently fall back to TCG.
    #[default]
    HardwareRequired,
    /// Explicitly opted-in slow software emulation (TCG). Displays prominent warning in UI and logs.
    AllowSoftwareFallback,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiskBus {
    VirtioBlk,
    VirtioScsi,
    Sata,
    Ide,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiskFormat {
    Qcow2,
    Raw,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskConfig {
    pub id: String,
    pub path: PathBuf,
    pub size_gb: u64,
    pub format: DiskFormat,
    pub bus: DiskBus,
    pub read_only: bool,
    pub discard_unmap: bool,
    /// Present when this disk is a QCOW2 Linked Clone referencing a base disk image.
    #[serde(default)]
    pub backing_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BootDevice {
    Disk,
    Cdrom,
    Network,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DisplayAdapterModel {
    VirtioVga,
    VirtioGpuPci,
    StdVga,
    BochsDisplay,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DisplayTransportMode {
    /// Built-in embedded RFB/WebSocket viewer inside IronBox over authenticated loopback proxy.
    EmbeddedVncWs,
    /// External QEMU SDL2 native window (no embedded chrome; useful for raw latency benchmarking).
    ExternalSdl,
    /// External SPICE endpoint bound strictly to 127.0.0.1 for external virt-viewer/remote-viewer.
    ExternalSpice,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DisplayScalingMode {
    /// 1:1 physical pixel mapping (sharpest text on 1080p/1440p/4K, no resampling blur).
    NativeOneToOne,
    /// Aspect-ratio preserving fit to viewport container.
    FitAspect,
    /// Automatically requests guest display resolution changes via RFB SetDesktopSize + virtio-vga.
    AutoResizeGuest,
}

fn default_monitor_count() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DisplayConfig {
    pub adapter: DisplayAdapterModel,
    pub transport: DisplayTransportMode,
    pub scaling: DisplayScalingMode,
    pub default_width: u32,
    pub default_height: u32,
    pub vram_mb: u32,
    pub hidpi_enabled: bool,
    pub clipboard_enabled: bool,
    pub input_release_shortcut: String,
    /// Hardware 3D acceleration (Linux KVM + VirGL `virtio-vga-gl` only; unavailable on Windows WHPX).
    #[serde(default)]
    pub enable_3d_acceleration: bool,
    /// Number of virtual displays exposed by `virtio-vga` (`1..=4`).
    #[serde(default = "default_monitor_count")]
    pub monitor_count: u32,
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            adapter: DisplayAdapterModel::VirtioVga,
            transport: DisplayTransportMode::EmbeddedVncWs,
            scaling: DisplayScalingMode::AutoResizeGuest,
            default_width: 1920,
            default_height: 1080,
            vram_mb: 64,
            hidpi_enabled: false,
            clipboard_enabled: true,
            input_release_shortcut: "Ctrl+Alt+G".into(),
            enable_3d_acceleration: false,
            monitor_count: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedFolderConfig {
    pub id: String,
    pub name: String,
    pub host_path: PathBuf,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_true")]
    pub auto_mount: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsbPassthroughRule {
    pub id: String,
    pub vendor_id: String,
    pub product_id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LabGroup {
    pub id: String,
    pub name: String,
    pub description: String,
    pub network_id: Option<String>,
    pub vm_ids: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NicModel {
    VirtioNet,
    E1000e,
    Rtl8139,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    Nat,
    Isolated,
    Bridged,
    Disconnected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortForwardRule {
    pub id: String,
    pub label: String,
    pub protocol: String,
    pub host_ip: IpAddr,
    pub host_port: u16,
    pub guest_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkAdapterConfig {
    pub id: String,
    pub name: String,
    pub mode: NetworkMode,
    pub network_id: Option<String>,
    pub nic_model: NicModel,
    pub mac_address: String,
    pub link_up: bool,
    pub bridge_interface: Option<String>,
    pub port_forwards: Vec<PortForwardRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VirtualNetwork {
    pub id: String,
    pub name: String,
    pub mode: NetworkMode,
    pub cidr: String,
    pub dhcp_enabled: bool,
    pub bridge_interface: Option<String>,
    pub description: String,
    pub is_builtin: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TpmConfig {
    pub enabled: bool,
    pub version_2_0: bool,
}

impl Default for TpmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            version_2_0: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VmConfig {
    pub id: String,
    pub name: String,
    pub description: String,
    pub os_profile: OsGuestProfileId,
    pub vcpus: u32,
    pub ram_mb: u64,
    pub machine_type: String,
    pub firmware: FirmwareMode,
    pub tpm: TpmConfig,
    pub acceleration: AccelerationPolicy,
    pub disks: Vec<DiskConfig>,
    pub iso_path: Option<PathBuf>,
    pub secondary_iso_path: Option<PathBuf>,
    pub boot_order: Vec<BootDevice>,
    pub display: DisplayConfig,
    pub nics: Vec<NetworkAdapterConfig>,
    pub audio_enabled: bool,
    pub guest_agent_enabled: bool,
    pub rtc_localtime: bool,
    pub nvram_path: Option<PathBuf>,
    #[serde(default)]
    pub shared_folders: Vec<SharedFolderConfig>,
    #[serde(default)]
    pub usb_devices: Vec<UsbPassthroughRule>,
    #[serde(default = "default_true")]
    pub serial_console_enabled: bool,
    #[serde(default)]
    pub lab_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    Stopped,
    Starting,
    Running,
    Paused,
    Stopping,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmRuntimeStatus {
    pub vm_id: String,
    pub state: VmState,
    pub pid: Option<u32>,
    pub accelerator_active: Option<String>,
    pub qmp_port: Option<u16>,
    pub vnc_port: Option<u16>,
    pub spice_port: Option<u16>,
    pub ws_proxy_port: Option<u16>,
    #[serde(default)]
    pub qga_port: Option<u16>,
    #[serde(default)]
    pub serial_port: Option<u16>,
    #[serde(default)]
    pub share_port: Option<u16>,
    #[serde(default)]
    pub host_cpu_percent: f32,
    #[serde(default)]
    pub host_ram_mb: u64,
    #[serde(default)]
    pub guest_ips: Vec<String>,
    #[serde(default)]
    pub guest_agent_connected: bool,
    pub started_at: Option<DateTime<Utc>>,
    pub uptime_seconds: u64,
    pub last_error: Option<String>,
    pub actual_disk_bytes: u64,
}

impl VmRuntimeStatus {
    pub fn stopped(vm_id: String, actual_disk_bytes: u64) -> Self {
        Self {
            vm_id,
            state: VmState::Stopped,
            pid: None,
            accelerator_active: None,
            qmp_port: None,
            vnc_port: None,
            spice_port: None,
            ws_proxy_port: None,
            qga_port: None,
            serial_port: None,
            share_port: None,
            host_cpu_percent: 0.0,
            host_ram_mb: 0,
            guest_ips: Vec::new(),
            guest_agent_connected: false,
            started_at: None,
            uptime_seconds: 0,
            last_error: None,
            actual_disk_bytes,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub id: String,
    pub vm_id: String,
    pub name: String,
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub is_live: bool,
    pub vm_state_bytes: u64,
    #[serde(default)]
    pub parent_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppPreferences {
    pub qemu_binary_path: Option<PathBuf>,
    pub qemu_img_path: Option<PathBuf>,
    pub firmware_dir: Option<PathBuf>,
    pub swtpm_path: Option<PathBuf>,
    pub vm_storage_dir: PathBuf,
    pub default_display_scaling: DisplayScalingMode,
    pub input_release_shortcut: String,
    pub default_acceleration: AccelerationPolicy,
    pub confirm_disk_delete: bool,
    pub audit_retention_days: u32,
    #[serde(default)]
    pub first_run_dismissed: bool,
}

impl Default for AppPreferences {
    fn default() -> Self {
        let base = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("IronBox")
            .join("vms");
        Self {
            qemu_binary_path: None,
            qemu_img_path: None,
            firmware_dir: None,
            swtpm_path: None,
            vm_storage_dir: base,
            default_display_scaling: DisplayScalingMode::AutoResizeGuest,
            input_release_shortcut: "Ctrl+Alt+G".into(),
            default_acceleration: AccelerationPolicy::HardwareRequired,
            confirm_disk_delete: true,
            audit_retention_days: 90,
            first_run_dismissed: false,
        }
    }
}

/// Generates a random locally-administered unicast QEMU-prefixed MAC address (`52:54:00:xx:xx:xx`).
pub fn generate_mac_address() -> String {
    let mut rnd = [0u8; 3];
    if getrandom::getrandom(&mut rnd).is_err() {
        let fallback = uuid::Uuid::new_v4();
        let bytes = fallback.as_bytes();
        rnd = [bytes[0], bytes[1], bytes[2]];
    }
    format!("52:54:00:{:02x}:{:02x}:{:02x}", rnd[0], rnd[1], rnd[2])
}
