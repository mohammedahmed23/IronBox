export type OsGuestProfileId =
  | "kali_linux"
  | "ubuntu"
  | "debian"
  | "fedora"
  | "arch_linux"
  | "parrot_os"
  | "windows10"
  | "windows11"
  | "windows_server"
  | "custom_linux"
  | "custom_other";

export type FirmwareMode = "uefi" | "uefi_secure_boot" | "bios";
export type AccelerationPolicy = "hardware_required" | "allow_software_fallback";
export type DiskBus = "virtio_blk" | "virtio_scsi" | "sata" | "ide";
export type DiskFormat = "qcow2" | "raw";
export type BootDevice = "disk" | "cdrom" | "network";
export type DisplayAdapterModel = "virtio_vga" | "virtio_gpu_pci" | "std_vga" | "bochs_display";
export type DisplayTransportMode = "embedded_vnc_ws" | "external_sdl" | "external_spice";
export type DisplayScalingMode = "native_one_to_one" | "fit_aspect" | "auto_resize_guest";
export type NicModel = "virtio_net" | "e1000e" | "rtl8139";
export type NetworkMode = "nat" | "isolated" | "bridged" | "disconnected";
export type VmState = "stopped" | "starting" | "running" | "paused" | "stopping" | "error";
export type CheckSeverity = "pass" | "warn" | "fail";

export interface DiskConfig {
  id: string;
  path: string;
  size_gb: number;
  format: DiskFormat;
  bus: DiskBus;
  read_only: boolean;
  discard_unmap: boolean;
  backing_file?: string | null;
}

export interface DisplayConfig {
  adapter: DisplayAdapterModel;
  transport: DisplayTransportMode;
  scaling: DisplayScalingMode;
  default_width: number;
  default_height: number;
  vram_mb: number;
  hidpi_enabled: boolean;
  clipboard_enabled: boolean;
  input_release_shortcut: string;
  enable_3d_acceleration: boolean;
  monitor_count: number;
}

export interface SharedFolderConfig {
  id: string;
  name: string;
  host_path: string;
  read_only: boolean;
  auto_mount: boolean;
}

export interface UsbPassthroughRule {
  id: string;
  vendor_id: string;
  product_id: string;
  label: string;
}

export interface LabGroup {
  id: string;
  name: string;
  description: string;
  network_id: string | null;
  vm_ids: string[];
  created_at: string;
}

export interface PortForwardRule {
  id: string;
  label: string;
  protocol: string;
  host_ip: string;
  host_port: number;
  guest_port: number;
}

export interface NetworkAdapterConfig {
  id: string;
  name: string;
  mode: NetworkMode;
  network_id: string | null;
  nic_model: NicModel;
  mac_address: string;
  link_up: boolean;
  bridge_interface: string | null;
  port_forwards: PortForwardRule[];
}

export interface TpmConfig {
  enabled: boolean;
  version_2_0: boolean;
}

export interface VmConfig {
  id: string;
  name: string;
  description: string;
  os_profile: OsGuestProfileId;
  vcpus: number;
  ram_mb: number;
  machine_type: string;
  firmware: FirmwareMode;
  tpm: TpmConfig;
  acceleration: AccelerationPolicy;
  disks: DiskConfig[];
  iso_path: string | null;
  secondary_iso_path: string | null;
  boot_order: BootDevice[];
  display: DisplayConfig;
  nics: NetworkAdapterConfig[];
  audio_enabled: boolean;
  guest_agent_enabled: boolean;
  rtc_localtime: boolean;
  nvram_path: string | null;
  shared_folders: SharedFolderConfig[];
  usb_devices: UsbPassthroughRule[];
  serial_console_enabled: boolean;
  lab_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface VmRuntimeStatus {
  vm_id: string;
  state: VmState;
  pid: number | null;
  accelerator_active: string | null;
  qmp_port: number | null;
  vnc_port: number | null;
  spice_port: number | null;
  ws_proxy_port: number | null;
  qga_port: number | null;
  serial_port: number | null;
  share_port: number | null;
  host_cpu_percent: number;
  host_ram_mb: number;
  guest_ips: string[];
  guest_agent_connected: boolean;
  started_at: string | null;
  uptime_seconds: number;
  last_error: string | null;
  actual_disk_bytes: number;
}

export interface VmWithStatus {
  config: VmConfig;
  runtime: VmRuntimeStatus;
}

export interface GuestOsProfile {
  id: OsGuestProfileId;
  name: string;
  family: string;
  description: string;
  recommended_vcpus: number;
  min_vcpus: number;
  recommended_ram_mb: number;
  min_ram_mb: number;
  recommended_disk_gb: number;
  min_disk_gb: number;
  default_firmware: FirmwareMode;
  requires_tpm: boolean;
  default_disk_bus: DiskBus;
  default_nic_model: NicModel;
  default_display: DisplayAdapterModel;
  rtc_localtime: boolean;
  guest_driver_notes: string;
  resize_support_notes: string;
  clipboard_notes: string;
  official_download_url: string;
  dependency_warnings: string[];
}

export interface CreateVmRequest {
  name: string;
  description?: string;
  os_profile: OsGuestProfileId;
  vcpus?: number;
  ram_mb?: number;
  disk_size_gb?: number;
  firmware?: FirmwareMode;
  enable_tpm?: boolean;
  iso_path?: string | null;
  network_mode?: NetworkMode;
  network_id?: string | null;
  acceleration?: AccelerationPolicy;
}

export interface ValidationReport {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

export interface DisplaySessionTicket {
  vm_id: string;
  ws_url: string;
  vnc_port: number;
  proxy_port: number;
  vnc_password: string;
  protocol: string;
}

export interface ShareSessionTicket {
  vm_id: string;
  port: number;
  username: string;
  password: string;
  http_url: string;
  webdav_url: string;
  windows_mount_cmd: string;
}

export interface DisplayOptionEvaluation {
  name: string;
  windows_host_status: string;
  embedded_in_app: boolean;
  auto_resize: string;
  clipboard: string;
  hardware_3d_on_windows_whpx: string;
  verdict: string;
}

export interface DisplayArchitectureEvaluation {
  primary_transport: string;
  native_vs_scaled_explanation: string;
  gpu_3d_honesty_statement: string;
  options: DisplayOptionEvaluation[];
}

export interface SnapshotRecord {
  id: string;
  vm_id: string;
  name: string;
  description: string;
  created_at: string;
  is_live: boolean;
  vm_state_bytes: number;
  parent_name: string | null;
}

export interface SnapshotCapabilityReport {
  offline_snapshots_supported: boolean;
  live_snapshots_supported: boolean;
  can_upgrade_nvram_to_qcow2: boolean;
  blocking_reasons: string[];
  notes: string[];
}

export interface DisplayBackendDescriptor {
  protocol_id: string;
  supports_embedded_canvas: boolean;
  supports_dynamic_guest_resize: boolean;
  supports_bidirectional_clipboard: boolean;
  supports_hardware_3d: boolean;
}

export interface Windows11ReadinessReport {
  ready_for_unmodified_iso: boolean;
  checks: DiagnosticCheck[];
}

export interface DhcpLeaseRecord {
  mac_address: string;
  ip_address: string;
  hostname: string | null;
  leased_at: string;
  expires_at: string;
}

export interface VirtualNetwork {
  id: string;
  name: string;
  mode: NetworkMode;
  cidr: string;
  dhcp_enabled: boolean;
  bridge_interface: string | null;
  description: string;
  is_builtin: boolean;
  created_at: string;
}

export interface HostNetworkAdapter {
  name: string;
  description: string;
  is_tap_windows: boolean;
  status: string;
}

export interface BridgedGuidance {
  supported_on_platform: boolean;
  requires_admin_setup: boolean;
  modifies_firewall_automatically: boolean;
  tap_driver_detected: boolean;
  summary: string;
  steps: string[];
  wifi_caveat: string;
}

export interface PcapCaptureStatus {
  active: boolean;
  path: string | null;
  packets: number;
  bytes: number;
}

export interface SwitchMetrics {
  network_id: string;
  listen_port: number;
  cidr: string;
  dhcp_enabled: boolean;
  connected_ports: number;
  learned_macs: number;
  frames_forwarded: number;
  bytes_forwarded: number;
  frames_dropped: number;
  dhcp_leases: DhcpLeaseRecord[];
  pcap: PcapCaptureStatus;
}

export interface DiagnosticCheck {
  id: string;
  title: string;
  severity: CheckSeverity;
  detail: string;
  remediation: string | null;
}

export interface HostResourceSnapshot {
  os_name: string;
  os_version: string;
  cpu_brand: string;
  physical_cores: number;
  logical_cpus: number;
  total_ram_mb: number;
  available_ram_mb: number;
  storage_dir_free_gb: number;
  storage_dir_total_gb: number;
}

export interface WhpxProbeResult {
  platform: string;
  dll_loaded: boolean;
  hypervisor_present: boolean;
  features_bitmask: number | null;
  kvm_device_accessible: boolean;
  detail: string;
}

export interface FirmwarePaths {
  ovmf_code: string | null;
  ovmf_vars: string | null;
  ovmf_code_secboot: string | null;
  ovmf_vars_secboot: string | null;
  searched_dirs: string[];
}

export interface QemuDiscovery {
  qemu_system_x86_64: string | null;
  qemu_img: string | null;
  swtpm: string | null;
  remote_viewer: string | null;
  qemu_version: string | null;
  supported_accelerators: string[];
  qemu_vdagent_supported: boolean;
  spice_supported: boolean;
  virgl_3d_supported: boolean;
  firmware: FirmwarePaths;
}

export interface HostDiagnosticsReport {
  host: HostResourceSnapshot;
  whpx_probe: WhpxProbeResult;
  qemu: QemuDiscovery;
  hardware_acceleration_ready: boolean;
  recommended_backend: string | null;
  checks: DiagnosticCheck[];
}

export interface VmLogEntry {
  timestamp: string;
  stream: string;
  message: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  event_type: string;
  outcome: "success" | "denied" | "failed";
  vm_id: string | null;
  summary: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AppPreferences {
  qemu_binary_path: string | null;
  qemu_img_path: string | null;
  firmware_dir: string | null;
  swtpm_path: string | null;
  vm_storage_dir: string;
  default_display_scaling: DisplayScalingMode;
  input_release_shortcut: string;
  default_acceleration: AccelerationPolicy;
  confirm_disk_delete: boolean;
  audit_retention_days: number;
  first_run_dismissed: boolean;
}

export interface DiskInfo {
  path: string;
  format: string;
  virtual_size_bytes: number;
  actual_size_bytes: number;
  cluster_size: number | null;
  backing_filename: string | null;
  dirty_flag: boolean;
}

export interface DiskCheckResult {
  healthy: boolean;
  image_end_offset: number | null;
  corruptions: number;
  leaks: number;
  summary: string;
}

export interface VboxAdapterSummary {
  slot: number;
  mode: NetworkMode;
  nic_model: NicModel;
  original_mode: string;
}

export interface ImportSourcePreview {
  source_kind: string;
  source_path: string;
  primary_disk_path: string | null;
  disk_format: string | null;
  virtual_size_bytes: number | null;
  actual_size_bytes: number | null;
  dirty_flag: boolean;
  suggested_name: string;
  os_profile: OsGuestProfileId;
  vcpus: number;
  ram_mb: number;
  firmware: FirmwareMode;
  tpm_enabled: boolean;
  disk_bus: DiskBus;
  rtc_localtime: boolean;
  adapters: VboxAdapterSummary[];
  warnings: string[];
  notes: string[];
}

export interface ImportVmRequest {
  name: string;
  description?: string;
  source_disk_path: string;
  os_profile: OsGuestProfileId;
  vcpus: number;
  ram_mb: number;
  firmware: FirmwareMode;
  disk_bus: DiskBus;
  enable_tpm: boolean;
  rtc_localtime: boolean;
  include_isolated_adapter: boolean;
  acceleration?: AccelerationPolicy;
}

export interface OvaExportResult {
  ova_path: string;
  size_bytes: number;
  sha256_manifest_included: boolean;
}

export interface HostUsbDevice {
  vendor_id: string;
  product_id: string;
  name: string;
  status: string;
}

export interface UsbPassthroughGuidance {
  summary: string;
  steps: string[];
}

export interface GuestAgentSnapshot {
  connected: boolean;
  hostname: string | null;
  os_pretty_name: string | null;
  ip_addresses: string[];
}

export interface FileTransferResult {
  filename: string;
  dropzone_url: string | null;
  pushed_via_qga: boolean;
  guest_path: string | null;
}
