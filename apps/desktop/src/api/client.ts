import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AppPreferences,
  AuditEntry,
  BridgedGuidance,
  CreateVmRequest,
  DiskBus,
  DiskCheckResult,
  DiskInfo,
  DisplayArchitectureEvaluation,
  DisplayBackendDescriptor,
  DisplayScalingMode,
  DisplaySessionTicket,
  FileTransferResult,
  GuestAgentSnapshot,
  GuestOsProfile,
  HostDiagnosticsReport,
  HostNetworkAdapter,
  HostUsbDevice,
  ImportSourcePreview,
  ImportVmRequest,
  LabGroup,
  NetworkMode,
  OsGuestProfileId,
  OvaExportResult,
  PcapCaptureStatus,
  ShareSessionTicket,
  SnapshotCapabilityReport,
  SnapshotRecord,
  SwitchMetrics,
  UsbPassthroughGuidance,
  ValidationReport,
  VirtualNetwork,
  VmConfig,
  VmLogEntry,
  VmRuntimeStatus,
  VmWithStatus,
  Windows11ReadinessReport,
} from "./types";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error(
      `IronBox desktop backend is unavailable in standalone browser mode. Launch the desktop app via Tauri ('npm run tauri dev' or the installed IronBox.exe) to execute '${cmd}'.`
    );
  }
  return invoke<T>(cmd, args);
}

export const api = {
  // Profiles & VMs
  listGuestProfiles: () => call<GuestOsProfile[]>("list_guest_profiles"),
  openOfficialOsDownload: (osProfile: OsGuestProfileId) =>
    call<string>("open_official_os_download", { osProfile }),
  listVms: () => call<VmWithStatus[]>("list_vms"),
  getVm: (vmId: string) => call<VmWithStatus>("get_vm", { vmId }),
  validateVm: (vm: VmConfig) => call<ValidationReport>("validate_vm", { vm }),
  createVm: (request: CreateVmRequest) => call<VmWithStatus>("create_vm", { request }),
  updateVm: (vm: VmConfig) => call<VmWithStatus>("update_vm", { vm }),
  renameVm: (vmId: string, newName: string) =>
    call<VmWithStatus>("rename_vm", { vmId, newName }),
  cloneVm: (vmId: string, cloneName: string, linked = false) =>
    call<VmWithStatus>("clone_vm", { vmId, cloneName, linked }),
  inspectImportSource: (path: string) =>
    call<ImportSourcePreview>("inspect_import_source", { path }),
  importVm: (request: ImportVmRequest) => call<VmWithStatus>("import_vm", { request }),
  exportVmOva: (vmId: string, destOvaPath: string) =>
    call<OvaExportResult>("export_vm_ova", { vmId, destOvaPath }),
  deleteVm: (vmId: string, confirmedName: string, deleteDisks: boolean) =>
    call<void>("delete_vm", {
      input: { vm_id: vmId, confirmed_name: confirmedName, delete_disks: deleteDisks },
    }),

  // Lifecycle & Media
  startVm: (vmId: string) => call<VmRuntimeStatus>("start_vm", { vmId }),
  pauseVm: (vmId: string) => call<void>("pause_vm", { vmId }),
  resumeVm: (vmId: string) => call<void>("resume_vm", { vmId }),
  gracefulShutdownVm: (vmId: string) => call<void>("graceful_shutdown_vm", { vmId }),
  forceStopVm: (vmId: string) => call<void>("force_stop_vm", { vmId }),
  restartVm: (vmId: string) => call<void>("restart_vm", { vmId }),
  attachIso: (vmId: string, isoPath: string) =>
    call<VmWithStatus>("attach_iso", { vmId, isoPath }),
  ejectIso: (vmId: string) => call<VmWithStatus>("eject_iso", { vmId }),

  // Storage
  inspectVmDisk: (vmId: string) => call<DiskInfo>("inspect_vm_disk", { vmId }),
  resizeVmDisk: (vmId: string, newSizeGb: number) =>
    call<VmWithStatus>("resize_vm_disk", { vmId, newSizeGb }),
  checkVmDisk: (vmId: string) => call<DiskCheckResult>("check_vm_disk", { vmId }),
  addVmDisk: (vmId: string, sizeGb: number, bus: DiskBus) =>
    call<VmWithStatus>("add_vm_disk", { vmId, sizeGb, bus }),
  removeVmDisk: (vmId: string, diskId: string, deleteFile: boolean) =>
    call<VmWithStatus>("remove_vm_disk", { vmId, diskId, deleteFile }),

  // Serial Console, USB Passthrough & Guest Integration
  readSerialConsole: (vmId: string) => call<string>("read_serial_console", { vmId }),
  sendSerialInput: (vmId: string, text: string) =>
    call<void>("send_serial_input", { vmId, text }),
  listHostUsbDevices: () => call<HostUsbDevice[]>("list_host_usb_devices"),
  getUsbGuidance: () => call<UsbPassthroughGuidance>("get_usb_guidance"),
  listAttachedUsb: (vmId: string) => call<string[]>("list_attached_usb", { vmId }),
  attachUsbLive: (vmId: string, vendorId: string, productId: string) =>
    call<string>("attach_usb_live", { vmId, vendorId, productId }),
  detachUsbLive: (vmId: string, deviceId: string) =>
    call<void>("detach_usb_live", { vmId, deviceId }),
  refreshGuestTelemetry: (vmId: string) =>
    call<GuestAgentSnapshot>("refresh_guest_telemetry", { vmId }),
  transferFileToVm: (vmId: string, hostFilePath: string) =>
    call<FileTransferResult>("transfer_file_to_vm", { vmId, hostFilePath }),
  openVirtioWinDownload: () => call<string>("open_virtio_win_download"),

  // Display & Extensions
  getDisplaySession: (vmId: string) => call<DisplaySessionTicket>("get_display_session", { vmId }),
  getShareSession: (vmId: string) => call<ShareSessionTicket>("get_share_session", { vmId }),
  updateVmDisplayPrefs: (vmId: string, scaling: DisplayScalingMode, hidpiEnabled: boolean) =>
    call<VmWithStatus>("update_vm_display_prefs", { vmId, scaling, hidpiEnabled }),
  applyGuestResolution: (vmId: string, width: number, height: number) =>
    call<string>("apply_guest_resolution", { vmId, width, height }),
  getDisplayArchitecture: () => call<DisplayArchitectureEvaluation>("get_display_architecture"),
  listDisplayBackends: () => call<DisplayBackendDescriptor[]>("list_display_backends"),
  checkWindows11Readiness: (vmId: string) =>
    call<Windows11ReadinessReport>("check_windows11_readiness", { vmId }),
  convertVmNvramToQcow2: (vmId: string) =>
    call<VmWithStatus>("convert_vm_nvram_to_qcow2", { vmId }),
  enableLocalhostRdp: (vmId: string, hostPort?: number) =>
    call<VmWithStatus>("enable_localhost_rdp", { vmId, hostPort: hostPort ?? null }),
  launchWindowsRdp: (vmId: string) => call<string>("launch_windows_rdp", { vmId }),
  launchExternalSpiceViewer: (vmId: string) =>
    call<string>("launch_external_spice_viewer", { vmId }),
  sendVmKeyCombo: (vmId: string, keys: string[]) =>
    call<void>("send_vm_key_combo", { vmId, keys }),
  captureVmScreenshot: (vmId: string) => call<string>("capture_vm_screenshot", { vmId }),

  // Snapshots
  getSnapshotCapabilities: (vmId: string) =>
    call<SnapshotCapabilityReport>("get_snapshot_capabilities", { vmId }),
  listSnapshots: (vmId: string) => call<SnapshotRecord[]>("list_snapshots", { vmId }),
  createSnapshot: (vmId: string, name: string, description: string) =>
    call<SnapshotRecord>("create_snapshot", { input: { vm_id: vmId, name, description } }),
  restoreSnapshot: (vmId: string, snapshotName: string) =>
    call<void>("restore_snapshot", { vmId, snapshotName }),
  deleteSnapshot: (vmId: string, snapshotName: string) =>
    call<void>("delete_snapshot", { vmId, snapshotName }),

  // Networks
  listNetworks: () => call<VirtualNetwork[]>("list_networks"),
  createNetwork: (input: {
    name: string;
    mode: NetworkMode;
    cidr: string;
    dhcp_enabled: boolean;
    bridge_interface: string | null;
    description: string;
  }) => call<VirtualNetwork>("create_network", { input }),
  deleteNetwork: (networkId: string) => call<void>("delete_network", { networkId }),
  listHostAdapters: () => call<HostNetworkAdapter[]>("list_host_adapters"),
  getBridgedGuidance: () => call<BridgedGuidance>("get_bridged_guidance"),
  getSwitchMetrics: () => call<SwitchMetrics[]>("get_switch_metrics"),
  startNetworkPcap: (networkId: string) =>
    call<PcapCaptureStatus>("start_network_pcap", { networkId }),
  stopNetworkPcap: (networkId: string) =>
    call<PcapCaptureStatus>("stop_network_pcap", { networkId }),

  // Cyber Labs Orchestrator
  listLabs: () => call<LabGroup[]>("list_labs"),
  createLab: (input: {
    name: string;
    description: string;
    network_id: string | null;
    vm_ids: string[];
  }) => call<LabGroup>("create_lab", { input }),
  updateLab: (lab: LabGroup) => call<LabGroup>("update_lab", { lab }),
  deleteLab: (labId: string) => call<void>("delete_lab", { labId }),
  startLab: (labId: string) => call<string[]>("start_lab", { labId }),
  stopLab: (labId: string) => call<string[]>("stop_lab", { labId }),
  snapshotLab: (labId: string, name: string, description: string) =>
    call<string[]>("snapshot_lab", { labId, name, description }),
  restoreLabSnapshot: (labId: string, snapshotName: string) =>
    call<string[]>("restore_lab_snapshot", { labId, snapshotName }),

  // Diagnostics & Preferences
  getHostDiagnostics: () => call<HostDiagnosticsReport>("get_host_diagnostics"),
  getVmLogs: (vmId: string) => call<VmLogEntry[]>("get_vm_logs", { vmId }),
  getAuditLog: (limit = 200) => call<AuditEntry[]>("get_audit_log", { limit }),
  verifyAuditChain: () => call<boolean>("verify_audit_chain"),
  getPreferences: () => call<AppPreferences>("get_preferences"),
  savePreferences: (prefs: AppPreferences) => call<AppPreferences>("save_preferences", { prefs }),

  // Native Windows File/Directory Pickers & Fullscreen
  pickIsoFile: async (): Promise<string | null> => {
    if (!isTauriRuntime()) return null;
    const selected = await open({
      multiple: false,
      title: "Select OS Installation ISO Image",
      filters: [{ name: "Disk / ISO Images", extensions: ["iso", "img"] }],
    });
    return typeof selected === "string" ? selected : null;
  },

  pickImportSourceFile: async (): Promise<string | null> => {
    if (!isTauriRuntime()) return null;
    const selected = await open({
      multiple: false,
      title: "Select VirtualBox (.vbox), Appliance (.ova/.ovf), or Virtual Disk",
      filters: [
        {
          name: "VMs, Appliances & Disks",
          extensions: [
            "vbox",
            "ova",
            "ovf",
            "vdi",
            "vmdk",
            "vhd",
            "vhdx",
            "qcow2",
            "qcow",
            "raw",
            "img",
          ],
        },
      ],
    });
    return typeof selected === "string" ? selected : null;
  },

  pickAnyHostFile: async (title: string): Promise<string | null> => {
    if (!isTauriRuntime()) return null;
    const selected = await open({ multiple: false, title });
    return typeof selected === "string" ? selected : null;
  },

  pickSaveOvaFile: async (defaultName: string): Promise<string | null> => {
    if (!isTauriRuntime()) return null;
    const selected = await save({
      title: "Export Virtual Machine to Portable OVA",
      defaultPath: `${defaultName}.ova`,
      filters: [{ name: "Open Virtual Appliance (.ova)", extensions: ["ova"] }],
    });
    return typeof selected === "string" ? selected : null;
  },

  pickExecutableFile: async (title: string): Promise<string | null> => {
    if (!isTauriRuntime()) return null;
    const selected = await open({
      multiple: false,
      title,
      filters: [{ name: "Executable", extensions: ["exe", "bin"] }],
    });
    return typeof selected === "string" ? selected : null;
  },

  pickDirectory: async (title: string): Promise<string | null> => {
    if (!isTauriRuntime()) return null;
    const selected = await open({
      directory: true,
      multiple: false,
      title,
    });
    return typeof selected === "string" ? selected : null;
  },

  setAppFullscreen: async (fullscreen: boolean): Promise<void> => {
    if (isTauriRuntime()) {
      await getCurrentWindow().setFullscreen(fullscreen);
    } else if (fullscreen && document.documentElement.requestFullscreen) {
      await document.documentElement.requestFullscreen();
    } else if (!fullscreen && document.fullscreenElement) {
      await document.exitFullscreen();
    }
  },
};
