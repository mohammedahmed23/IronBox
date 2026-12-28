import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Cpu,
  FolderOpen,
  FolderSync,
  HardDrive,
  Monitor,
  Network,
  Plus,
  Save,
  Trash2,
  Usb,
} from "lucide-react";
import { api } from "../api/client";
import type {
  AccelerationPolicy,
  BootDevice,
  DiskBus,
  DiskCheckResult,
  DiskInfo,
  DisplayAdapterModel,
  DisplayScalingMode,
  DisplayTransportMode,
  FirmwareMode,
  HostDiagnosticsReport,
  HostUsbDevice,
  NetworkMode,
  NicModel,
  PortForwardRule,
  VirtualNetwork,
  VmConfig,
  VmWithStatus,
  Windows11ReadinessReport,
} from "../api/types";
import { OsAvatar } from "../components/OsAvatar";
import { alignResolutionForVirtio, RESOLUTION_PRESETS } from "../utils/displayResolutions";
import { formatBytes, formatRamMb } from "../utils/format";

interface VmSettingsPageProps {
  vms: VmWithStatus[];
  networks: VirtualNetwork[];
  diagnostics: HostDiagnosticsReport | null;
  selectedVmId: string | null;
  onSelectVm: (id: string) => void;
  onSaveVm: (vm: VmConfig) => Promise<void>;
  onRefreshVms: () => Promise<void>;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

type SettingsTab = "general" | "storage" | "display" | "network" | "shares_usb";

export function VmSettingsPage({
  vms,
  networks,
  diagnostics,
  selectedVmId,
  onSelectVm,
  onSaveVm,
  onRefreshVms,
  notify,
}: VmSettingsPageProps) {
  const active = vms.find((v) => v.config.id === selectedVmId) ?? vms[0] ?? null;
  const [tab, setTab] = useState<SettingsTab>("general");
  const [draft, setDraft] = useState<VmConfig | null>(active ? structuredClone(active.config) : null);
  const [saving, setSaving] = useState(false);
  const [diskInfo, setDiskInfo] = useState<DiskInfo | null>(null);
  const [diskCheck, setDiskCheck] = useState<DiskCheckResult | null>(null);
  const [win11Report, setWin11Report] = useState<Windows11ReadinessReport | null>(null);
  const [growGb, setGrowGb] = useState<number>(60);
  const [newDiskGb, setNewDiskGb] = useState<number>(20);
  const [newDiskBus, setNewDiskBus] = useState<DiskBus>("virtio_blk");
  const [pfLabel, setPfLabel] = useState("SSH");
  const [pfHostPort, setPfHostPort] = useState(2222);
  const [pfGuestPort, setPfGuestPort] = useState(22);
  const [pfProto, setPfProto] = useState("tcp");
  const [newShareName, setNewShareName] = useState("shared");
  const [newSharePath, setNewSharePath] = useState("");
  const [newShareRo, setNewShareRo] = useState(false);
  const [hostUsb, setHostUsb] = useState<HostUsbDevice[]>([]);

  // Only reset draft when switching to a different VM ID (NOT on updated_at refreshes from disk/RDP actions!)
  useEffect(() => {
    if (active) {
      setDraft(structuredClone(active.config));
      setGrowGb((active.config.disks[0]?.size_gb ?? 40) + 20);
      setDiskInfo(null);
      setDiskCheck(null);
      if (active.config.os_profile === "windows11") {
        api
          .checkWindows11Readiness(active.config.id)
          .then(setWin11Report)
          .catch(() => setWin11Report(null));
      } else {
        setWin11Report(null);
      }
    } else {
      setDraft(null);
      setWin11Report(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active?.config.id]);

  if (!active || !draft) {
    return (
      <div className="page-scroll">
        <div className="page-container">
          <div className="card" style={{ padding: 40, textAlign: "center", color: "var(--text-secondary)" }}>
            Create a virtual machine first to customize its hardware and display settings.
          </div>
        </div>
      </div>
    );
  }

  const isRunning =
    active.runtime.state === "running" ||
    active.runtime.state === "paused" ||
    active.runtime.state === "starting" ||
    active.runtime.state === "stopping";
  const maxCpus = Math.min(32, diagnostics?.host.logical_cpus ?? 16);
  const hostRamMb = diagnostics?.host.total_ram_mb ?? 16384;
  const maxSafeRamMb = Math.max(4096, Math.floor((hostRamMb * 0.8) / 1024) * 1024);

  async function handleSave() {
    if (!draft) return;
    setSaving(true);
    try {
      await onSaveVm(draft);
    } finally {
      setSaving(false);
    }
  }

  function moveBoot(idx: number, delta: -1 | 1) {
    if (!draft) return;
    const next = [...draft.boot_order];
    const target = idx + delta;
    if (target < 0 || target >= next.length) return;
    [next[idx], next[target]] = [next[target], next[idx]];
    setDraft({ ...draft, boot_order: next });
  }

  function addNic() {
    if (!draft) return;
    const existingIds = new Set(draft.nics.map((n) => n.id));
    let idx = 0;
    while (existingIds.has(`nic${idx}`)) idx++;
    const hex = () => Math.floor(Math.random() * 256).toString(16).padStart(2, "0");
    setDraft({
      ...draft,
      nics: [
        ...draft.nics,
        {
          id: `nic${idx}`,
          name: `Adapter ${idx + 1}`,
          mode: "isolated",
          network_id: networks.find((n) => n.mode === "isolated")?.id ?? "net-cyber-lab",
          nic_model: "virtio_net",
          mac_address: `52:54:00:${hex()}:${hex()}:${hex()}`,
          link_up: true,
          bridge_interface: null,
          port_forwards: [],
        },
      ],
    });
  }

  async function handleInspectDisk() {
    try {
      setDiskInfo(await api.inspectVmDisk(draft!.id));
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleCheckDisk() {
    try {
      const res = await api.checkVmDisk(draft!.id);
      setDiskCheck(res);
      notify(res.healthy ? "success" : "error", res.summary);
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleResizeDisk() {
    try {
      const updated = await api.resizeVmDisk(draft!.id, growGb);
      setDraft((prev) => (prev ? { ...prev, disks: updated.config.disks } : prev));
      await onRefreshVms();
      notify("success", `Expanded disk capacity to ${growGb} GiB.`);
    } catch (e) {
      notify("error", String(e));
    }
  }

  return (
    <div className="page-scroll">
      <div className="page-container" style={{ maxWidth: 1020 }}>
        <div className="page-header">
          <div className="row" style={{ gap: 14 }}>
            <OsAvatar os={draft.os_profile} />
            <div>
              <h1 className="page-title">{draft.name}</h1>
              <p className="page-subtitle">Machine hardware, media, display, and network setup</p>
            </div>
          </div>
          <div className="header-actions">
            <select
              className="select"
              style={{ width: 215 }}
              value={active.config.id}
              onChange={(e) => onSelectVm(e.target.value)}
            >
              {vms.map((v) => (
                <option key={v.config.id} value={v.config.id}>
                  {v.config.name}
                </option>
              ))}
            </select>
            <button className="btn btn-primary" disabled={isRunning || saving} onClick={handleSave}>
              <Save size={14} /> {saving ? "Saving..." : "Save Changes"}
            </button>
          </div>
        </div>

        {isRunning && (
          <div className="banner banner-warn" style={{ marginBottom: 16 }}>
            <AlertTriangle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>
              This machine is currently running. Power it off to change hardware settings — you can
              still mount or eject ISOs live inside the Display Console.
            </span>
          </div>
        )}

        {/* Clean Horizontal Tabs */}
        <div className="tab-strip">
          <button
            className={`tab-btn ${tab === "general" ? "active" : ""}`}
            onClick={() => setTab("general")}
          >
            <Cpu size={15} /> General & Compute
          </button>
          <button
            className={`tab-btn ${tab === "storage" ? "active" : ""}`}
            onClick={() => setTab("storage")}
          >
            <HardDrive size={15} /> Storage & ISOs
          </button>
          <button
            className={`tab-btn ${tab === "display" ? "active" : ""}`}
            onClick={() => setTab("display")}
          >
            <Monitor size={15} /> Display & Input
          </button>
          <button
            className={`tab-btn ${tab === "network" ? "active" : ""}`}
            onClick={() => setTab("network")}
          >
            <Network size={15} /> Networking ({draft.nics.length})
          </button>
          <button
            className={`tab-btn ${tab === "shares_usb" ? "active" : ""}`}
            onClick={() => {
              setTab("shares_usb");
              api.listHostUsbDevices().then(setHostUsb).catch(() => {});
            }}
          >
            <FolderSync size={15} /> Shared Folders & USB
          </button>
        </div>

        {/* TAB 1: General & Compute */}
        {tab === "general" && (
          <div className="stack">
            {win11Report && (
              <div className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">Windows 11 Compatibility Checklist</h2>
                    <p className="card-desc">Live verification for unmodified Windows 11 ISOs</p>
                  </div>
                  <span
                    className={`badge ${
                      win11Report.ready_for_unmodified_iso ? "badge-running" : "badge-warn"
                    }`}
                  >
                    {win11Report.ready_for_unmodified_iso ? "Ready to Install" : "Needs Setup"}
                  </span>
                </div>
                <div className="choice-card-grid">
                  {win11Report.checks.map((c) => (
                    <div
                      key={c.id}
                      style={{
                        padding: "10px 12px",
                        borderRadius: "var(--radius-sm)",
                        background: "var(--bg-input)",
                        border: "1px solid var(--border-subtle)",
                      }}
                    >
                      <div className="row">
                        <span className={`dot ${c.severity}`} />
                        <strong style={{ fontSize: 13 }}>{c.title}</strong>
                      </div>
                      <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                        {c.detail}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="card stack">
              <div className="form-grid">
                <div className="field">
                  <label>Machine Name</label>
                  <input
                    className="input"
                    disabled={isRunning}
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>Description / Notes</label>
                  <input
                    className="input"
                    disabled={isRunning}
                    value={draft.description}
                    onChange={(e) => setDraft({ ...draft, description: e.target.value })}
                    placeholder="Add notes about this machine..."
                  />
                </div>
              </div>

              <div className="field">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <label>CPU Cores</label>
                  <span className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                    {draft.vcpus} vCPU (Host: {maxCpus} threads)
                  </span>
                </div>
                <input
                  type="range"
                  className="slider"
                  disabled={isRunning}
                  min={1}
                  max={maxCpus}
                  value={Math.min(draft.vcpus, maxCpus)}
                  onChange={(e) => setDraft({ ...draft, vcpus: Number(e.target.value) })}
                />
              </div>

              <div className="field">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <label>Memory (RAM)</label>
                  <span className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                    {formatRamMb(draft.ram_mb)}
                  </span>
                </div>
                <input
                  type="range"
                  className="slider"
                  disabled={isRunning}
                  min={1024}
                  max={maxSafeRamMb}
                  step={512}
                  value={Math.min(draft.ram_mb, maxSafeRamMb)}
                  onChange={(e) => setDraft({ ...draft, ram_mb: Number(e.target.value) })}
                />
              </div>

              <div className="form-grid">
                <div className="field">
                  <label>Firmware</label>
                  <select
                    className="select"
                    disabled={isRunning}
                    value={draft.firmware}
                    onChange={(e) => setDraft({ ...draft, firmware: e.target.value as FirmwareMode })}
                  >
                    <option value="uefi">UEFI (Recommended)</option>
                    <option value="uefi_secure_boot">UEFI + Secure Boot</option>
                    <option value="bios">Legacy BIOS</option>
                  </select>
                </div>
                <div className="field">
                  <label>Virtualization Acceleration</label>
                  <select
                    className="select"
                    disabled={isRunning}
                    value={draft.acceleration}
                    onChange={(e) =>
                      setDraft({ ...draft, acceleration: e.target.value as AccelerationPolicy })
                    }
                  >
                    <option value="hardware_required">Hardware Required (WHPX / KVM)</option>
                    <option value="allow_software_fallback">Allow Software TCG Fallback</option>
                  </select>
                </div>
              </div>

              <div className="row-wrap" style={{ gap: 20, paddingTop: 4 }}>
                <label className="row" style={{ cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    disabled={isRunning}
                    checked={draft.tpm.enabled}
                    onChange={(e) =>
                      setDraft({ ...draft, tpm: { ...draft.tpm, enabled: e.target.checked } })
                    }
                  />
                  <span>Virtual TPM 2.0</span>
                </label>
                <label className="row" style={{ cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    disabled={isRunning}
                    checked={draft.audio_enabled}
                    onChange={(e) => setDraft({ ...draft, audio_enabled: e.target.checked })}
                  />
                  <span>Sound Card (DirectSound HDA)</span>
                </label>
                <label className="row" style={{ cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    disabled={isRunning}
                    checked={draft.guest_agent_enabled}
                    onChange={(e) => setDraft({ ...draft, guest_agent_enabled: e.target.checked })}
                  />
                  <span>Guest Agents (qemu-vdagent clipboard + QGA IP/telemetry)</span>
                </label>
                <label className="row" style={{ cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    disabled={isRunning}
                    checked={draft.serial_console_enabled}
                    onChange={(e) =>
                      setDraft({ ...draft, serial_console_enabled: e.target.checked })
                    }
                  />
                  <span>Virtual Serial Console (ttyS0)</span>
                </label>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: Storage & ISOs */}
        {tab === "storage" && (
          <div className="stack">
            <div className="card stack">
              <h2 className="card-title">Virtual Optical Drives (ISO Images)</h2>
              <div className="field">
                <label>Primary ISO (OS Installer)</label>
                <div className="row">
                  <input
                    className="input mono"
                    disabled={isRunning}
                    value={draft.iso_path ?? ""}
                    onChange={(e) =>
                      setDraft({ ...draft, iso_path: e.target.value.trim() || null })
                    }
                    placeholder="Empty drive"
                  />
                  <button
                    className="btn"
                    disabled={isRunning}
                    onClick={async () => {
                      const p = await api.pickIsoFile();
                      if (p) setDraft({ ...draft, iso_path: p });
                    }}
                  >
                    <FolderOpen size={14} /> Browse
                  </button>
                </div>
              </div>
              <div className="field">
                <label>Secondary ISO (Optional — e.g., Fedora virtio-win Windows Drivers)</label>
                <div className="row">
                  <input
                    className="input mono"
                    disabled={isRunning}
                    value={draft.secondary_iso_path ?? ""}
                    onChange={(e) =>
                      setDraft({ ...draft, secondary_iso_path: e.target.value.trim() || null })
                    }
                    placeholder="Empty drive"
                  />
                  <button
                    className="btn"
                    disabled={isRunning}
                    onClick={async () => {
                      const p = await api.pickIsoFile();
                      if (p) setDraft({ ...draft, secondary_iso_path: p });
                    }}
                  >
                    <FolderOpen size={14} /> Browse
                  </button>
                </div>
              </div>
            </div>

            <div className="two-col">
              <div className="card stack">
                <h2 className="card-title">Primary QCOW2 Virtual Disk</h2>
                {draft.disks[0] && (
                  <div className="field">
                    <label>Disk Controller</label>
                    <select
                      className="select"
                      disabled={isRunning}
                      value={draft.disks[0].bus}
                      onChange={(e) => {
                        const disks = [...draft.disks];
                        disks[0] = { ...disks[0], bus: e.target.value as DiskBus };
                        setDraft({ ...draft, disks });
                      }}
                    >
                      <option value="virtio_blk">VirtIO Block (Fastest for Linux)</option>
                      <option value="virtio_scsi">VirtIO SCSI (TRIM support)</option>
                      <option value="sata">AHCI SATA (Best for Windows Installers)</option>
                      <option value="ide">Legacy IDE</option>
                    </select>
                  </div>
                )}

                <div className="row-wrap">
                  <button className="btn btn-sm" onClick={handleInspectDisk}>
                    <HardDrive size={13} /> Inspect Usage
                  </button>
                  <button className="btn btn-sm" disabled={isRunning} onClick={handleCheckDisk}>
                    <CheckCircle2 size={13} /> Verify Health
                  </button>
                </div>

                <div className="row">
                  <input
                    className="input mono"
                    type="number"
                    style={{ width: 100 }}
                    disabled={isRunning}
                    value={growGb}
                    onChange={(e) => setGrowGb(Number(e.target.value) || 0)}
                  />
                  <button className="btn btn-sm" disabled={isRunning} onClick={handleResizeDisk}>
                    Expand Capacity (GiB)
                  </button>
                </div>

                {diskInfo && (
                  <div className="banner banner-info mono" style={{ fontSize: 12 }}>
                    {diskInfo.format.toUpperCase()} · Used {formatBytes(diskInfo.actual_size_bytes)}{" "}
                    of {formatBytes(diskInfo.virtual_size_bytes)}
                  </div>
                )}
                {diskCheck && (
                  <div
                    className={`banner ${diskCheck.healthy ? "banner-success" : "banner-danger"}`}
                  >
                    {diskCheck.summary}
                  </div>
                )}

                <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 12 }}>
                  <div style={{ fontWeight: 600, fontSize: 13.5, marginBottom: 8 }}>
                    All Virtual Disks ({draft.disks.length})
                  </div>
                  <div className="stack" style={{ gap: 6, marginBottom: 10 }}>
                    {draft.disks.map((d, idx) => (
                      <div
                        key={d.id}
                        className="row"
                        style={{
                          justifyContent: "space-between",
                          padding: "7px 10px",
                          background: "var(--bg-input)",
                          borderRadius: 6,
                          fontSize: 12,
                        }}
                      >
                        <div>
                          <strong className="mono">{d.id}</strong> · {d.size_gb} GiB · {d.bus}
                          {d.backing_file && (
                            <span className="badge badge-info" style={{ marginLeft: 6 }}>
                              Linked Clone
                            </span>
                          )}
                        </div>
                        {idx > 0 && (
                          <button
                            className="btn btn-sm btn-danger"
                            disabled={isRunning}
                            onClick={async () => {
                              try {
                                const updated = await api.removeVmDisk(draft.id, d.id, true);
                                setDraft((prev) =>
                                  prev ? { ...prev, disks: updated.config.disks } : prev
                                );
                                await onRefreshVms();
                                notify("info", `Removed disk ${d.id}.`);
                              } catch (err) {
                                notify("error", String(err));
                              }
                            }}
                          >
                            <Trash2 size={12} /> Remove
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                  <div className="row-wrap" style={{ gap: 6 }}>
                    <input
                      className="input mono"
                      type="number"
                      min={1}
                      max={4096}
                      style={{ width: 82 }}
                      disabled={isRunning}
                      value={newDiskGb}
                      onChange={(e) => setNewDiskGb(Number(e.target.value) || 10)}
                    />
                    <select
                      className="select"
                      style={{ width: 140 }}
                      disabled={isRunning}
                      value={newDiskBus}
                      onChange={(e) => setNewDiskBus(e.target.value as DiskBus)}
                    >
                      <option value="virtio_blk">VirtIO Block</option>
                      <option value="sata">SATA AHCI</option>
                      <option value="virtio_scsi">VirtIO SCSI</option>
                    </select>
                    <button
                      className="btn btn-sm btn-primary"
                      disabled={isRunning || draft.disks.length >= 6}
                      onClick={async () => {
                        try {
                          const updated = await api.addVmDisk(draft.id, newDiskGb, newDiskBus);
                          setDraft((prev) =>
                            prev ? { ...prev, disks: updated.config.disks } : prev
                          );
                          await onRefreshVms();
                          notify("success", `Attached new ${newDiskGb} GiB secondary disk.`);
                        } catch (err) {
                          notify("error", String(err));
                        }
                      }}
                    >
                      <Plus size={13} /> Add Secondary Disk
                    </button>
                  </div>
                </div>
              </div>

              <div className="card stack">
                <h2 className="card-title">Boot Order Priority</h2>
                <p className="card-desc" style={{ marginTop: -8 }}>
                  Put CD-ROM first when installing from an ISO.
                </p>
                <div className="stack" style={{ gap: 8 }}>
                  {draft.boot_order.map((dev: BootDevice, idx: number) => (
                    <div
                      key={dev}
                      className="row"
                      style={{
                        justifyContent: "space-between",
                        padding: "9px 12px",
                        background: "var(--bg-input)",
                        border: "1px solid var(--border-subtle)",
                        borderRadius: "var(--radius-sm)",
                      }}
                    >
                      <span style={{ fontWeight: 500 }}>
                        {idx + 1}.{" "}
                        {dev === "disk"
                          ? "Hard Disk"
                          : dev === "cdrom"
                          ? "CD / ISO Image"
                          : "Network (PXE)"}
                      </span>
                      <div className="row">
                        <button
                          className="btn btn-sm btn-icon"
                          disabled={isRunning || idx === 0}
                          onClick={() => moveBoot(idx, -1)}
                        >
                          <ArrowUp size={13} />
                        </button>
                        <button
                          className="btn btn-sm btn-icon"
                          disabled={isRunning || idx === draft.boot_order.length - 1}
                          onClick={() => moveBoot(idx, 1)}
                        >
                          <ArrowDown size={13} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: Display & Input */}
        {tab === "display" && (
          <div className="card stack">
            <div className="form-grid">
              <div className="field">
                <label>Graphics Adapter</label>
                <select
                  className="select"
                  disabled={isRunning}
                  value={draft.display.adapter}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      display: { ...draft.display, adapter: e.target.value as DisplayAdapterModel },
                    })
                  }
                >
                  <option value="virtio_vga">virtio-vga (Best — Auto-Resize & QHD/4K)</option>
                  <option value="virtio_gpu_pci">virtio-gpu-pci</option>
                  <option value="std_vga">Standard VGA (Legacy Compatibility)</option>
                  <option value="bochs_display">Bochs Display</option>
                </select>
              </div>
              <div className="field">
                <label>Viewer Mode</label>
                <select
                  className="select"
                  disabled={isRunning}
                  value={draft.display.transport}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      display: {
                        ...draft.display,
                        transport: e.target.value as DisplayTransportMode,
                      },
                    })
                  }
                >
                  <option value="embedded_vnc_ws">Built-in IronBox Console (Recommended)</option>
                  <option value="external_sdl">Separate Native SDL2 Window</option>
                  <option value="external_spice">External SPICE Viewer (remote-viewer)</option>
                </select>
              </div>
              <div className="field">
                <label>Default Scaling</label>
                <select
                  className="select"
                  disabled={isRunning}
                  value={draft.display.scaling}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      display: { ...draft.display, scaling: e.target.value as DisplayScalingMode },
                    })
                  }
                >
                  <option value="auto_resize_guest">Auto-Fit Guest to Window</option>
                  <option value="native_one_to_one">Sharp 1:1 Native Pixels</option>
                  <option value="fit_aspect">Scale to Fit</option>
                </select>
              </div>
              <div className="field">
                <label>Mouse & Keyboard Release Shortcut</label>
                <select
                  className="select"
                  disabled={isRunning}
                  value={draft.display.input_release_shortcut}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      display: { ...draft.display, input_release_shortcut: e.target.value },
                    })
                  }
                >
                  <option value="Ctrl+Alt+G">Ctrl + Alt + G</option>
                  <option value="RightCtrl">Right Ctrl</option>
                  <option value="RightAlt">Right Alt</option>
                  <option value="Ctrl+Shift+R">Ctrl + Shift + R</option>
                </select>
              </div>
              <div className="field">
                <label>Virtual Monitor Outputs (virtio-vga)</label>
                <select
                  className="select"
                  disabled={isRunning}
                  value={draft.display.monitor_count ?? 1}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      display: { ...draft.display, monitor_count: Number(e.target.value) || 1 },
                    })
                  }
                >
                  <option value={1}>1 Display (Default)</option>
                  <option value={2}>2 Displays (Dual Monitor)</option>
                  <option value={3}>3 Displays</option>
                  <option value={4}>4 Displays</option>
                </select>
              </div>
              <div className="field">
                <label>Default Boot Resolution (EDID Initial Mode)</label>
                <div className="row" style={{ gap: 6 }}>
                  <select
                    className="select"
                    style={{ flex: 1 }}
                    disabled={isRunning}
                    value={
                      RESOLUTION_PRESETS.some(
                        (p) =>
                          p.width === draft.display.default_width &&
                          p.height === draft.display.default_height
                      )
                        ? `${draft.display.default_width}x${draft.display.default_height}`
                        : "custom"
                    }
                    onChange={(e) => {
                      if (e.target.value === "custom") return;
                      const [w, h] = e.target.value.split("x").map(Number);
                      setDraft({
                        ...draft,
                        display: { ...draft.display, default_width: w, default_height: h },
                      });
                    }}
                  >
                    {RESOLUTION_PRESETS.map((p) => (
                      <option key={`${p.width}x${p.height}`} value={`${p.width}x${p.height}`}>
                        {p.width} × {p.height} ({p.label})
                      </option>
                    ))}
                    <option value="custom">
                      Custom ({draft.display.default_width} × {draft.display.default_height})
                    </option>
                  </select>
                  <input
                    className="input mono"
                    type="number"
                    min={640}
                    max={5120}
                    step={8}
                    style={{ width: 84 }}
                    disabled={isRunning}
                    value={draft.display.default_width}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        display: {
                          ...draft.display,
                          default_width: Number(e.target.value) || 1920,
                        },
                      })
                    }
                    onBlur={() => {
                      const aligned = alignResolutionForVirtio(
                        draft.display.default_width,
                        draft.display.default_height
                      );
                      setDraft({
                        ...draft,
                        display: {
                          ...draft.display,
                          default_width: aligned.width,
                          default_height: aligned.height,
                        },
                      });
                    }}
                    title="Boot width (aligned to multiple of 8 for EDID/Xorg)"
                  />
                  <span style={{ color: "var(--text-muted)" }}>×</span>
                  <input
                    className="input mono"
                    type="number"
                    min={480}
                    max={2880}
                    step={2}
                    style={{ width: 84 }}
                    disabled={isRunning}
                    value={draft.display.default_height}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        display: {
                          ...draft.display,
                          default_height: Number(e.target.value) || 1080,
                        },
                      })
                    }
                    onBlur={() => {
                      const aligned = alignResolutionForVirtio(
                        draft.display.default_width,
                        draft.display.default_height
                      );
                      setDraft({
                        ...draft,
                        display: {
                          ...draft.display,
                          default_width: aligned.width,
                          default_height: aligned.height,
                        },
                      });
                    }}
                    title="Boot height (aligned to even pixels)"
                  />
                </div>
              </div>
            </div>

            <div className="row-wrap" style={{ gap: 20 }}>
              <label
                className="row"
                style={{ cursor: "pointer" }}
                title="OFF (Recommended for Linux / Kali XFCE): sends logical 1x pixels matching Windows DPI so fonts stay readable. ON: sends native physical monitor pixels (best when guest OS uses 150%-200% scaling)."
              >
                <input
                  type="checkbox"
                  disabled={isRunning}
                  checked={draft.display.hidpi_enabled}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      display: { ...draft.display, hidpi_enabled: e.target.checked },
                    })
                  }
                />
                <span>Native Physical HiDPI Pixels (leave OFF for readable 1× Linux/Kali scaling)</span>
              </label>
              <label className="row" style={{ cursor: "pointer" }}>
                <input
                  type="checkbox"
                  disabled={isRunning}
                  checked={draft.display.clipboard_enabled}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      display: { ...draft.display, clipboard_enabled: e.target.checked },
                    })
                  }
                />
                <span>Shared Clipboard (qemu-vdagent)</span>
              </label>
              <label
                className="row"
                style={{
                  cursor: diagnostics?.qemu.virgl_3d_supported ? "pointer" : "not-allowed",
                  opacity: diagnostics?.qemu.virgl_3d_supported ? 1 : 0.6,
                }}
                title="VirGL 3D requires Linux KVM + /dev/dri/renderD128; Windows WHPX runs 2D display output"
              >
                <input
                  type="checkbox"
                  disabled={isRunning || !diagnostics?.qemu.virgl_3d_supported}
                  checked={draft.display.enable_3d_acceleration}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      display: { ...draft.display, enable_3d_acceleration: e.target.checked },
                    })
                  }
                />
                <span>
                  VirGL 3D {diagnostics?.qemu.virgl_3d_supported ? "(Linux KVM)" : "(Linux KVM Only)"}
                </span>
              </label>
            </div>

            {["windows10", "windows11", "windows_server"].includes(draft.os_profile) && (
              <div className="banner banner-info" style={{ alignItems: "center" }}>
                <div style={{ flex: 1, fontSize: 13 }}>
                  <strong>Tip for Windows Guests:</strong> Enable localhost-only RDP to connect
                  with Windows Remote Desktop (<span className="mono">mstsc.exe</span>) for fluid 60
                  FPS resizing and audio over <span className="mono">127.0.0.1:33890</span>.
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={isRunning}
                  onClick={async () => {
                    try {
                      const updated = await api.enableLocalhostRdp(draft.id, 33890);
                      setDraft((prev) =>
                        prev ? { ...prev, nics: updated.config.nics } : prev
                      );
                      await onRefreshVms();
                      notify(
                        "success",
                        "Enabled localhost RDP forward (127.0.0.1:33890 -> guest:3389)."
                      );
                    } catch (err) {
                      notify("error", String(err));
                    }
                  }}
                >
                  Enable Localhost RDP
                </button>
              </div>
            )}
          </div>
        )}

        {/* TAB 4: Networking */}
        {tab === "network" && (
          <div className="card stack">
            <div className="card-header" style={{ marginBottom: 0 }}>
              <div>
                <h2 className="card-title">Virtual Network Adapters</h2>
                <p className="card-desc">
                  Attach multiple adapters to combine internet NAT and air-gapped lab networks.
                </p>
              </div>
              <button
                className="btn btn-sm"
                disabled={isRunning || draft.nics.length >= 8}
                onClick={addNic}
              >
                <Plus size={14} /> Add Adapter
              </button>
            </div>

            {draft.nics.map((nic, idx) => (
              <div
                key={nic.id}
                style={{
                  padding: 14,
                  background: "var(--bg-input)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: "var(--radius-md)",
                }}
              >
                <div className="form-grid">
                  <div className="field">
                    <label>Connection Mode ({nic.id})</label>
                    <select
                      className="select"
                      disabled={isRunning}
                      value={nic.mode}
                      onChange={(e) => {
                        const mode = e.target.value as NetworkMode;
                        const matchingNet = networks.find((n) => n.mode === mode)?.id ?? null;
                        const nics = [...draft.nics];
                        nics[idx] = {
                          ...nic,
                          mode,
                          network_id: mode === "bridged" || mode === "disconnected" ? null : matchingNet,
                        };
                        setDraft({ ...draft, nics });
                      }}
                    >
                      <option value="nat">Internet Access (NAT)</option>
                      <option value="isolated">Air-Gapped Security Lab</option>
                      <option value="bridged">Bridged (TAP-Windows)</option>
                      <option value="disconnected">Cable Unplugged</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>Hardware Model</label>
                    <select
                      className="select"
                      disabled={isRunning}
                      value={nic.nic_model}
                      onChange={(e) => {
                        const nics = [...draft.nics];
                        nics[idx] = { ...nic, nic_model: e.target.value as NicModel };
                        setDraft({ ...draft, nics });
                      }}
                    >
                      <option value="virtio_net">VirtIO Net (Fastest)</option>
                      <option value="e1000e">Intel e1000e (Windows Built-in Driver)</option>
                      <option value="rtl8139">Realtek RTL8139 (Legacy)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>
                      {nic.mode === "bridged" ? "TAP Adapter Name" : "Virtual Network"}
                    </label>
                    {nic.mode === "bridged" ? (
                      <input
                        className="input mono"
                        disabled={isRunning}
                        value={nic.bridge_interface ?? ""}
                        placeholder="e.g., IronBoxTap0"
                        onChange={(e) => {
                          const nics = [...draft.nics];
                          nics[idx] = { ...nic, bridge_interface: e.target.value || null };
                          setDraft({ ...draft, nics });
                        }}
                      />
                    ) : (
                      <select
                        className="select"
                        disabled={isRunning || nic.mode === "disconnected"}
                        value={nic.network_id ?? ""}
                        onChange={(e) => {
                          const nics = [...draft.nics];
                          nics[idx] = { ...nic, network_id: e.target.value || null };
                          setDraft({ ...draft, nics });
                        }}
                      >
                        {networks
                          .filter((n) => n.mode === nic.mode)
                          .map((n) => (
                            <option key={n.id} value={n.id}>
                              {n.name}
                            </option>
                          ))}
                      </select>
                    )}
                  </div>
                  <div className="field">
                    <label>MAC Address</label>
                    <div className="row">
                      <input
                        className="input mono"
                        disabled={isRunning}
                        value={nic.mac_address}
                        onChange={(e) => {
                          const nics = [...draft.nics];
                          nics[idx] = { ...nic, mac_address: e.target.value };
                          setDraft({ ...draft, nics });
                        }}
                      />
                      <button
                        className="btn btn-sm btn-ghost btn-icon"
                        style={{ color: "var(--rose)" }}
                        disabled={isRunning}
                        onClick={() =>
                          setDraft({ ...draft, nics: draft.nics.filter((_, i) => i !== idx) })
                        }
                        title="Remove adapter"
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                </div>

                {/* Loopback-Only Port Forwarding Table for NAT Adapters */}
                {nic.mode === "nat" && (
                  <div
                    style={{
                      marginTop: 12,
                      paddingTop: 12,
                      borderTop: "1px solid var(--border-subtle)",
                    }}
                  >
                    <div style={{ fontSize: 12.5, fontWeight: 600, marginBottom: 8 }}>
                      Loopback Port Forwarding (127.0.0.1 only — safe from LAN exposure)
                    </div>
                    {nic.port_forwards.length > 0 && (
                      <div className="stack" style={{ gap: 6, marginBottom: 8 }}>
                        {nic.port_forwards.map((pf: PortForwardRule) => (
                          <div
                            key={pf.id}
                            className="row"
                            style={{
                              justifyContent: "space-between",
                              padding: "6px 10px",
                              borderRadius: 6,
                              background: "var(--bg-surface)",
                              fontSize: 12,
                            }}
                          >
                            <span className="mono">
                              <strong>{pf.label}</strong> ({pf.protocol.toUpperCase()}) 127.0.0.1:
                              {pf.host_port} → guest:{pf.guest_port}
                            </span>
                            <button
                              className="btn btn-sm btn-ghost btn-icon"
                              style={{ color: "var(--rose)" }}
                              disabled={isRunning}
                              onClick={() => {
                                const nics = [...draft.nics];
                                nics[idx] = {
                                  ...nic,
                                  port_forwards: nic.port_forwards.filter((r) => r.id !== pf.id),
                                };
                                setDraft({ ...draft, nics });
                              }}
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                    <div className="row-wrap" style={{ gap: 6 }}>
                      <input
                        className="input"
                        style={{ width: 115 }}
                        disabled={isRunning}
                        placeholder="Label (SSH)"
                        value={pfLabel}
                        onChange={(e) => setPfLabel(e.target.value)}
                      />
                      <select
                        className="select"
                        style={{ width: 82 }}
                        disabled={isRunning}
                        value={pfProto}
                        onChange={(e) => setPfProto(e.target.value)}
                      >
                        <option value="tcp">TCP</option>
                        <option value="udp">UDP</option>
                      </select>
                      <input
                        className="input mono"
                        type="number"
                        style={{ width: 100 }}
                        disabled={isRunning}
                        placeholder="Host Port"
                        value={pfHostPort}
                        onChange={(e) => setPfHostPort(Number(e.target.value) || 2222)}
                      />
                      <span style={{ fontSize: 12, color: "var(--text-muted)" }}>→</span>
                      <input
                        className="input mono"
                        type="number"
                        style={{ width: 95 }}
                        disabled={isRunning}
                        placeholder="Guest Port"
                        value={pfGuestPort}
                        onChange={(e) => setPfGuestPort(Number(e.target.value) || 22)}
                      />
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={
                          isRunning ||
                          pfHostPort < 1024 ||
                          pfHostPort > 65535 ||
                          pfGuestPort < 1 ||
                          pfGuestPort > 65535
                        }
                        onClick={() => {
                          const dup = draft.nics.some((n) =>
                            n.port_forwards.some(
                              (r) =>
                                r.protocol.toLowerCase() === pfProto.toLowerCase() &&
                                r.host_port === pfHostPort
                            )
                          );
                          if (dup) {
                            notify(
                              "error",
                              `Host port ${pfProto.toUpperCase()}:${pfHostPort} is already forwarded on this VM.`
                            );
                            return;
                          }
                          const nics = [...draft.nics];
                          nics[idx] = {
                            ...nic,
                            port_forwards: [
                              ...nic.port_forwards,
                              {
                                id: `pf-${Date.now()}`,
                                label: pfLabel.trim() || "Forward",
                                protocol: pfProto,
                                host_ip: "127.0.0.1",
                                host_port: pfHostPort,
                                guest_port: pfGuestPort,
                              },
                            ],
                          };
                          setDraft({ ...draft, nics });
                        }}
                      >
                        <Plus size={12} /> Add Rule
                      </button>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {/* TAB 5: Shared Folders & USB Passthrough */}
        {tab === "shares_usb" && (
          <div className="stack">
            <div className="card stack">
              <div>
                <h2 className="card-title">Host ↔ Guest Shared Folders (WebDAV over 127.0.0.1)</h2>
                <p className="card-desc">
                  Share Windows folders cleanly into Linux or Windows guests with zero admin rights.
                  Accessible inside NAT guests via <span className="mono">http://10.0.2.2:&lt;port&gt;/</span>{" "}
                  and <span className="mono">dav://10.0.2.2:&lt;port&gt;/&lt;name&gt;</span>.
                </p>
              </div>

              {(draft.shared_folders ?? []).map((sf) => (
                <div
                  key={sf.id}
                  className="row"
                  style={{
                    justifyContent: "space-between",
                    padding: "9px 12px",
                    background: "var(--bg-input)",
                    borderRadius: "var(--radius-sm)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  <div>
                    <strong className="mono">{sf.name}</strong>{" "}
                    <span className={`badge ${sf.read_only ? "badge-warn" : "badge-running"}`}>
                      {sf.read_only ? "Read-Only" : "Read / Write"}
                    </span>
                    <div className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                      {sf.host_path}
                    </div>
                  </div>
                  <button
                    className="btn btn-sm btn-danger"
                    disabled={isRunning}
                    onClick={() =>
                      setDraft({
                        ...draft,
                        shared_folders: (draft.shared_folders ?? []).filter((x) => x.id !== sf.id),
                      })
                    }
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))}

              <div className="form-grid">
                <div className="field">
                  <label>Share Name</label>
                  <input
                    className="input mono"
                    disabled={isRunning}
                    value={newShareName}
                    onChange={(e) => setNewShareName(e.target.value)}
                    placeholder="downloads"
                  />
                </div>
                <div className="field">
                  <label>Host Directory</label>
                  <div className="row">
                    <input
                      className="input mono"
                      disabled={isRunning}
                      value={newSharePath}
                      onChange={(e) => setNewSharePath(e.target.value)}
                      placeholder="C:\Users\...\Downloads"
                    />
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={isRunning}
                      onClick={async () => {
                        const d = await api.pickDirectory("Select Host Folder to Share with Guest");
                        if (d) setNewSharePath(d);
                      }}
                    >
                      <FolderOpen size={13} /> Browse
                    </button>
                  </div>
                </div>
              </div>
              <div className="row-wrap" style={{ justifyContent: "space-between" }}>
                <label className="row" style={{ cursor: "pointer", fontSize: 13 }}>
                  <input
                    type="checkbox"
                    disabled={isRunning}
                    checked={newShareRo}
                    onChange={(e) => setNewShareRo(e.target.checked)}
                  />
                  <span>Read-only (guest can download files, cannot modify host folder)</span>
                </label>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={isRunning || !newShareName.trim() || !newSharePath.trim()}
                  onClick={() => {
                    const sanitizedName = newShareName
                      .trim()
                      .replace(/[^a-zA-Z0-9._-]+/g, "-")
                      .replace(/^\.+/, "");
                    if (!sanitizedName) {
                      notify("error", "Share name must contain letters or digits (e.g. downloads).");
                      return;
                    }
                    setDraft({
                      ...draft,
                      shared_folders: [
                        ...(draft.shared_folders ?? []),
                        {
                          id: `sf-${Date.now()}`,
                          name: sanitizedName,
                          host_path: newSharePath.trim(),
                          read_only: newShareRo,
                          auto_mount: true,
                        },
                      ],
                    });
                    setNewSharePath("");
                  }}
                >
                  <Plus size={13} /> Add Shared Folder
                </button>
              </div>
            </div>

            <div className="card stack">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <div>
                  <h2 className="card-title">USB Auto-Attach Devices (Boot-Time XHCI Passthrough)</h2>
                  <p className="card-desc">
                    Automatically pass specific host USB devices (Wi-Fi adapters, YubiKeys, flash
                    drives) into this VM on boot. Live hot-plug is also available in the Display
                    Console.
                  </p>
                </div>
                <Usb size={18} color="var(--accent)" />
              </div>

              {(draft.usb_devices ?? []).map((u) => (
                <div
                  key={u.id}
                  className="row"
                  style={{
                    justifyContent: "space-between",
                    padding: "8px 12px",
                    background: "var(--bg-input)",
                    borderRadius: 6,
                    fontSize: 12.5,
                  }}
                >
                  <span>
                    <strong>{u.label}</strong>{" "}
                    <span className="mono" style={{ color: "var(--text-muted)" }}>
                      ({u.vendor_id}:{u.product_id})
                    </span>
                  </span>
                  <button
                    className="btn btn-sm btn-danger"
                    disabled={isRunning}
                    onClick={() =>
                      setDraft({
                        ...draft,
                        usb_devices: (draft.usb_devices ?? []).filter((x) => x.id !== u.id),
                      })
                    }
                  >
                    <Trash2 size={12} />
                  </button>
                </div>
              ))}

              {hostUsb.length > 0 && (
                <div className="stack" style={{ gap: 6 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text-secondary)" }}>
                    Detected Host USB Devices
                  </div>
                  <div className="row-wrap" style={{ gap: 6 }}>
                    {hostUsb.map((dev) => (
                      <button
                        key={`${dev.vendor_id}:${dev.product_id}`}
                        type="button"
                        className="btn btn-sm"
                        disabled={isRunning}
                        onClick={() => {
                          if (
                            (draft.usb_devices ?? []).some(
                              (x) =>
                                x.vendor_id === dev.vendor_id && x.product_id === dev.product_id
                            )
                          ) {
                            return;
                          }
                          setDraft({
                            ...draft,
                            usb_devices: [
                              ...(draft.usb_devices ?? []),
                              {
                                id: `usb-${dev.vendor_id}-${dev.product_id}`,
                                vendor_id: dev.vendor_id,
                                product_id: dev.product_id,
                                label: dev.name,
                              },
                            ],
                          });
                        }}
                      >
                        <Plus size={12} /> {dev.name} ({dev.vendor_id}:{dev.product_id})
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
