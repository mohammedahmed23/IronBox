import { useState } from "react";
import { AlertTriangle, FolderOpen, HardDrive, Info, ShieldCheck } from "lucide-react";
import { api } from "../api/client";
import type {
  DiskBus,
  FirmwareMode,
  ImportSourcePreview,
  ImportVmRequest,
  OsGuestProfileId,
} from "../api/types";
import { formatBytes, formatRamMb } from "../utils/format";

interface ImportVmModalProps {
  onClose: () => void;
  onImport: (req: ImportVmRequest) => Promise<void>;
}

const OS_OPTIONS: { id: OsGuestProfileId; label: string }[] = [
  { id: "ubuntu", label: "Ubuntu Desktop / Server" },
  { id: "kali_linux", label: "Kali Linux" },
  { id: "debian", label: "Debian" },
  { id: "fedora", label: "Fedora Workstation" },
  { id: "arch_linux", label: "Arch Linux" },
  { id: "parrot_os", label: "Parrot OS" },
  { id: "windows11", label: "Windows 11" },
  { id: "windows10", label: "Windows 10" },
  { id: "windows_server", label: "Windows Server" },
  { id: "custom_linux", label: "Custom Linux" },
  { id: "custom_other", label: "Custom OS" },
];

export function ImportVmModal({ onClose, onImport }: ImportVmModalProps) {
  const [sourcePath, setSourcePath] = useState("");
  const [preview, setPreview] = useState<ImportSourcePreview | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [diskPath, setDiskPath] = useState("");
  const [osProfile, setOsProfile] = useState<OsGuestProfileId>("ubuntu");
  const [vcpus, setVcpus] = useState(4);
  const [ramMb, setRamMb] = useState(4096);
  const [firmware, setFirmware] = useState<FirmwareMode>("bios");
  const [diskBus, setDiskBus] = useState<DiskBus>("sata");
  const [enableTpm, setEnableTpm] = useState(false);
  const [rtcLocaltime, setRtcLocaltime] = useState(false);
  const [includeIsolatedAdapter, setIncludeIsolatedAdapter] = useState(false);

  async function inspectPath(path: string) {
    if (!path.trim()) return;
    setInspecting(true);
    setError(null);
    try {
      const result = await api.inspectImportSource(path.trim());
      setPreview(result);
      setName(result.suggested_name);
      setDiskPath(result.primary_disk_path ?? "");
      setOsProfile(result.os_profile);
      setVcpus(result.vcpus);
      setRamMb(result.ram_mb);
      setFirmware(result.firmware);
      setDiskBus(result.disk_bus);
      setEnableTpm(result.tpm_enabled);
      setRtcLocaltime(result.rtc_localtime);
      setIncludeIsolatedAdapter(result.adapters.some((a) => a.mode === "isolated"));
    } catch (e) {
      setPreview(null);
      setError(String(e));
    } finally {
      setInspecting(false);
    }
  }

  async function handleBrowse() {
    const picked = await api.pickImportSourceFile();
    if (!picked) return;
    setSourcePath(picked);
    await inspectPath(picked);
  }

  async function handleSubmit() {
    if (!name.trim() || !diskPath.trim()) return;
    setImporting(true);
    setError(null);
    try {
      await onImport({
        name: name.trim(),
        source_disk_path: diskPath.trim(),
        os_profile: osProfile,
        vcpus,
        ram_mb: Math.max(256, Math.round(ramMb / 64) * 64),
        firmware,
        disk_bus: diskBus,
        enable_tpm: enableTpm,
        rtc_localtime: rtcLocaltime,
        include_isolated_adapter: includeIsolatedAdapter,
      });
      onClose();
    } catch (e) {
      setError(String(e));
      setImporting(false);
    }
  }

  return (
    <div className="modal-backdrop">
      <div
        className="modal-card stack"
        style={{ maxWidth: 640, maxHeight: "88vh", overflowY: "auto" }}
      >
        <div className="row" style={{ gap: 12 }}>
          <div
            style={{
              width: 40,
              height: 40,
              borderRadius: 10,
              background: "var(--accent-soft)",
              color: "var(--accent)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              flexShrink: 0,
            }}
          >
            <HardDrive size={20} />
          </div>
          <div>
            <h3 style={{ margin: 0, fontSize: 17.5 }}>Import VirtualBox, OVA/OVF, or Disk Image</h3>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
              Supports <span className="mono">.vbox</span>, <span className="mono">.ova</span>,{" "}
              <span className="mono">.ovf</span>, <span className="mono">.vdi</span>,{" "}
              <span className="mono">.vmdk</span>, <span className="mono">.vhd/.vhdx</span>, and{" "}
              <span className="mono">.qcow2</span>
            </div>
          </div>
        </div>

        <div className="banner banner-info" style={{ fontSize: 12.5 }}>
          <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 1 }} />
          <div>
            <strong>Safe non-destructive copy:</strong> IronBox reads your source disk read-only and
            converts it into an independent QCOW2 image inside IronBox&apos;s storage directory. Your
            original VirtualBox files are never modified.
          </div>
        </div>

        <div className="field">
          <label>Select .vbox, .ova/.ovf, or Virtual Disk</label>
          <div className="row" style={{ gap: 8 }}>
            <input
              className="input mono"
              style={{ flex: 1, fontSize: 12.5 }}
              placeholder="C:\Users\...\VirtualBox VMs\my-vm\my-vm.vbox"
              value={sourcePath}
              onChange={(e) => setSourcePath(e.target.value)}
              disabled={importing}
            />
            <button className="btn" onClick={handleBrowse} disabled={importing || inspecting}>
              <FolderOpen size={14} /> Browse
            </button>
            <button
              className="btn"
              onClick={() => inspectPath(sourcePath)}
              disabled={!sourcePath.trim() || inspecting || importing}
            >
              {inspecting ? "Reading..." : "Inspect"}
            </button>
          </div>
        </div>

        {error && (
          <div className="banner banner-danger" style={{ fontSize: 12.5 }}>
            <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
            <div>{error}</div>
          </div>
        )}

        {preview && (
          <div className="stack" style={{ gap: 14 }}>
            <div
              className="row-wrap"
              style={{
                padding: "10px 14px",
                borderRadius: "var(--radius-sm)",
                background: "var(--bg-input)",
                border: "1px solid var(--border-subtle)",
                justifyContent: "space-between",
                fontSize: 12.5,
              }}
            >
              <span>
                Source format:{" "}
                <strong className="mono">
                  {(preview.disk_format ?? "unknown").toUpperCase()}
                </strong>
              </span>
              <span>
                Copy size:{" "}
                <strong className="mono">
                  {preview.actual_size_bytes != null
                    ? formatBytes(preview.actual_size_bytes)
                    : "—"}
                </strong>
              </span>
              <span>
                Virtual capacity:{" "}
                <strong className="mono">
                  {preview.virtual_size_bytes != null
                    ? formatBytes(preview.virtual_size_bytes)
                    : "—"}
                </strong>
              </span>
            </div>

            {preview.warnings.map((w, idx) => (
              <div key={idx} className="banner banner-warn" style={{ fontSize: 12.5 }}>
                <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                <div>{w}</div>
              </div>
            ))}

            {preview.notes.length > 0 && (
              <div
                style={{
                  padding: "10px 12px",
                  borderRadius: "var(--radius-sm)",
                  background: "var(--bg-surface-elevated)",
                  border: "1px solid var(--border-subtle)",
                  fontSize: 12,
                  color: "var(--text-secondary)",
                }}
              >
                {preview.notes.map((n, idx) => (
                  <div key={idx} className="row" style={{ gap: 6, alignItems: "flex-start", marginBottom: idx + 1 < preview.notes.length ? 6 : 0 }}>
                    <Info size={13} style={{ flexShrink: 0, marginTop: 2, color: "var(--accent)" }} />
                    <span>{n}</span>
                  </div>
                ))}
              </div>
            )}

            <div className="form-grid">
              <div className="field">
                <label>Machine Name in IronBox</label>
                <input
                  className="input"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  disabled={importing}
                />
              </div>
              <div className="field">
                <label>Guest Operating System</label>
                <select
                  className="select"
                  value={osProfile}
                  onChange={(e) => setOsProfile(e.target.value as OsGuestProfileId)}
                  disabled={importing}
                >
                  {OS_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="form-grid">
              <div className="field">
                <label>CPU Cores ({vcpus})</label>
                <input
                  className="input"
                  type="number"
                  min={1}
                  max={64}
                  value={vcpus}
                  onChange={(e) => setVcpus(Math.max(1, Math.min(64, Number(e.target.value) || 1)))}
                  disabled={importing}
                />
              </div>
              <div className="field">
                <label>Memory ({formatRamMb(ramMb)})</label>
                <input
                  className="input"
                  type="number"
                  step={64}
                  min={256}
                  max={262144}
                  value={ramMb}
                  onChange={(e) => setRamMb(Number(e.target.value) || 2048)}
                  disabled={importing}
                />
              </div>
            </div>

            <div className="form-grid">
              <div className="field">
                <label>Firmware (Match Source VM)</label>
                <select
                  className="select"
                  value={firmware}
                  onChange={(e) => setFirmware(e.target.value as FirmwareMode)}
                  disabled={importing}
                >
                  <option value="bios">Legacy BIOS (MBR / GRUB)</option>
                  <option value="uefi">UEFI (GPT / EDK2)</option>
                  <option value="uefi_secure_boot">UEFI + Secure Boot</option>
                </select>
              </div>
              <div className="field">
                <label>Disk Controller</label>
                <select
                  className="select"
                  value={diskBus}
                  onChange={(e) => setDiskBus(e.target.value as DiskBus)}
                  disabled={importing}
                >
                  <option value="sata">SATA AHCI (Best VirtualBox Compatibility)</option>
                  <option value="virtio_blk">VirtIO Block (Fastest Linux I/O)</option>
                  <option value="virtio_scsi">VirtIO SCSI</option>
                  <option value="ide">Legacy IDE</option>
                </select>
              </div>
            </div>

            <div className="row-wrap" style={{ gap: 18 }}>
              <label className="row" style={{ gap: 8, fontSize: 13, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={includeIsolatedAdapter}
                  onChange={(e) => setIncludeIsolatedAdapter(e.target.checked)}
                  disabled={importing}
                />
                Include second Isolated Lab NIC (replaces VirtualBox Host-Only)
              </label>
              <label className="row" style={{ gap: 8, fontSize: 13, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={enableTpm}
                  onChange={(e) => setEnableTpm(e.target.checked)}
                  disabled={importing}
                />
                Virtual TPM 2.0
              </label>
            </div>
          </div>
        )}

        <div
          className="row"
          style={{
            justifyContent: "flex-end",
            gap: 8,
            borderTop: "1px solid var(--border-subtle)",
            paddingTop: 12,
          }}
        >
          <button className="btn btn-ghost" onClick={onClose} disabled={importing}>
            Cancel
          </button>
          <button
            className="btn btn-primary"
            disabled={!preview || !name.trim() || !diskPath.trim() || importing}
            onClick={handleSubmit}
          >
            {importing ? "Converting Disk to QCOW2 Copy..." : "Create QCOW2 Copy & Import"}
          </button>
        </div>
      </div>
    </div>
  );
}
