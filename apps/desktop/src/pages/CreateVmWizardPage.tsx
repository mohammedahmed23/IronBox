import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Disc,
  ExternalLink,
  FolderOpen,
  Globe,
  Shield,
  ShieldAlert,
  WifiOff,
} from "lucide-react";
import { api } from "../api/client";
import type {
  AccelerationPolicy,
  CreateVmRequest,
  FirmwareMode,
  GuestOsProfile,
  HostDiagnosticsReport,
  NetworkMode,
  OsGuestProfileId,
  VirtualNetwork,
} from "../api/types";
import { OsAvatar } from "../components/OsAvatar";
import { formatRamMb } from "../utils/format";

interface CreateVmWizardPageProps {
  profiles: GuestOsProfile[];
  networks: VirtualNetwork[];
  diagnostics: HostDiagnosticsReport | null;
  initialOs?: OsGuestProfileId | null;
  onCreate: (req: CreateVmRequest) => Promise<void>;
  onCancel: () => void;
}

const STEPS = [
  { num: 1, title: "Operating System" },
  { num: 2, title: "Name & ISO" },
  { num: 3, title: "Performance & Network" },
  { num: 4, title: "Review & Create" },
] as const;

export function CreateVmWizardPage({
  profiles,
  networks,
  diagnostics,
  initialOs,
  onCreate,
  onCancel,
}: CreateVmWizardPageProps) {
  const [step, setStep] = useState<number>(1);
  const [selectedOs, setSelectedOs] = useState<OsGuestProfileId>(initialOs ?? "kali_linux");
  const [name, setName] = useState("Kali Linux");
  const [nameEdited, setNameEdited] = useState(false);
  const lastAppliedOsRef = useRef<OsGuestProfileId | null>(null);
  const [description, setDescription] = useState("");
  const [isoPath, setIsoPath] = useState("");
  const [vcpus, setVcpus] = useState(4);
  const [ramMb, setRamMb] = useState(4096);
  const [diskSizeGb, setDiskSizeGb] = useState(45);
  const [firmware, setFirmware] = useState<FirmwareMode>("uefi");
  const [enableTpm, setEnableTpm] = useState(false);
  const [networkMode, setNetworkMode] = useState<NetworkMode>("nat");
  const [networkId, setNetworkId] = useState<string>("net-default-nat");
  const [acceleration, setAcceleration] = useState<AccelerationPolicy>("hardware_required");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (initialOs) setSelectedOs(initialOs);
  }, [initialOs]);

  const activeProfile = profiles.find((p) => p.id === selectedOs);

  useEffect(() => {
    if (!activeProfile) return;
    if (lastAppliedOsRef.current === selectedOs) return;
    lastAppliedOsRef.current = selectedOs;
    setVcpus(activeProfile.recommended_vcpus);
    setRamMb(activeProfile.recommended_ram_mb);
    setDiskSizeGb(activeProfile.recommended_disk_gb);
    setFirmware(activeProfile.default_firmware);
    setEnableTpm(activeProfile.requires_tpm);
    if (!nameEdited) {
      setName(activeProfile.name);
    }
  }, [selectedOs, activeProfile, nameEdited]);

  const maxHostCpus = Math.min(32, diagnostics?.host.logical_cpus ?? 16);
  const hostRamMb = diagnostics?.host.total_ram_mb ?? 16384;
  const maxSafeRamMb = Math.max(4096, Math.floor((hostRamMb * 0.75) / 1024) * 1024);
  const ramPct = Math.min(100, Math.round((ramMb / Math.max(1, hostRamMb)) * 100));

  async function handleBrowseIso() {
    const picked = await api.pickIsoFile();
    if (picked) setIsoPath(picked);
  }

  function applyPreset(preset: "light" | "balanced" | "power") {
    if (preset === "light") {
      setVcpus(Math.min(2, maxHostCpus));
      setRamMb(2048);
      setDiskSizeGb(32);
    } else if (preset === "balanced") {
      setVcpus(Math.min(4, maxHostCpus));
      setRamMb(4096);
      setDiskSizeGb(activeProfile?.recommended_disk_gb ?? 45);
    } else {
      setVcpus(Math.min(8, maxHostCpus));
      setRamMb(Math.min(8192, maxSafeRamMb));
      setDiskSizeGb(Math.max(80, activeProfile?.recommended_disk_gb ?? 80));
    }
  }

  async function handleCreate() {
    setBusy(true);
    try {
      await onCreate({
        name: name.trim(),
        description: description.trim() || undefined,
        os_profile: selectedOs,
        vcpus,
        ram_mb: ramMb,
        disk_size_gb: diskSizeGb,
        firmware,
        enable_tpm: enableTpm,
        iso_path: isoPath.trim() ? isoPath.trim() : null,
        network_mode: networkMode,
        network_id: networkId || null,
        acceleration,
      });
    } finally {
      setBusy(false);
    }
  }

  const securityProfiles = profiles.filter((p) =>
    ["kali_linux", "parrot_os"].includes(p.id)
  );
  const linuxProfiles = profiles.filter((p) =>
    ["ubuntu", "debian", "fedora", "arch_linux", "custom_linux"].includes(p.id)
  );
  const windowsProfiles = profiles.filter((p) =>
    ["windows11", "windows10", "windows_server", "custom_other"].includes(p.id)
  );

  const isoFileName = isoPath ? isoPath.split(/[\\/]/).pop() : null;

  return (
    <div className="page-scroll">
      <div className="page-container" style={{ maxWidth: 960 }}>
        <div className="page-header">
          <div>
            <h1 className="page-title">Create a New Virtual Machine</h1>
            <p className="page-subtitle">
              Guided setup — takes less than a minute and works with any standard OS ISO
            </p>
          </div>
          <button className="btn btn-ghost" onClick={onCancel}>
            Cancel
          </button>
        </div>

        {/* 4-Step Visual Stepper */}
        <div className="wizard-stepper">
          {STEPS.map((s) => {
            const isCurrent = step === s.num;
            const isDone = step > s.num;
            return (
              <button
                key={s.num}
                type="button"
                className={`step-pill ${isCurrent ? "current" : isDone ? "done" : ""}`}
                onClick={() => setStep(s.num)}
              >
                <span className="step-num">{isDone ? <Check size={13} /> : s.num}</span>
                <span style={{ fontSize: 13, fontWeight: 600 }}>{s.title}</span>
              </button>
            );
          })}
        </div>

        {/* STEP 1: Operating System */}
        {step === 1 && (
          <div className="stack">
            {[
              { title: "Security & Pentesting", items: securityProfiles },
              { title: "Linux Desktop & Server", items: linuxProfiles },
              { title: "Windows & Other Systems", items: windowsProfiles },
            ].map((group) =>
              group.items.length > 0 ? (
                <div key={group.title} className="card">
                  <h2 className="card-title" style={{ marginBottom: 12 }}>
                    {group.title}
                  </h2>
                  <div className="profile-grid">
                    {group.items.map((p) => (
                      <button
                        type="button"
                        key={p.id}
                        className={`profile-card ${selectedOs === p.id ? "selected" : ""}`}
                        onClick={() => setSelectedOs(p.id)}
                      >
                        <div className="row" style={{ gap: 11 }}>
                          <OsAvatar os={p.id} />
                          <div>
                            <div style={{ fontWeight: 600, fontSize: 14 }}>{p.name}</div>
                            <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                              {p.family}
                            </div>
                          </div>
                        </div>
                        <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                          {p.recommended_vcpus} CPU · {formatRamMb(p.recommended_ram_mb)} ·{" "}
                          {p.recommended_disk_gb} GiB
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              ) : null
            )}

            {activeProfile && (
              <div className="banner banner-info">
                <CheckCircle2 size={17} style={{ flexShrink: 0, marginTop: 2 }} />
                <div style={{ fontSize: 13 }}>
                  <strong>{activeProfile.name} tip:</strong> {activeProfile.guest_driver_notes}
                </div>
              </div>
            )}
          </div>
        )}

        {/* STEP 2: Name & ISO */}
        {step === 2 && (
          <div className="card stack">
            <div>
              <h2 className="card-title">Name your machine & attach an ISO</h2>
              <p className="card-desc">
                Choose a friendly name you will recognize, and pick your OS installer ISO file.
              </p>
            </div>

            <div className="form-grid">
              <div className="field">
                <label>Machine Name</label>
                <input
                  className="input"
                  required
                  maxLength={80}
                  value={name}
                  onChange={(e) => {
                    setNameEdited(true);
                    setName(e.target.value);
                  }}
                  placeholder="e.g., Kali Red Team Lab"
                  autoFocus
                />
              </div>
              <div className="field">
                <label>Short Note (Optional)</label>
                <input
                  className="input"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="e.g., Isolated pentest environment"
                />
              </div>
            </div>

            <div className="banner banner-info" style={{ alignItems: "center" }}>
              <Disc size={18} style={{ flexShrink: 0 }} />
              <div style={{ flex: 1, fontSize: 13 }}>
                <strong>Operating system ISOs are downloaded independently.</strong> IronBox creates
                a blank virtual hard drive — to install{" "}
                <strong>{activeProfile?.name ?? "your OS"}</strong>, download its official{" "}
                <span className="mono">.iso</span> installer file from the vendor first, then select
                it below.
              </div>
              {activeProfile?.official_download_url && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => api.openOfficialOsDownload(selectedOs).catch(() => {})}
                >
                  <ExternalLink size={13} /> Download {activeProfile.name} ISO
                </button>
              )}
            </div>

            <div className="field">
              <label>Installation ISO Image (Required to install an OS onto a new blank disk)</label>
              <div className="dropzone-card">
                <div className="row" style={{ gap: 14, minWidth: 0, flex: 1 }}>
                  <div
                    style={{
                      width: 46,
                      height: 46,
                      borderRadius: 12,
                      background: isoPath ? "var(--emerald-soft)" : "var(--accent-soft)",
                      color: isoPath ? "var(--emerald)" : "var(--accent)",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      flexShrink: 0,
                    }}
                  >
                    <Disc size={22} />
                  </div>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600, fontSize: 14 }}>
                      {isoFileName ?? "No ISO attached yet"}
                    </div>
                    <div
                      className={isoPath ? "mono" : ""}
                      style={{
                        fontSize: 12,
                        color: "var(--text-secondary)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {isoPath ||
                        "Choose a downloaded .iso file from your PC — or skip now and attach one before booting"}
                    </div>
                  </div>
                </div>
                <div className="row">
                  {isoPath && (
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() => setIsoPath("")}
                    >
                      Clear
                    </button>
                  )}
                  <button type="button" className="btn btn-primary" onClick={handleBrowseIso}>
                    <FolderOpen size={15} /> Browse ISO
                  </button>
                </div>
              </div>
              <input
                className="input mono"
                style={{ marginTop: 6, fontSize: 12.5 }}
                value={isoPath}
                onChange={(e) => setIsoPath(e.target.value)}
                placeholder="Or paste an ISO path, e.g., C:\Users\You\Downloads\ubuntu-24.04-desktop-amd64.iso"
              />
            </div>
          </div>
        )}

        {/* STEP 3: Performance & Networking */}
        {step === 3 && (
          <div className="stack">
            <div className="card stack">
              <div className="card-header" style={{ marginBottom: 4 }}>
                <div>
                  <h2 className="card-title">CPU, Memory & Disk Size</h2>
                  <p className="card-desc">
                    Virtual disks grow dynamically on demand — choosing 60 GiB only uses space as
                    you install files.
                  </p>
                </div>
                <div className="segmented">
                  <button type="button" onClick={() => applyPreset("light")}>
                    Light
                  </button>
                  <button type="button" onClick={() => applyPreset("balanced")}>
                    Balanced
                  </button>
                  <button type="button" onClick={() => applyPreset("power")}>
                    Powerhouse
                  </button>
                </div>
              </div>

              <div className="field">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <label>CPU Cores</label>
                  <span className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                    {vcpus} {vcpus === 1 ? "core" : "cores"} (Host has {maxHostCpus})
                  </span>
                </div>
                <input
                  type="range"
                  className="slider"
                  min={1}
                  max={maxHostCpus}
                  value={vcpus}
                  onChange={(e) => setVcpus(Number(e.target.value))}
                />
              </div>

              <div className="field">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <label>Memory (RAM)</label>
                  <span className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                    {formatRamMb(ramMb)} ({ramPct}% of your PC&apos;s {formatRamMb(hostRamMb)})
                  </span>
                </div>
                <input
                  type="range"
                  className="slider"
                  min={1024}
                  max={maxSafeRamMb}
                  step={512}
                  value={Math.min(ramMb, maxSafeRamMb)}
                  onChange={(e) => setRamMb(Number(e.target.value))}
                />
              </div>

              <div className="field">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <label>Virtual Disk Capacity</label>
                  <span className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                    {diskSizeGb} GiB (Thin QCOW2)
                  </span>
                </div>
                <input
                  type="range"
                  className="slider"
                  min={12}
                  max={256}
                  step={4}
                  value={Math.min(diskSizeGb, 256)}
                  onChange={(e) => setDiskSizeGb(Number(e.target.value))}
                />
              </div>
            </div>

            <div className="card stack">
              <div>
                <h2 className="card-title">Network & Security Isolation</h2>
                <p className="card-desc">Choose how this VM talks to the internet or other VMs.</p>
              </div>

              <div className="choice-card-grid">
                {[
                  {
                    mode: "nat" as NetworkMode,
                    icon: <Globe size={18} color="var(--accent)" />,
                    title: "Internet Access (NAT)",
                    desc: "Safe default. Guest can browse & update online, hidden behind host firewall.",
                  },
                  {
                    mode: "isolated" as NetworkMode,
                    icon: <Shield size={18} color="var(--emerald)" />,
                    title: "Air-Gapped Security Lab",
                    desc: "Private virtual switch with built-in DHCP. Zero packets leave your PC.",
                  },
                  {
                    mode: "disconnected" as NetworkMode,
                    icon: <WifiOff size={18} color="var(--text-muted)" />,
                    title: "Completely Offline",
                    desc: "Network cable unplugged for strict malware analysis or offline testing.",
                  },
                ].map((opt) => (
                  <button
                    key={opt.mode}
                    type="button"
                    className={`profile-card ${networkMode === opt.mode ? "selected" : ""}`}
                    onClick={() => {
                      setNetworkMode(opt.mode);
                      const matching = networks.find((n) => n.mode === opt.mode);
                      if (matching) setNetworkId(matching.id);
                    }}
                  >
                    <div className="row" style={{ gap: 9 }}>
                      {opt.icon}
                      <strong style={{ fontSize: 13.5 }}>{opt.title}</strong>
                    </div>
                    <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>{opt.desc}</span>
                  </button>
                ))}
              </div>

              <div>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  onClick={() => setShowAdvanced((v) => !v)}
                >
                  {showAdvanced ? "Hide" : "Show"} Firmware, TPM & Acceleration Options
                </button>
              </div>

              {showAdvanced && (
                <div className="form-grid" style={{ paddingTop: 6 }}>
                  <div className="field">
                    <label>Firmware</label>
                    <select
                      className="select"
                      value={firmware}
                      onChange={(e) => setFirmware(e.target.value as FirmwareMode)}
                    >
                      <option value="uefi">UEFI (Recommended)</option>
                      <option value="uefi_secure_boot">UEFI + Secure Boot (Windows 11)</option>
                      <option value="bios">Legacy BIOS</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>Virtual Network</label>
                    <select
                      className="select"
                      value={networkId}
                      onChange={(e) => setNetworkId(e.target.value)}
                      disabled={networkMode === "disconnected"}
                    >
                      {networks
                        .filter((n) => n.mode === networkMode)
                        .map((n) => (
                          <option key={n.id} value={n.id}>
                            {n.name} ({n.cidr})
                          </option>
                        ))}
                    </select>
                  </div>
                  <label className="row" style={{ cursor: "pointer", paddingTop: 8 }}>
                    <input
                      type="checkbox"
                      checked={enableTpm}
                      onChange={(e) => setEnableTpm(e.target.checked)}
                    />
                    <span>Enable Virtual TPM 2.0 (Windows 11)</span>
                  </label>
                  <label className="row" style={{ cursor: "pointer", paddingTop: 8 }}>
                    <input
                      type="checkbox"
                      checked={acceleration === "allow_software_fallback"}
                      onChange={(e) =>
                        setAcceleration(
                          e.target.checked ? "allow_software_fallback" : "hardware_required"
                        )
                      }
                    />
                    <span style={{ color: "var(--amber)" }}>Allow slow software fallback (TCG)</span>
                  </label>
                </div>
              )}
            </div>
          </div>
        )}

        {/* STEP 4: Review & Create */}
        {step === 4 && (
          <div className="card stack">
            <div className="row" style={{ gap: 14 }}>
              <OsAvatar os={selectedOs} />
              <div>
                <h2 className="card-title" style={{ fontSize: 18 }}>
                  {name || "Unnamed Machine"}
                </h2>
                <p className="card-desc">
                  {activeProfile?.name} · Ready to provision QCOW2 virtual disk
                </p>
              </div>
            </div>

            <div className="form-grid">
              <div
                style={{
                  padding: 14,
                  borderRadius: "var(--radius-md)",
                  background: "var(--bg-input)",
                  border: "1px solid var(--border-subtle)",
                }}
              >
                <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>COMPUTE & STORAGE</div>
                <div style={{ fontWeight: 600, marginTop: 4 }}>
                  {vcpus} vCPU · {formatRamMb(ramMb)} RAM · {diskSizeGb} GiB QCOW2
                </div>
              </div>
              <div
                style={{
                  padding: 14,
                  borderRadius: "var(--radius-md)",
                  background: "var(--bg-input)",
                  border: "1px solid var(--border-subtle)",
                }}
              >
                <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>FIRMWARE & NETWORK</div>
                <div style={{ fontWeight: 600, marginTop: 4 }}>
                  {firmware.toUpperCase()}
                  {enableTpm ? " + vTPM 2.0" : ""} ·{" "}
                  {networkMode === "nat"
                    ? "Internet (NAT)"
                    : networkMode === "isolated"
                    ? "Air-Gapped Lab (DHCP)"
                    : "Offline"}
                </div>
              </div>
              <div
                style={{
                  padding: 14,
                  borderRadius: "var(--radius-md)",
                  background: "var(--bg-input)",
                  border: "1px solid var(--border-subtle)",
                }}
              >
                <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>INSTALLER MEDIA</div>
                <div style={{ fontWeight: 600, marginTop: 4 }}>
                  {isoFileName ?? "None (can mount later from Console)"}
                </div>
              </div>
            </div>

            {!isoPath && (
              <div className="banner banner-warn" style={{ alignItems: "center" }}>
                <AlertTriangle size={17} style={{ flexShrink: 0 }} />
                <div style={{ flex: 1, fontSize: 12.5 }}>
                  <strong>No installer ISO attached yet:</strong> The new virtual disk starts empty.
                  Download the official <strong>{activeProfile?.name ?? "OS"}</strong> ISO
                  independently and attach it before booting so the installer can start.
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setStep(2)}
                >
                  Attach ISO
                </button>
              </div>
            )}

            {activeProfile && activeProfile.dependency_warnings.length > 0 && (
              <div className="banner banner-warn">
                <AlertTriangle size={17} style={{ flexShrink: 0, marginTop: 2 }} />
                <div style={{ fontSize: 12.5 }}>{activeProfile.dependency_warnings.join(" ")}</div>
              </div>
            )}

            {acceleration === "allow_software_fallback" && (
              <div className="banner banner-warn">
                <ShieldAlert size={17} style={{ flexShrink: 0, marginTop: 2 }} />
                <div style={{ fontSize: 12.5 }}>
                  Software TCG fallback is enabled (much slower than WHPX). Hardware WHPX will
                  still be used automatically whenever available.
                </div>
              </div>
            )}
          </div>
        )}

        {/* Footer Navigation */}
        <div
          className="row"
          style={{ justifyContent: "space-between", marginTop: 20, paddingTop: 14 }}
        >
          <button
            type="button"
            className="btn"
            onClick={() => (step === 1 ? onCancel() : setStep((s) => s - 1))}
            disabled={busy}
          >
            <ArrowLeft size={14} /> {step === 1 ? "Cancel" : "Back"}
          </button>

          {step < 4 ? (
            <button
              type="button"
              className="btn btn-primary"
              disabled={step === 2 && !name.trim()}
              onClick={() => setStep((s) => s + 1)}
            >
              Continue <ArrowRight size={14} />
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !name.trim()}
              onClick={handleCreate}
            >
              {busy ? "Creating Virtual Disk..." : "Create Machine"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
