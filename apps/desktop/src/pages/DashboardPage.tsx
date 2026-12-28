import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  HardDrive,
  MemoryStick,
  Monitor,
  Play,
  Plus,
  RefreshCw,
  Sliders,
} from "lucide-react";
import type { HostDiagnosticsReport, OsGuestProfileId, VmWithStatus } from "../api/types";
import { OsAvatar } from "../components/OsAvatar";
import type { NavRoute } from "../components/Sidebar";
import { StatusBadge } from "../components/StatusBadge";
import { formatBytes, formatRamMb, formatUptime, osProfileLabel } from "../utils/format";

interface DashboardPageProps {
  vms: VmWithStatus[];
  diagnostics: HostDiagnosticsReport | null;
  onRefresh: () => void;
  onNavigate: (route: NavRoute) => void;
  onQuickCreateProfile: (os: OsGuestProfileId) => void;
  onOpenConsole: (vmId: string) => void;
  onOpenSettings: (vmId: string) => void;
  onStartVm: (vmId: string) => void;
}

function timeGreeting(): string {
  const hour = new Date().getHours();
  if (hour < 12) return "Good morning";
  if (hour < 18) return "Good afternoon";
  return "Good evening";
}

const QUICK_STARTERS: { id: OsGuestProfileId; title: string; subtitle: string }[] = [
  { id: "kali_linux", title: "Kali Linux", subtitle: "Pentesting & security lab" },
  { id: "ubuntu", title: "Ubuntu Desktop", subtitle: "Fast everyday Linux VM" },
  { id: "windows11", title: "Windows 11", subtitle: "UEFI + Secure Boot ready" },
  { id: "debian", title: "Debian", subtitle: "Lightweight server or target" },
];

export function DashboardPage({
  vms,
  diagnostics,
  onRefresh,
  onNavigate,
  onQuickCreateProfile,
  onOpenConsole,
  onOpenSettings,
  onStartVm,
}: DashboardPageProps) {
  const runningVms = vms.filter(
    (v) => v.runtime.state === "running" || v.runtime.state === "paused"
  );
  const allocatedVcpus = runningVms.reduce((s, v) => s + v.config.vcpus, 0);
  const allocatedRamMb = runningVms.reduce((s, v) => s + v.config.ram_mb, 0);
  const totalDiskUsed = vms.reduce((s, v) => s + v.runtime.actual_disk_bytes, 0);

  const hostCpus = diagnostics?.host.logical_cpus ?? 1;
  const hostRamMb = diagnostics?.host.total_ram_mb ?? 1;
  const hostDiskTotal = diagnostics?.host.storage_dir_total_gb ?? 1;
  const hostDiskFree = diagnostics?.host.storage_dir_free_gb ?? 0;

  const cpuPct = Math.min(100, Math.round((allocatedVcpus / hostCpus) * 100));
  const ramPct = Math.min(100, Math.round((allocatedRamMb / hostRamMb) * 100));
  const diskUsedPct = Math.min(
    100,
    Math.round(((hostDiskTotal - hostDiskFree) / Math.max(1, hostDiskTotal)) * 100)
  );

  const failingChecks = diagnostics?.checks.filter((c) => c.severity === "fail") ?? [];
  const allReady = diagnostics && failingChecks.length === 0;

  return (
    <div className="page-scroll">
      <div className="page-container">
        <div className="page-header">
          <div>
            <h1 className="page-title">{timeGreeting()}</h1>
            <p className="page-subtitle">
              {diagnostics
                ? `Running on ${diagnostics.host.cpu_brand} · ${formatRamMb(diagnostics.host.total_ram_mb)} RAM`
                : "Checking your Windows virtualization hardware..."}
            </p>
          </div>
          <div className="header-actions">
            <button className="btn btn-ghost" onClick={onRefresh}>
              <RefreshCw size={15} /> Refresh
            </button>
            <button className="btn btn-primary" onClick={() => onNavigate("create")}>
              <Plus size={15} /> Create Machine
            </button>
          </div>
        </div>

        {failingChecks.length > 0 && (
          <div className="banner banner-danger" style={{ marginBottom: 20 }}>
            <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
            <div style={{ flex: 1 }}>
              <strong>Almost ready — {failingChecks.length} setup item needs attention</strong>
              <div style={{ marginTop: 4, opacity: 0.92 }}>
                {failingChecks.map((c) => c.title).join(" · ")}
              </div>
            </div>
            <button className="btn btn-sm" onClick={() => onNavigate("diagnostics")}>
              Review Health
            </button>
          </div>
        )}

        {vms.length === 0 ? (
          <div className="hero-welcome">
            <div className="row" style={{ gap: 10, marginBottom: 8 }}>
              {allReady && (
                <span className="badge badge-running">
                  <CheckCircle2 size={13} /> Hardware Acceleration Ready
                </span>
              )}
              <span className="badge badge-info">Unmodified ISO Boot</span>
            </div>
            <h2
              style={{
                margin: "6px 0 8px",
                fontFamily: "var(--font-display)",
                fontSize: 22,
                fontWeight: 700,
              }}
            >
              Launch your first virtual machine in under a minute
            </h2>
            <p style={{ margin: 0, color: "var(--text-secondary)", maxWidth: 660 }}>
              Pick an operating system preset below — IronBox configures UEFI, fast VirtIO storage,
              crisp HiDPI display scaling, and safe networking automatically. Just bring a standard
              ISO file.
            </p>
            <div className="starter-grid">
              {QUICK_STARTERS.map((s) => (
                <button
                  key={s.id}
                  className="starter-tile"
                  onClick={() => onQuickCreateProfile(s.id)}
                >
                  <OsAvatar os={s.id} />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontWeight: 600, fontSize: 14 }}>{s.title}</div>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>{s.subtitle}</div>
                  </div>
                  <ArrowRight size={15} color="var(--text-muted)" />
                </button>
              ))}
            </div>
          </div>
        ) : null}

        <div className="stats-grid">
          <div className="card">
            <div className="stat-label">
              <span>Running Machines</span>
              <Monitor size={15} color="var(--accent)" />
            </div>
            <div className="stat-value">
              {runningVms.length}
              <span style={{ fontSize: 15, fontWeight: 500, color: "var(--text-muted)" }}>
                {" "}
                of {vms.length}
              </span>
            </div>
            <div className="stat-meta">
              {runningVms.length === 0
                ? "All virtual machines are powered off"
                : `${runningVms.map((v) => v.config.name).slice(0, 2).join(", ")} active`}
            </div>
          </div>

          <div className="card">
            <div className="stat-label">
              <span>Active CPU Cores</span>
              <Cpu size={15} color="var(--emerald)" />
            </div>
            <div className="stat-value">
              {allocatedVcpus}
              <span style={{ fontSize: 15, fontWeight: 500, color: "var(--text-muted)" }}>
                {" "}
                / {diagnostics?.host.logical_cpus ?? "—"} threads
              </span>
            </div>
            <div className="meter-track">
              <div
                className={`meter-fill ${cpuPct > 80 ? "warn" : ""}`}
                style={{ width: `${Math.max(cpuPct, runningVms.length > 0 ? 6 : 0)}%` }}
              />
            </div>
            <div className="stat-meta">
              {diagnostics?.hardware_acceleration_ready
                ? "Windows Hypervisor Platform active"
                : "Hardware virtualization unavailable"}
            </div>
          </div>

          <div className="card">
            <div className="stat-label">
              <span>Active VM Memory</span>
              <MemoryStick size={15} color="var(--violet)" />
            </div>
            <div className="stat-value">{formatRamMb(allocatedRamMb)}</div>
            <div className="meter-track">
              <div
                className={`meter-fill ${ramPct > 75 ? "warn" : ""}`}
                style={{ width: `${ramPct}%` }}
              />
            </div>
            <div className="stat-meta">
              {diagnostics
                ? `${formatRamMb(diagnostics.host.available_ram_mb)} free of ${formatRamMb(diagnostics.host.total_ram_mb)}`
                : "—"}
            </div>
          </div>

          <div className="card">
            <div className="stat-label">
              <span>VM Disk Footprint</span>
              <HardDrive size={15} color="var(--amber)" />
            </div>
            <div className="stat-value">{formatBytes(totalDiskUsed)}</div>
            <div className="meter-track">
              <div
                className={`meter-fill ${diskUsedPct > 85 ? "warn" : ""}`}
                style={{ width: `${diskUsedPct}%` }}
              />
            </div>
            <div className="stat-meta">
              {diagnostics
                ? `${diagnostics.host.storage_dir_free_gb} GiB free on host drive`
                : "—"}
            </div>
          </div>
        </div>

        {vms.length > 0 && (
          <div style={{ marginBottom: 24 }}>
            <div className="card-header" style={{ marginBottom: 14 }}>
              <div>
                <h2 className="card-title" style={{ fontSize: 17 }}>
                  Your Machines
                </h2>
                <p className="card-desc">Click any machine to launch or jump into its display</p>
              </div>
              <button className="btn btn-sm btn-ghost" onClick={() => onNavigate("library")}>
                Manage All <ArrowRight size={14} />
              </button>
            </div>
            <div className="vm-card-grid">
              {vms.slice(0, 6).map(({ config, runtime }) => {
                const isRunning = runtime.state === "running" || runtime.state === "paused";
                return (
                  <div key={config.id} className="card-interactive">
                    <div
                      className="row"
                      style={{ justifyContent: "space-between", alignItems: "flex-start" }}
                    >
                      <div className="row" style={{ gap: 12, minWidth: 0 }}>
                        <OsAvatar os={config.os_profile} />
                        <div style={{ minWidth: 0 }}>
                          <div
                            style={{
                              fontWeight: 600,
                              fontSize: 15,
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {config.name}
                          </div>
                          <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                            {osProfileLabel(config.os_profile)}
                          </div>
                        </div>
                      </div>
                      <StatusBadge state={runtime.state} />
                    </div>

                    <div
                      className="row-wrap"
                      style={{
                        marginTop: 14,
                        padding: "9px 11px",
                        borderRadius: "var(--radius-sm)",
                        background: "var(--bg-input)",
                        border: "1px solid var(--border-subtle)",
                        fontSize: 12,
                        color: "var(--text-secondary)",
                        gap: 12,
                      }}
                    >
                      <span>{config.vcpus} CPU</span>
                      <span>·</span>
                      <span>{formatRamMb(config.ram_mb)} RAM</span>
                      <span>·</span>
                      <span>
                        {isRunning
                          ? `Up ${formatUptime(runtime.uptime_seconds)}`
                          : formatBytes(runtime.actual_disk_bytes)}
                      </span>
                    </div>

                    <div
                      className="row"
                      style={{ marginTop: 14, justifyContent: "space-between" }}
                    >
                      {isRunning ? (
                        <button
                          className="btn btn-primary btn-sm"
                          style={{ flex: 1 }}
                          onClick={() => onOpenConsole(config.id)}
                        >
                          <Monitor size={14} /> Open Display
                        </button>
                      ) : (
                        <button
                          className="btn btn-success btn-sm"
                          style={{ flex: 1 }}
                          onClick={() => onStartVm(config.id)}
                        >
                          <Play size={14} /> Start Machine
                        </button>
                      )}
                      <button
                        className="btn btn-sm btn-ghost"
                        onClick={() => onOpenSettings(config.id)}
                        title="Machine settings"
                      >
                        <Sliders size={14} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">System Health Summary</h2>
              <p className="card-desc">
                {allReady
                  ? "Everything looks great — your Windows PC is ready for fast virtual machines."
                  : "Review virtualization checks below for best performance."}
              </p>
            </div>
            <button className="btn btn-sm" onClick={() => onNavigate("diagnostics")}>
              <Activity size={14} /> Full Diagnostics
            </button>
          </div>
          <div className="choice-card-grid">
            {(diagnostics?.checks ?? []).map((chk) => (
              <div
                key={chk.id}
                style={{
                  padding: "11px 13px",
                  borderRadius: "var(--radius-md)",
                  background: "var(--bg-input)",
                  border: "1px solid var(--border-subtle)",
                }}
              >
                <div className="row" style={{ gap: 9 }}>
                  <span className={`dot ${chk.severity}`} />
                  <span style={{ fontWeight: 600, fontSize: 13 }}>{chk.title}</span>
                </div>
                <div
                  style={{
                    color: "var(--text-secondary)",
                    fontSize: 12,
                    marginTop: 5,
                    display: "-webkit-box",
                    WebkitLineClamp: 2,
                    WebkitBoxOrient: "vertical",
                    overflow: "hidden",
                  }}
                >
                  {chk.detail}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
