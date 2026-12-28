import {
  Activity,
  Boxes,
  Camera,
  Home,
  Layers,
  Monitor,
  Moon,
  Network,
  Plus,
  Settings,
  Sliders,
  Sun,
} from "lucide-react";
import type { HostDiagnosticsReport, VmWithStatus } from "../api/types";
import type { ThemeMode } from "../utils/theme";
import { OsAvatar } from "./OsAvatar";

export type NavRoute =
  | "dashboard"
  | "library"
  | "labs"
  | "create"
  | "console"
  | "settings"
  | "snapshots"
  | "networks"
  | "preferences"
  | "diagnostics";

interface SidebarProps {
  route: NavRoute;
  vms: VmWithStatus[];
  selectedVmId: string | null;
  themeMode: ThemeMode;
  effectiveTheme: "dark" | "light";
  onToggleTheme: () => void;
  onNavigate: (route: NavRoute) => void;
  onQuickOpenVm: (vm: VmWithStatus) => void;
  diagnostics: HostDiagnosticsReport | null;
}

export function Sidebar({
  route,
  vms,
  selectedVmId,
  themeMode,
  effectiveTheme,
  onToggleTheme,
  onNavigate,
  onQuickOpenVm,
  diagnostics,
}: SidebarProps) {
  const runningCount = vms.filter(
    (v) => v.runtime.state === "running" || v.runtime.state === "paused"
  ).length;
  const hwReady = diagnostics?.hardware_acceleration_ready ?? false;
  const qemuPresent = Boolean(diagnostics?.qemu.qemu_system_x86_64);

  return (
    <aside className="sidebar">
      <div className="brand-header">
        <div className="brand-left">
          <div className="brand-mark">
            <img src="/ironbox-logo.svg" alt="IronBox" width={32} height={32} draggable={false} />
          </div>
          <div>
            <div className="brand-title">IronBox</div>
            <div className="brand-subtitle">Desktop Virtualization</div>
          </div>
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={onToggleTheme}
          title={`Switch to ${effectiveTheme === "dark" ? "Light" : "Dark"} mode (current: ${themeMode})`}
          aria-label="Toggle Light and Dark Theme"
        >
          {effectiveTheme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
        </button>
      </div>

      <button className="sidebar-cta" onClick={() => onNavigate("create")}>
        <Plus size={16} strokeWidth={2.5} />
        New Virtual Machine
      </button>

      <div className="sidebar-scroll">
        <div className="nav-section-label">Workspace</div>
        <button
          className={`nav-item ${route === "dashboard" ? "active" : ""}`}
          onClick={() => onNavigate("dashboard")}
        >
          <span className="nav-item-left">
            <Home size={16} /> Home
          </span>
        </button>
        <button
          className={`nav-item ${route === "library" ? "active" : ""}`}
          onClick={() => onNavigate("library")}
        >
          <span className="nav-item-left">
            <Layers size={16} /> All Machines
          </span>
          <span className="nav-badge">
            {runningCount > 0 ? `${runningCount} on · ${vms.length}` : vms.length}
          </span>
        </button>
        <button
          className={`nav-item ${route === "console" ? "active" : ""}`}
          onClick={() => onNavigate("console")}
        >
          <span className="nav-item-left">
            <Monitor size={16} /> Display Console
          </span>
        </button>
        <button
          className={`nav-item ${route === "labs" ? "active" : ""}`}
          onClick={() => onNavigate("labs")}
        >
          <span className="nav-item-left">
            <Boxes size={16} /> Cyber Labs
          </span>
        </button>

        {vms.length > 0 && (
          <>
            <div className="nav-section-label">
              <span>My Machines</span>
              <span style={{ fontSize: 10.5, fontWeight: 500 }}>{vms.length}</span>
            </div>
            {vms.slice(0, 8).map((item) => {
              const isRunning =
                item.runtime.state === "running" || item.runtime.state === "paused";
              const isPaused = item.runtime.state === "paused";
              const isSelected =
                selectedVmId === item.config.id &&
                (route === "console" || route === "settings" || route === "snapshots");
              return (
                <button
                  key={item.config.id}
                  className={`sidebar-vm-item ${isSelected ? "selected" : ""}`}
                  onClick={() => onQuickOpenVm(item)}
                  title={
                    isRunning
                      ? `Open live display for ${item.config.name}`
                      : `Inspect ${item.config.name}`
                  }
                >
                  <span className="row" style={{ minWidth: 0, gap: 9 }}>
                    <OsAvatar os={item.config.os_profile} size="sm" />
                    <span className="sidebar-vm-name">{item.config.name}</span>
                  </span>
                  <span
                    className={`dot ${
                      isPaused ? "warn" : isRunning ? "running-pulse" : "stopped"
                    }`}
                  />
                </button>
              );
            })}
          </>
        )}

        <div className="nav-section-label">Configure</div>
        <button
          className={`nav-item ${route === "settings" ? "active" : ""}`}
          onClick={() => onNavigate("settings")}
        >
          <span className="nav-item-left">
            <Sliders size={16} /> Machine Settings
          </span>
        </button>
        <button
          className={`nav-item ${route === "snapshots" ? "active" : ""}`}
          onClick={() => onNavigate("snapshots")}
        >
          <span className="nav-item-left">
            <Camera size={16} /> Snapshots
          </span>
        </button>
        <button
          className={`nav-item ${route === "networks" ? "active" : ""}`}
          onClick={() => onNavigate("networks")}
        >
          <span className="nav-item-left">
            <Network size={16} /> Virtual Networks
          </span>
        </button>

        <div className="nav-section-label">System</div>
        <button
          className={`nav-item ${route === "diagnostics" ? "active" : ""}`}
          onClick={() => onNavigate("diagnostics")}
        >
          <span className="nav-item-left">
            <Activity size={16} /> System Health
          </span>
        </button>
        <button
          className={`nav-item ${route === "preferences" ? "active" : ""}`}
          onClick={() => onNavigate("preferences")}
        >
          <span className="nav-item-left">
            <Settings size={16} /> Preferences
          </span>
        </button>
      </div>

      <div className="sidebar-footer">
        <div
          className="whpx-pill"
          title="Click to view full system health & WHPX details"
          onClick={() => onNavigate("diagnostics")}
        >
          <span className={`dot ${hwReady && qemuPresent ? "pass" : hwReady ? "warn" : "fail"}`} />
          <div style={{ minWidth: 0 }}>
            <div style={{ fontWeight: 600, fontSize: 12.5, color: "var(--text-primary)" }}>
              {hwReady && qemuPresent
                ? "Engine Ready (WHPX)"
                : hwReady
                ? "Install QEMU to Boot"
                : "Setup Needed"}
            </div>
            <div
              style={{
                color: "var(--text-muted)",
                fontSize: 11,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {qemuPresent
                ? diagnostics?.qemu.qemu_version?.replace("QEMU emulator version ", "QEMU ") ??
                  "QEMU ready"
                : "Click for setup checklist"}
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
}
