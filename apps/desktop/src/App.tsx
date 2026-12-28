import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Disc, ExternalLink, Play } from "lucide-react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, isTauriRuntime } from "./api/client";
import type {
  CreateVmRequest,
  GuestOsProfile,
  HostDiagnosticsReport,
  ImportVmRequest,
  OsGuestProfileId,
  VirtualNetwork,
  VmConfig,
  VmWithStatus,
} from "./api/types";
import { SetupWizardModal } from "./components/SetupWizardModal";
import { Sidebar, type NavRoute } from "./components/Sidebar";
import { ToastStack, type ToastItem } from "./components/ToastStack";
import { CreateVmWizardPage } from "./pages/CreateVmWizardPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DiagnosticsPage } from "./pages/DiagnosticsPage";
import { LabsPage } from "./pages/LabsPage";
import { NetworksPage } from "./pages/NetworksPage";
import { PreferencesPage } from "./pages/PreferencesPage";
import { SnapshotsPage } from "./pages/SnapshotsPage";
import { VmConsolePage } from "./pages/VmConsolePage";
import { VmLibraryPage } from "./pages/VmLibraryPage";
import { VmSettingsPage } from "./pages/VmSettingsPage";
import {
  applyThemeToDocument,
  loadThemeMode,
  saveThemeMode,
  type ThemeMode,
} from "./utils/theme";

export function App() {
  const [route, setRoute] = useState<NavRoute>("dashboard");
  const [selectedVmId, setSelectedVmId] = useState<string | null>(null);
  const [wizardInitialOs, setWizardInitialOs] = useState<OsGuestProfileId | null>(null);
  const [fullscreen, setFullscreen] = useState(false);

  const [vms, setVms] = useState<VmWithStatus[]>([]);
  const [profiles, setProfiles] = useState<GuestOsProfile[]>([]);
  const [networks, setNetworks] = useState<VirtualNetwork[]>([]);
  const [diagnostics, setDiagnostics] = useState<HostDiagnosticsReport | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [missingIsoVm, setMissingIsoVm] = useState<VmWithStatus | null>(null);
  const [setupOpen, setSetupOpen] = useState(false);
  const [themeMode, setThemeMode] = useState<ThemeMode>(() => loadThemeMode());
  const [effectiveTheme, setEffectiveTheme] = useState<"dark" | "light">(() =>
    applyThemeToDocument(loadThemeMode())
  );

  useEffect(() => {
    setEffectiveTheme(applyThemeToDocument(themeMode));
    saveThemeMode(themeMode);

    if (themeMode !== "system" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const listener = () => setEffectiveTheme(applyThemeToDocument("system"));
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, [themeMode]);

  const inTauri = isTauriRuntime();

  const notify = useCallback((kind: "info" | "success" | "error", message: string) => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setToasts((prev) => [...prev.slice(-4), { id, kind, message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 5200);
  }, []);

  const refreshVms = useCallback(async () => {
    if (!inTauri) return;
    try {
      const list = await api.listVms();
      setVms(list);
      setSelectedVmId((curr) =>
        curr && list.some((v) => v.config.id === curr) ? curr : list[0]?.config.id ?? null
      );
    } catch (e) {
      notify("error", `Failed to load machines: ${String(e)}`);
    }
  }, [inTauri, notify]);

  const refreshDiagnostics = useCallback(async () => {
    if (!inTauri) return;
    try {
      const d = await api.getHostDiagnostics();
      setDiagnostics(d);
    } catch (e) {
      notify("error", `Diagnostics failed: ${String(e)}`);
    }
  }, [inTauri, notify]);

  const refreshNetworks = useCallback(async () => {
    if (!inTauri) return;
    try {
      const nets = await api.listNetworks();
      setNetworks(nets);
    } catch (e) {
      notify("error", `Failed to load networks: ${String(e)}`);
    }
  }, [inTauri, notify]);

  useEffect(() => {
    if (!inTauri) return;
    api.listGuestProfiles().then(setProfiles).catch(() => {});
    refreshVms();
    refreshDiagnostics();
    refreshNetworks();

    // Auto-show first-run setup assistant if QEMU or WHPX is not ready and user hasn't dismissed it
    Promise.all([api.getPreferences(), api.getHostDiagnostics()])
      .then(([p, d]) => {
        if (!p.first_run_dismissed && (!d.hardware_acceleration_ready || !d.qemu.qemu_system_x86_64)) {
          setSetupOpen(true);
        }
      })
      .catch(() => {});

    const timer = window.setInterval(() => {
      api.listVms().then(setVms).catch(() => {});
    }, 3000);
    return () => window.clearInterval(timer);
  }, [inTauri, refreshVms, refreshDiagnostics, refreshNetworks]);

  // Keep React fullscreen state synchronized if OS/window manager exits fullscreen externally
  useEffect(() => {
    if (!inTauri) return;
    let disposed = false;
    let unlisten: (() => void) | null = null;
    const win = getCurrentWindow();
    win
      .onResized(async () => {
        try {
          const fs = await win.isFullscreen();
          if (!disposed) setFullscreen((prev) => (prev === fs ? prev : fs));
        } catch {
          // ignore
        }
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, [inTauri]);

  // Automatically exit OS fullscreen if navigation leaves the VM Console view
  useEffect(() => {
    if (fullscreen && route !== "console") {
      api.setAppFullscreen(false).catch(() => {});
      setFullscreen(false);
    }
  }, [fullscreen, route]);

  // Global keyboard shortcut: Ctrl+N opens New Machine wizard (outside VM Console)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.key.toLowerCase() === "n" && route !== "console") {
        e.preventDefault();
        setWizardInitialOs(null);
        setRoute("create");
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [route]);

  async function handleToggleFullscreen(next: boolean) {
    try {
      await api.setAppFullscreen(next);
      setFullscreen(next);
    } catch (e) {
      notify("error", `Fullscreen toggle failed: ${String(e)}`);
    }
  }

  async function handleCreateVm(req: CreateVmRequest) {
    try {
      const created = await api.createVm(req);
      notify("success", `Created "${created.config.name}" — ready to boot!`);
      await refreshVms();
      setSelectedVmId(created.config.id);
      setWizardInitialOs(null);
      setRoute("library");
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleImportVm(req: ImportVmRequest) {
    const imported = await api.importVm(req);
    notify(
      "success",
      `Imported standalone QCOW2 copy "${imported.config.name}" — original files untouched!`
    );
    await refreshVms();
    setSelectedVmId(imported.config.id);
    setRoute("library");
  }

  async function executeStartVm(vmId: string) {
    try {
      const status = await api.startVm(vmId);
      notify("success", `Machine started (${status.accelerator_active ?? "WHPX"}).`);
      await refreshVms();
      setSelectedVmId(vmId);
      setRoute("console");
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleStartVm(vmId: string) {
    const target = vms.find((v) => v.config.id === vmId);
    const isLinkedClone = Boolean(target?.config.disks[0]?.backing_file);
    // Guard against booting a freshly created empty QCOW2 disk without any OS ISO attached,
    // which would otherwise drop the user onto a confusing UEFI "No bootable device" screen.
    if (
      target &&
      !isLinkedClone &&
      !target.config.iso_path &&
      target.runtime.actual_disk_bytes < 5 * 1024 * 1024
    ) {
      setMissingIsoVm(target);
      return;
    }
    await executeStartVm(vmId);
  }

  async function handlePauseVm(vmId: string) {
    try {
      await api.pauseVm(vmId);
      notify("info", "Machine paused in RAM.");
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleResumeVm(vmId: string) {
    try {
      await api.resumeVm(vmId);
      notify("success", "Machine resumed.");
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleGracefulShutdown(vmId: string) {
    try {
      await api.gracefulShutdownVm(vmId);
      notify("info", "Sent shutdown signal to the guest OS.");
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleForceStop(vmId: string) {
    try {
      await api.forceStopVm(vmId);
      notify("info", "Machine powered off.");
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleRestartVm(vmId: string) {
    try {
      await api.restartVm(vmId);
      notify("info", "Restarting machine...");
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleSaveVm(vm: VmConfig) {
    try {
      await api.updateVm(vm);
      notify("success", `Saved changes to "${vm.name}".`);
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleRenameVm(vmId: string, newName: string) {
    try {
      await api.renameVm(vmId, newName);
      notify("success", `Renamed machine to "${newName}".`);
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleCloneVm(vmId: string, cloneName: string, linked: boolean) {
    try {
      const cloned = await api.cloneVm(vmId, cloneName, linked);
      notify(
        "success",
        linked
          ? `Created instant linked clone "${cloned.config.name}".`
          : `Created full copy "${cloned.config.name}".`
      );
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleExportOva(vmId: string, vmName: string) {
    const dest = await api.pickSaveOvaFile(vmName);
    if (!dest) return;
    notify("info", `Exporting "${vmName}" to portable .ova (converting disk to streamOptimized VMDK)...`);
    try {
      const res = await api.exportVmOva(vmId, dest);
      notify("success", `Exported OVA to ${res.ova_path} (SHA-256 manifest included).`);
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleDeleteVm(vmId: string, confirmedName: string, deleteDisks: boolean) {
    try {
      await api.deleteVm(vmId, confirmedName, deleteDisks);
      notify(
        "info",
        deleteDisks
          ? `Deleted "${confirmedName}" and its virtual disk files.`
          : `Removed "${confirmedName}" from library (disk files kept safely).`
      );
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleAttachIso(vmId: string, isoPath: string) {
    try {
      await api.attachIso(vmId, isoPath);
      notify("success", `Inserted ISO: ${isoPath.split(/[\\/]/).pop()}`);
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function handleEjectIso(vmId: string) {
    try {
      await api.ejectIso(vmId);
      notify("info", "Ejected ISO image.");
      await refreshVms();
    } catch (e) {
      notify("error", String(e));
    }
  }

  return (
    <div className={`app-shell ${fullscreen && route === "console" ? "fullscreen-console" : ""}`}>
      {!(fullscreen && route === "console") && (
        <Sidebar
          route={route}
          vms={vms}
          selectedVmId={selectedVmId}
          themeMode={themeMode}
          effectiveTheme={effectiveTheme}
          onToggleTheme={() => setThemeMode(effectiveTheme === "dark" ? "light" : "dark")}
          onNavigate={(next) => {
            if (next === "create") setWizardInitialOs(null);
            setRoute(next);
          }}
          onQuickOpenVm={(vm) => {
            setSelectedVmId(vm.config.id);
            setRoute(
              vm.runtime.state === "running" || vm.runtime.state === "paused"
                ? "console"
                : "settings"
            );
          }}
          diagnostics={diagnostics}
        />
      )}

      <main className="main-content">
        {!inTauri && (
          <div className="banner banner-warn" style={{ margin: "12px 18px 0", borderRadius: 10 }}>
            <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <div>
              <strong>Browser Preview Mode:</strong> Launch{" "}
              <span className="mono">ironbox-desktop.exe</span> or{" "}
              <span className="mono">npm.cmd run tauri dev</span> to connect the Windows WHPX
              engine.
            </div>
          </div>
        )}

        {route === "dashboard" && (
          <DashboardPage
            vms={vms}
            diagnostics={diagnostics}
            onRefresh={() => {
              refreshVms();
              refreshDiagnostics();
            }}
            onNavigate={setRoute}
            onQuickCreateProfile={(os) => {
              setWizardInitialOs(os);
              setRoute("create");
            }}
            onOpenConsole={(id) => {
              setSelectedVmId(id);
              setRoute("console");
            }}
            onOpenSettings={(id) => {
              setSelectedVmId(id);
              setRoute("settings");
            }}
            onStartVm={handleStartVm}
          />
        )}

        {route === "library" && (
          <VmLibraryPage
            vms={vms}
            onCreateNew={() => {
              setWizardInitialOs(null);
              setRoute("create");
            }}
            onImportVm={handleImportVm}
            onStartVm={handleStartVm}
            onPauseVm={handlePauseVm}
            onResumeVm={handleResumeVm}
            onGracefulShutdown={handleGracefulShutdown}
            onForceStop={handleForceStop}
            onRestartVm={handleRestartVm}
            onRenameVm={handleRenameVm}
            onCloneVm={handleCloneVm}
            onExportOva={handleExportOva}
            onDeleteVm={handleDeleteVm}
            onOpenConsole={(id) => {
              setSelectedVmId(id);
              setRoute("console");
            }}
            onOpenSettings={(id) => {
              setSelectedVmId(id);
              setRoute("settings");
            }}
            onOpenSnapshots={(id) => {
              setSelectedVmId(id);
              setRoute("snapshots");
            }}
          />
        )}

        {route === "labs" && (
          <LabsPage
            vms={vms}
            networks={networks}
            onRefreshVms={refreshVms}
            notify={notify}
          />
        )}

        {route === "create" && (
          <CreateVmWizardPage
            profiles={profiles}
            networks={networks}
            diagnostics={diagnostics}
            initialOs={wizardInitialOs}
            onCreate={handleCreateVm}
            onCancel={() => setRoute("library")}
          />
        )}

        {route === "console" && (
          <VmConsolePage
            vms={vms}
            selectedVmId={selectedVmId}
            onSelectVm={setSelectedVmId}
            fullscreen={fullscreen}
            onToggleFullscreen={handleToggleFullscreen}
            onStartVm={handleStartVm}
            onPauseVm={handlePauseVm}
            onResumeVm={handleResumeVm}
            onGracefulShutdown={handleGracefulShutdown}
            onForceStop={handleForceStop}
            onRestartVm={handleRestartVm}
            onAttachIso={handleAttachIso}
            onEjectIso={handleEjectIso}
            notify={notify}
          />
        )}

        {route === "settings" && (
          <VmSettingsPage
            vms={vms}
            networks={networks}
            diagnostics={diagnostics}
            selectedVmId={selectedVmId}
            onSelectVm={setSelectedVmId}
            onSaveVm={handleSaveVm}
            onRefreshVms={refreshVms}
            notify={notify}
          />
        )}

        {route === "snapshots" && (
          <SnapshotsPage
            vms={vms}
            selectedVmId={selectedVmId}
            onSelectVm={setSelectedVmId}
            notify={notify}
          />
        )}

        {route === "networks" && (
          <NetworksPage
            networks={networks}
            vms={vms}
            onReloadNetworks={refreshNetworks}
            notify={notify}
          />
        )}

        {route === "preferences" && (
          <PreferencesPage
            themeMode={themeMode}
            onChangeTheme={setThemeMode}
            onOpenSetupAssistant={() => setSetupOpen(true)}
            onSaved={refreshDiagnostics}
            notify={notify}
          />
        )}

        {route === "diagnostics" && (
          <DiagnosticsPage
            vms={vms}
            diagnostics={diagnostics}
            onRefreshDiagnostics={refreshDiagnostics}
            notify={notify}
          />
        )}
      </main>

      <ToastStack
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />

      {setupOpen && diagnostics && (
        <SetupWizardModal
          diagnostics={diagnostics}
          onRefresh={refreshDiagnostics}
          onDismiss={async () => setSetupOpen(false)}
          notify={notify}
        />
      )}

      {missingIsoVm && (
        <div className="modal-backdrop">
          <div className="modal-card stack" style={{ maxWidth: 520 }}>
            <div className="row" style={{ gap: 10 }}>
              <div
                style={{
                  width: 40,
                  height: 40,
                  borderRadius: 10,
                  background: "var(--amber-soft)",
                  color: "var(--amber)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  flexShrink: 0,
                }}
              >
                <Disc size={20} />
              </div>
              <div>
                <h3 style={{ margin: 0, fontSize: 17 }}>No Operating System ISO Attached</h3>
                <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  &ldquo;{missingIsoVm.config.name}&rdquo; has a blank virtual hard drive
                </div>
              </div>
            </div>

            <p style={{ margin: 0, color: "var(--text-secondary)", fontSize: 13.5 }}>
              IronBox does not bundle operating system ISOs — OS images must be downloaded
              independently from their official website. Attach a downloaded{" "}
              <span className="mono">.iso</span> installer file to boot and install the OS.
            </p>

            <div className="row-wrap" style={{ gap: 8 }}>
              <button
                className="btn btn-primary"
                style={{ flex: 1 }}
                onClick={async () => {
                  const target = missingIsoVm;
                  const picked = await api.pickIsoFile();
                  if (!picked) return;
                  setMissingIsoVm(null);
                  await handleAttachIso(target.config.id, picked);
                  await executeStartVm(target.config.id);
                }}
              >
                <Disc size={14} /> Attach ISO & Boot
              </button>

              {profiles.find((p) => p.id === missingIsoVm.config.os_profile)
                ?.official_download_url && (
                <button
                  className="btn"
                  onClick={() =>
                    api
                      .openOfficialOsDownload(missingIsoVm.config.os_profile)
                      .catch((e) => notify("error", String(e)))
                  }
                >
                  <ExternalLink size={14} /> Download Official ISO
                </button>
              )}
            </div>

            <div
              className="row"
              style={{
                justifyContent: "space-between",
                borderTop: "1px solid var(--border-subtle)",
                paddingTop: 12,
              }}
            >
              <button
                className="btn btn-sm btn-ghost"
                onClick={async () => {
                  const id = missingIsoVm.config.id;
                  setMissingIsoVm(null);
                  await executeStartVm(id);
                }}
              >
                <Play size={13} /> Boot Blank Disk Anyway
              </button>
              <button className="btn btn-sm" onClick={() => setMissingIsoVm(null)}>
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
