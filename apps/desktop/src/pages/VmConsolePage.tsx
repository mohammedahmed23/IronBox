import { useCallback, useEffect, useRef, useState } from "react";
import {
  Camera,
  ChevronDown,
  Clipboard,
  Disc,
  ExternalLink,
  FolderUp,
  Keyboard,
  Maximize2,
  Minimize2,
  Monitor,
  Pause,
  Pin,
  PinOff,
  Play,
  Power,
  RotateCw,
  Square,
  Terminal,
  Usb,
  Wrench,
} from "lucide-react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { api, isTauriRuntime } from "../api/client";
import type {
  DisplayScalingMode,
  DisplaySessionTicket,
  HostUsbDevice,
  VmWithStatus,
} from "../api/types";
import { GuestToolsModal } from "../components/GuestToolsModal";
import { OsAvatar } from "../components/OsAvatar";
import { ResolutionPopover } from "../components/ResolutionPopover";
import { StatusBadge } from "../components/StatusBadge";
import { VmConsoleCanvas } from "../components/VmConsoleCanvas";
import { computeTargetViewportResolution } from "../utils/displayResolutions";
import type { RfbClient, RfbTelemetry } from "../utils/rfbClient";

interface VmConsolePageProps {
  vms: VmWithStatus[];
  selectedVmId: string | null;
  onSelectVm: (id: string) => void;
  fullscreen: boolean;
  onToggleFullscreen: (next: boolean) => Promise<void>;
  onStartVm: (vmId: string) => Promise<void>;
  onPauseVm: (vmId: string) => Promise<void>;
  onResumeVm: (vmId: string) => Promise<void>;
  onGracefulShutdown: (vmId: string) => Promise<void>;
  onForceStop: (vmId: string) => Promise<void>;
  onRestartVm: (vmId: string) => Promise<void>;
  onAttachIso: (vmId: string, path: string) => Promise<void>;
  onEjectIso: (vmId: string) => Promise<void>;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

export function VmConsolePage({
  vms,
  selectedVmId,
  onSelectVm,
  fullscreen,
  onToggleFullscreen,
  onStartVm,
  onPauseVm,
  onResumeVm,
  onGracefulShutdown,
  onForceStop,
  onRestartVm,
  onAttachIso,
  onEjectIso,
  notify,
}: VmConsolePageProps) {
  const activeVm =
    vms.find((v) => v.config.id === selectedVmId) ??
    vms.find((v) => v.runtime.state === "running" || v.runtime.state === "paused") ??
    vms[0] ??
    null;

  const [ticket, setTicket] = useState<DisplaySessionTicket | null>(null);
  const [scaling, setScaling] = useState<DisplayScalingMode>(
    activeVm?.config.display.scaling ?? "auto_resize_guest"
  );
  const [hidpi, setHidpi] = useState(activeVm?.config.display.hidpi_enabled ?? false);
  const crispPixels = true;
  const [captured, setCaptured] = useState(false);
  const [showCaptureToast, setShowCaptureToast] = useState(false);
  const [hudVisible, setHudVisible] = useState(false);
  const [hudPinned, setHudPinned] = useState(false);
  const [telemetry, setTelemetry] = useState<RfbTelemetry | null>(null);
  const [viewportDims, setViewportDims] = useState({ width: 0, height: 0 });
  const [resMenuOpen, setResMenuOpen] = useState(false);
  const [resizeUnapplied, setResizeUnapplied] = useState<{ width: number; height: number } | null>(
    null
  );
  const [presetReq, setPresetReq] = useState<{
    width: number;
    height: number;
    force?: boolean;
    nonce: number;
  } | null>(null);

  // New v0.2 console tools: Serial Console, Live USB Hot-Plug, Guest Tools Modal
  const [serialOpen, setSerialOpen] = useState(false);
  const [serialText, setSerialText] = useState("");
  const [serialCmd, setSerialCmd] = useState("");
  const [usbMenuOpen, setUsbMenuOpen] = useState(false);
  const [hostUsb, setHostUsb] = useState<HostUsbDevice[]>([]);
  const [attachedUsb, setAttachedUsb] = useState<string[]>([]);
  const [guestToolsOpen, setGuestToolsOpen] = useState(false);
  const [dropActive, setDropActive] = useState(false);

  const clientRef = useRef<RfbClient | null>(null);
  const hudHideTimerRef = useRef<number | null>(null);
  const resizeVerifyTimerRef = useRef<number | null>(null);
  const qgaNudgeTimerRef = useRef<number | null>(null);
  const latestTelemetryRef = useRef<RfbTelemetry | null>(null);
  latestTelemetryRef.current = telemetry;

  const isAlive =
    activeVm?.runtime.state === "running" || activeVm?.runtime.state === "paused";
  const isPaused = activeVm?.runtime.state === "paused";

  useEffect(() => {
    let cancelled = false;
    setUsbMenuOpen(false);
    setResMenuOpen(false);
    setResizeUnapplied(null);
    setTicket(null);
    setTelemetry(null);
    if (!activeVm) {
      return;
    }
    setScaling(activeVm.config.display.scaling);
    setHidpi(activeVm.config.display.hidpi_enabled);

    if (
      (activeVm.runtime.state === "running" || activeVm.runtime.state === "paused") &&
      activeVm.config.display.transport === "embedded_vnc_ws"
    ) {
      api
        .getDisplaySession(activeVm.config.id)
        .then((t) => {
          if (!cancelled) setTicket(t);
        })
        .catch(() => {
          if (!cancelled) setTicket(null);
        });
    }
    return () => {
      cancelled = true;
    };
  }, [activeVm?.config.id, activeVm?.runtime.state, activeVm?.runtime.ws_proxy_port]);

  // Real native Windows Explorer Drag-and-Drop onto VM Console window via Tauri 2
  useEffect(() => {
    if (!isTauriRuntime() || !activeVm || !isAlive) {
      setDropActive(false);
      return;
    }
    let disposed = false;
    let unlisten: (() => void) | null = null;
    getCurrentWindow()
      .onDragDropEvent(async (ev) => {
        if (disposed) return;
        if (ev.payload.type === "over") {
          setDropActive(true);
        } else if (ev.payload.type === "leave") {
          setDropActive(false);
        } else if (ev.payload.type === "drop") {
          setDropActive(false);
          for (const filePath of ev.payload.paths) {
            try {
              const res = await api.transferFileToVm(activeVm.config.id, filePath);
              if (res.pushed_via_qga && res.guest_path) {
                notify(
                  "success",
                  `Dropped '${res.filename}' directly into guest (${res.guest_path}).`
                );
              } else if (res.dropzone_url) {
                notify(
                  "success",
                  `Dropped '${res.filename}' into VM Dropzone (${res.dropzone_url} — open Tools for session password).`
                );
              } else {
                notify("success", `Dropped '${res.filename}' into VM Dropzone.`);
              }
            } catch (err) {
              notify("error", `File drop failed: ${String(err)}`);
            }
          }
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
      setDropActive(false);
      if (unlisten) unlisten();
    };
  }, [activeVm?.config.id, isAlive, notify]);

  // Poll Serial Console output smoothly while drawer is open (cancelling stale responses on VM switch)
  useEffect(() => {
    setSerialText("");
    if (!serialOpen || !activeVm || !isAlive) return;
    let cancelled = false;
    const targetVmId = activeVm.config.id;
    const poll = () => {
      api
        .readSerialConsole(targetVmId)
        .then((text) => {
          if (!cancelled) setSerialText(text);
        })
        .catch(() => {});
    };
    poll();
    const t = window.setInterval(poll, 750);
    return () => {
      cancelled = true;
      window.clearInterval(t);
    };
  }, [serialOpen, activeVm?.config.id, isAlive]);

  useEffect(() => {
    if (!captured) {
      setShowCaptureToast(false);
      return;
    }
    setShowCaptureToast(true);
    const t = window.setTimeout(() => setShowCaptureToast(false), 2400);
    return () => window.clearTimeout(t);
  }, [captured]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!captured && e.key === "F11") {
        e.preventDefault();
        onToggleFullscreen(!fullscreen);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [captured, fullscreen, onToggleFullscreen]);

  useEffect(() => {
    if (!fullscreen) {
      setHudVisible(false);
      setHudPinned(false);
    }
    return () => {
      if (hudHideTimerRef.current !== null) {
        window.clearTimeout(hudHideTimerRef.current);
      }
      if (resizeVerifyTimerRef.current !== null) {
        window.clearTimeout(resizeVerifyTimerRef.current);
      }
      if (qgaNudgeTimerRef.current !== null) {
        window.clearTimeout(qgaNudgeTimerRef.current);
      }
    };
  }, [fullscreen]);

  // Clear unapplied resize banner once the guest confirms the requested dimensions
  useEffect(() => {
    if (!resizeUnapplied || !telemetry) return;
    if (
      Math.abs(telemetry.width - resizeUnapplied.width) <= 8 &&
      Math.abs(telemetry.height - resizeUnapplied.height) <= 8
    ) {
      setResizeUnapplied(null);
    }
  }, [telemetry?.width, telemetry?.height, resizeUnapplied]);

  const handleClipboardFromGuest = useCallback(
    async (text: string) => {
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(text);
          notify("info", `Copied ${text.length} characters from guest clipboard.`);
        }
      } catch {
        // Clipboard permission unavailable
      }
    },
    [notify]
  );

  async function sendHostClipboardToGuest() {
    try {
      const text = await navigator.clipboard.readText();
      if (!text) {
        notify("info", "Your Windows clipboard is currently empty.");
        return;
      }
      clientRef.current?.sendClipboard(text);
      notify("success", `Pasted ${text.length} characters to guest clipboard.`);
    } catch (e) {
      notify("error", `Clipboard read failed: ${String(e)}`);
    }
  }

  async function handleSendFileToVm() {
    if (!activeVm) return;
    const file = await api.pickAnyHostFile("Choose a Host File to Send to Guest VM");
    if (!file) return;
    try {
      const res = await api.transferFileToVm(activeVm.config.id, file);
      if (res.pushed_via_qga && res.guest_path) {
        notify(
          "success",
          `Sent '${res.filename}' directly into guest at ${res.guest_path} (and shared via Dropzone).`
        );
      } else if (res.dropzone_url) {
        notify(
          "success",
          `Copied '${res.filename}' to VM Dropzone! Open ${res.dropzone_url} inside the guest (see Tools for session password).`
        );
      } else {
        notify("success", `Copied '${res.filename}' into VM Dropzone shared folder.`);
      }
    } catch (e) {
      notify("error", String(e));
    }
  }

  async function toggleUsbMenu() {
    if (!activeVm) return;
    const next = !usbMenuOpen;
    setUsbMenuOpen(next);
    if (next) {
      try {
        const [devices, attached] = await Promise.all([
          api.listHostUsbDevices(),
          api.listAttachedUsb(activeVm.config.id),
        ]);
        setHostUsb(devices);
        setAttachedUsb(attached);
      } catch (e) {
        notify("error", String(e));
      }
    }
  }

  async function handleScreenshot() {
    if (!activeVm) return;
    try {
      const saved = await api.captureVmScreenshot(activeVm.config.id);
      notify("success", `Saved screenshot to ${saved}`);
    } catch (e) {
      notify("error", `Screenshot failed: ${String(e)}`);
    }
  }

  async function handleSendKeyCombo(keys: string[], label: string) {
    if (!activeVm) return;
    try {
      await api.sendVmKeyCombo(activeVm.config.id, keys);
      notify("info", `Sent ${label} to guest.`);
    } catch (e) {
      notify("error", `Key combo failed: ${String(e)}`);
    }
  }

  async function handleMountIso() {
    if (!activeVm) return;
    const picked = await api.pickIsoFile();
    if (picked) {
      await onAttachIso(activeVm.config.id, picked);
    }
  }

  function openFullscreenHud() {
    if (hudHideTimerRef.current !== null) {
      window.clearTimeout(hudHideTimerRef.current);
      hudHideTimerRef.current = null;
    }
    setHudVisible(true);
  }

  function scheduleHideFullscreenHud() {
    if (hudPinned) return;
    if (hudHideTimerRef.current !== null) {
      window.clearTimeout(hudHideTimerRef.current);
    }
    hudHideTimerRef.current = window.setTimeout(() => {
      setHudVisible(false);
    }, 380);
  }

  function updateScalingAndPersist(nextScaling: DisplayScalingMode) {
    setScaling(nextScaling);
    if (activeVm && isTauriRuntime()) {
      api.updateVmDisplayPrefs(activeVm.config.id, nextScaling, hidpi).catch(() => {});
    }
  }

  function updateHidpiAndPersist(nextHidpi: boolean) {
    setHidpi(nextHidpi);
    if (activeVm && isTauriRuntime()) {
      api.updateVmDisplayPrefs(activeVm.config.id, scaling, nextHidpi).catch(() => {});
    }
  }

  const handleResizeDispatched = useCallback(
    (targetW: number, targetH: number, isManual: boolean) => {
      if (!activeVm) return;
      if (resizeVerifyTimerRef.current !== null) {
        window.clearTimeout(resizeVerifyTimerRef.current);
      }
      if (qgaNudgeTimerRef.current !== null) {
        window.clearTimeout(qgaNudgeTimerRef.current);
      }

      const isLinux = !["windows10", "windows11", "windows_server"].includes(
        activeVm.config.os_profile
      );

      // If Linux guest has qemu-guest-agent connected and hasn't resized within 450ms of
      // QEMU updating virtio-vga EDID (typical on Kali XFCE / Xorg), nudge xrandr cleanly via QGA.
      if (isLinux && activeVm.runtime.guest_agent_connected && isTauriRuntime()) {
        const targetVmId = activeVm.config.id;
        qgaNudgeTimerRef.current = window.setTimeout(() => {
          const cur = latestTelemetryRef.current;
          const alreadyApplied =
            cur &&
            Math.abs(cur.width - targetW) <= 8 &&
            Math.abs(cur.height - targetH) <= 8;
          if (!alreadyApplied) {
            api.applyGuestResolution(targetVmId, targetW, targetH).catch(() => {});
          }
        }, 450);
      }

      // Check after 1.7s whether the guest actually adopted the requested resolution.
      resizeVerifyTimerRef.current = window.setTimeout(() => {
        const cur = latestTelemetryRef.current;
        if (!cur || cur.width <= 0) return;
        const applied =
          Math.abs(cur.width - targetW) <= 8 && Math.abs(cur.height - targetH) <= 8;
        if (applied) {
          setResizeUnapplied(null);
        } else if (isManual || isLinux) {
          setResizeUnapplied({ width: targetW, height: targetH });
        }
      }, 1700);
    },
    [activeVm]
  );

  function applyCustomOrPresetResolution(width: number, height: number, keepAutoFit = false) {
    if (!keepAutoFit && scaling === "auto_resize_guest") {
      updateScalingAndPersist("fit_aspect");
    }
    setPresetReq({ width, height, force: true, nonce: Date.now() });
    setResMenuOpen(false);
  }

  function handleFitWindowNow() {
    if (viewportDims.width < 100 || viewportDims.height < 100) return;
    const target = computeTargetViewportResolution(
      viewportDims.width,
      viewportDims.height,
      hidpi,
      window.devicePixelRatio || 1
    );
    updateScalingAndPersist("auto_resize_guest");
    setPresetReq({ width: target.width, height: target.height, force: true, nonce: Date.now() });
    setResMenuOpen(false);
  }

  async function handleRunQgaResolutionAssist(width: number, height: number) {
    if (!activeVm) return;
    try {
      const msg = await api.applyGuestResolution(activeVm.config.id, width, height);
      notify("info", `Guest X11 resize assist: ${msg}`);
    } catch (err) {
      notify("error", String(err));
    }
  }

  if (!activeVm) {
    return (
      <div className="page-scroll">
        <div className="page-container">
          <div className="card" style={{ textAlign: "center", padding: "48px 24px" }}>
            <h2 style={{ marginTop: 0 }}>Display Console</h2>
            <p style={{ color: "var(--text-secondary)" }}>
              Create your first virtual machine, then click Start to view its live display right
              here.
            </p>
          </div>
        </div>
      </div>
    );
  }

  const releaseShortcut = activeVm.config.display.input_release_shortcut || "Ctrl+Alt+G";
  const hasRdpForward = activeVm.config.nics.some((n) =>
    n.port_forwards.some((pf) => pf.guest_port === 3389)
  );
  const isExternalSpice = activeVm.config.display.transport === "external_spice";

  return (
    <div className={`console-shell ${fullscreen ? "fullscreen" : ""}`}>
      {!fullscreen && (
        <div className="console-toolbar">
          <div className="row-wrap">
            <OsAvatar os={activeVm.config.os_profile} size="sm" />
            <select
              className="select"
              style={{ width: 190, padding: "6px 10px" }}
              value={activeVm.config.id}
              onChange={(e) => onSelectVm(e.target.value)}
            >
              {vms.map((v) => (
                <option key={v.config.id} value={v.config.id}>
                  {v.config.name}
                </option>
              ))}
            </select>
            <StatusBadge state={activeVm.runtime.state} />

            {!isAlive ? (
              <button
                className="btn btn-sm btn-success"
                onClick={() => onStartVm(activeVm.config.id)}
              >
                <Play size={13} /> Start
              </button>
            ) : (
              <div className="row" style={{ gap: 4 }}>
                <button
                  className={`btn btn-sm ${isPaused ? "btn-success" : "btn-ghost"}`}
                  onClick={() =>
                    isPaused ? onResumeVm(activeVm.config.id) : onPauseVm(activeVm.config.id)
                  }
                  title={isPaused ? "Resume execution" : "Pause / freeze execution in RAM"}
                >
                  {isPaused ? <Play size={13} /> : <Pause size={13} />}
                  {isPaused ? "Resume" : "Pause"}
                </button>
                <button
                  className="btn btn-sm btn-ghost"
                  onClick={() => onRestartVm(activeVm.config.id)}
                  title="Restart VM"
                >
                  <RotateCw size={13} />
                </button>
                <button
                  className="btn btn-sm btn-ghost"
                  onClick={() => onGracefulShutdown(activeVm.config.id)}
                  title="Send graceful power button signal"
                >
                  <Power size={13} />
                </button>
                <button
                  className="btn btn-sm btn-danger"
                  onClick={() => onForceStop(activeVm.config.id)}
                  title="Force power off immediately"
                >
                  <Square size={13} />
                </button>
              </div>
            )}
          </div>

          <div className="row-wrap">
            <div className="segmented" title="Choose how the guest screen fits your window">
              <button
                className={scaling === "auto_resize_guest" ? "active" : ""}
                onClick={() => updateScalingAndPersist("auto_resize_guest")}
              >
                Auto-Fit
              </button>
              <button
                className={scaling === "native_one_to_one" ? "active" : ""}
                onClick={() => updateScalingAndPersist("native_one_to_one")}
              >
                1:1
              </button>
              <button
                className={scaling === "fit_aspect" ? "active" : ""}
                onClick={() => updateScalingAndPersist("fit_aspect")}
              >
                Scale
              </button>
            </div>

            <div style={{ position: "relative" }}>
              <button
                className={`btn btn-sm ${resMenuOpen ? "btn-primary" : ""}`}
                disabled={!isAlive || !telemetry?.extendedDesktopSizeSupported}
                onClick={() => {
                  setUsbMenuOpen(false);
                  setResMenuOpen((v) => !v);
                }}
                title="Choose resolution preset, enter a custom resolution, or adjust HiDPI scaling"
              >
                <Monitor size={13} />
                <span className="mono" style={{ fontSize: 12 }}>
                  {telemetry && telemetry.width > 0
                    ? `${telemetry.width}×${telemetry.height}`
                    : "Resolution"}
                </span>
                <ChevronDown size={12} />
              </button>
              {resMenuOpen && (
                <ResolutionPopover
                  currentWidth={telemetry?.width ?? 0}
                  currentHeight={telemetry?.height ?? 0}
                  viewportWidth={viewportDims.width}
                  viewportHeight={viewportDims.height}
                  scaling={scaling}
                  hidpi={hidpi}
                  osProfile={activeVm.config.os_profile}
                  qgaConnected={activeVm.runtime.guest_agent_connected}
                  resizeUnappliedTarget={resizeUnapplied}
                  onApplyResolution={applyCustomOrPresetResolution}
                  onFitWindowNow={handleFitWindowNow}
                  onChangeHidpi={updateHidpiAndPersist}
                  onRunQgaAssist={handleRunQgaResolutionAssist}
                  onOpenGuestTools={() => {
                    setResMenuOpen(false);
                    setGuestToolsOpen(true);
                  }}
                  onClose={() => setResMenuOpen(false)}
                />
              )}
            </div>

            <button
              className={`btn btn-sm ${hidpi ? "btn-primary" : "btn-ghost"}`}
              onClick={() => updateHidpiAndPersist(!hidpi)}
              title="OFF (Recommended for Linux / Kali XFCE): logical 1× pixels matching Windows DPI. ON: native physical pixels for guests with 150%-200% scaling."
            >
              {hidpi ? "HiDPI: Physical" : "HiDPI: 1×"}
            </button>

            <button
              className="btn btn-sm"
              disabled={!isAlive}
              onClick={() => handleSendKeyCombo(["ctrl", "alt", "delete"], "Ctrl+Alt+Del")}
              title="Send Ctrl+Alt+Delete"
            >
              <Keyboard size={13} /> CAD
            </button>

            <button
              className="btn btn-sm"
              disabled={!isAlive || !activeVm.config.display.clipboard_enabled}
              onClick={sendHostClipboardToGuest}
              title="Paste host clipboard to guest"
            >
              <Clipboard size={13} /> Paste
            </button>

            <button
              className="btn btn-sm"
              disabled={!isAlive}
              onClick={handleSendFileToVm}
              title="Send a Windows file into the guest VM (via QGA or live Dropzone share)"
            >
              <FolderUp size={13} /> Send File
            </button>

            <div style={{ position: "relative" }}>
              <button
                className={`btn btn-sm ${usbMenuOpen ? "btn-primary" : ""}`}
                disabled={!isAlive}
                onClick={toggleUsbMenu}
                title="Live USB Device Passthrough (Hot-Plug)"
              >
                <Usb size={13} /> USB {attachedUsb.length > 0 ? `(${attachedUsb.length})` : ""}
              </button>
              {usbMenuOpen && (
                <div
                  className="card stack"
                  style={{
                    position: "absolute",
                    right: 0,
                    top: "110%",
                    width: 340,
                    zIndex: 60,
                    padding: 14,
                    gap: 10,
                    boxShadow: "var(--shadow-lg)",
                  }}
                >
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <strong style={{ fontSize: 13 }}>Host USB Hot-Plug</strong>
                    <button
                      className="btn btn-sm btn-ghost"
                      onClick={() => setUsbMenuOpen(false)}
                    >
                      Close
                    </button>
                  </div>
                  {hostUsb.length === 0 ? (
                    <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      No passable host USB devices detected.
                    </div>
                  ) : (
                    <div className="stack" style={{ gap: 6, maxHeight: 240, overflowY: "auto" }}>
                      {hostUsb.map((dev) => {
                        const devId = `usbhot_${dev.vendor_id}_${dev.product_id}`;
                        const isAttached = attachedUsb.includes(devId);
                        return (
                          <div
                            key={`${dev.vendor_id}:${dev.product_id}`}
                            className="row"
                            style={{
                              justifyContent: "space-between",
                              padding: "7px 9px",
                              borderRadius: 6,
                              background: "var(--bg-input)",
                              fontSize: 12,
                            }}
                          >
                            <div style={{ minWidth: 0 }}>
                              <div
                                style={{
                                  fontWeight: 500,
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {dev.name}
                              </div>
                              <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                                {dev.vendor_id}:{dev.product_id}
                              </div>
                            </div>
                            <button
                              className={`btn btn-sm ${isAttached ? "btn-danger" : "btn-primary"}`}
                              onClick={async () => {
                                try {
                                  if (isAttached) {
                                    await api.detachUsbLive(activeVm.config.id, devId);
                                    notify("info", `Detached USB ${dev.name}.`);
                                  } else {
                                    await api.attachUsbLive(
                                      activeVm.config.id,
                                      dev.vendor_id,
                                      dev.product_id
                                    );
                                    notify("success", `Attached USB ${dev.name} to guest.`);
                                  }
                                  setAttachedUsb(await api.listAttachedUsb(activeVm.config.id));
                                } catch (e) {
                                  notify("error", String(e));
                                }
                              }}
                            >
                              {isAttached ? "Detach" : "Attach"}
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  )}
                  <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    Tip: Windows USB passthrough requires UsbDk or WinUSB (Zadig) for the target
                    device.
                  </div>
                </div>
              )}
            </div>

            <button
              className={`btn btn-sm ${serialOpen ? "btn-primary" : "btn-ghost"}`}
              disabled={!isAlive || !activeVm.runtime.serial_port}
              onClick={() => setSerialOpen((v) => !v)}
              title="Toggle Virtual Serial Console (ttyS0)"
            >
              <Terminal size={13} /> Serial
            </button>

            <button
              className="btn btn-sm btn-ghost"
              onClick={() => setGuestToolsOpen(true)}
              title="Guest Integration Tools & Shared Folder Mount URLs"
            >
              <Wrench size={13} /> Tools
            </button>

            <button
              className="btn btn-sm"
              onClick={
                activeVm.config.iso_path ? () => onEjectIso(activeVm.config.id) : handleMountIso
              }
              title={
                activeVm.config.iso_path
                  ? `Mounted: ${activeVm.config.iso_path}`
                  : "Insert a virtual CD/ISO image"
              }
            >
              <Disc size={13} /> {activeVm.config.iso_path ? "Eject" : "ISO"}
            </button>

            <button
              className="btn btn-sm btn-icon"
              disabled={!isAlive}
              onClick={handleScreenshot}
              title="Take screenshot"
            >
              <Camera size={14} />
            </button>

            {hasRdpForward && (
              <button
                className="btn btn-sm"
                disabled={!isAlive}
                onClick={async () => {
                  try {
                    const msg = await api.launchWindowsRdp(activeVm.config.id);
                    notify("success", msg);
                  } catch (err) {
                    notify("error", String(err));
                  }
                }}
                title="Open in native Windows Remote Desktop (127.0.0.1)"
              >
                <ExternalLink size={13} /> RDP
              </button>
            )}

            {isExternalSpice && (
              <button
                className="btn btn-sm"
                disabled={!isAlive}
                onClick={async () => {
                  try {
                    const msg = await api.launchExternalSpiceViewer(activeVm.config.id);
                    notify("success", msg);
                  } catch (err) {
                    notify("error", String(err));
                  }
                }}
              >
                <ExternalLink size={13} /> SPICE
              </button>
            )}

            <button
              className="btn btn-sm btn-primary"
              onClick={() => onToggleFullscreen(true)}
              title="Enter true edge-to-edge full screen (move mouse to top edge for controls)"
            >
              <Maximize2 size={13} /> Full Screen
            </button>
          </div>
        </div>
      )}

      <div style={{ flex: 1, position: "relative", display: "flex", overflow: "hidden" }}>
        {fullscreen && (
          <>
            <div
              className="fullscreen-hud-hotspot"
              onMouseEnter={openFullscreenHud}
              title="Hover for IronBox Full Screen controls"
            >
              <div className="fullscreen-hud-handle" />
            </div>

            <div
              className={`fullscreen-hud ${hudVisible || hudPinned ? "visible" : ""}`}
              onMouseEnter={openFullscreenHud}
              onMouseLeave={scheduleHideFullscreenHud}
            >
              <div className="row" style={{ gap: 8 }}>
                <OsAvatar os={activeVm.config.os_profile} size="sm" />
                <span style={{ fontWeight: 600, fontSize: 13 }}>{activeVm.config.name}</span>
                {telemetry && telemetry.width > 0 && (
                  <span className="mono" style={{ fontSize: 11.5, color: "#94a3b8" }}>
                    {telemetry.width}×{telemetry.height} · {telemetry.fps} FPS
                  </span>
                )}
              </div>

              <div className="row" style={{ gap: 6 }}>
                <button
                  className="fullscreen-hud-btn"
                  disabled={!isAlive}
                  onClick={() =>
                    isPaused ? onResumeVm(activeVm.config.id) : onPauseVm(activeVm.config.id)
                  }
                >
                  {isPaused ? <Play size={12} /> : <Pause size={12} />}
                  {isPaused ? "Resume" : "Pause"}
                </button>

                <div className="fullscreen-hud-seg">
                  <button
                    className={scaling === "auto_resize_guest" ? "active" : ""}
                    onClick={() => updateScalingAndPersist("auto_resize_guest")}
                  >
                    Auto-Fit
                  </button>
                  <button
                    className={scaling === "native_one_to_one" ? "active" : ""}
                    onClick={() => updateScalingAndPersist("native_one_to_one")}
                  >
                    1:1
                  </button>
                  <button
                    className={scaling === "fit_aspect" ? "active" : ""}
                    onClick={() => updateScalingAndPersist("fit_aspect")}
                  >
                    Scale
                  </button>
                </div>

                <div style={{ position: "relative" }}>
                  <button
                    className={`fullscreen-hud-btn ${resMenuOpen ? "active" : ""}`}
                    disabled={!isAlive || !telemetry?.extendedDesktopSizeSupported}
                    onClick={() => setResMenuOpen((v) => !v)}
                  >
                    <Monitor size={12} />{" "}
                    {telemetry && telemetry.width > 0
                      ? `${telemetry.width}×${telemetry.height}`
                      : "Size"}
                  </button>
                  {resMenuOpen && (
                    <ResolutionPopover
                      currentWidth={telemetry?.width ?? 0}
                      currentHeight={telemetry?.height ?? 0}
                      viewportWidth={viewportDims.width}
                      viewportHeight={viewportDims.height}
                      scaling={scaling}
                      hidpi={hidpi}
                      osProfile={activeVm.config.os_profile}
                      qgaConnected={activeVm.runtime.guest_agent_connected}
                      resizeUnappliedTarget={resizeUnapplied}
                      onApplyResolution={applyCustomOrPresetResolution}
                      onFitWindowNow={handleFitWindowNow}
                      onChangeHidpi={updateHidpiAndPersist}
                      onRunQgaAssist={handleRunQgaResolutionAssist}
                      onOpenGuestTools={() => {
                        setResMenuOpen(false);
                        setGuestToolsOpen(true);
                      }}
                      onClose={() => setResMenuOpen(false)}
                    />
                  )}
                </div>

                <button
                  className={`fullscreen-hud-btn ${hidpi ? "active" : ""}`}
                  onClick={() => updateHidpiAndPersist(!hidpi)}
                >
                  {hidpi ? "HiDPI: Physical" : "HiDPI: 1×"}
                </button>

                <button
                  className="fullscreen-hud-btn"
                  disabled={!isAlive}
                  onClick={() => handleSendKeyCombo(["ctrl", "alt", "delete"], "Ctrl+Alt+Del")}
                >
                  <Keyboard size={12} /> CAD
                </button>

                <button
                  className="fullscreen-hud-btn"
                  disabled={!isAlive || !activeVm.config.display.clipboard_enabled}
                  onClick={sendHostClipboardToGuest}
                >
                  <Clipboard size={12} /> Paste
                </button>

                <button
                  className={`fullscreen-hud-btn ${hudPinned ? "active" : ""}`}
                  onClick={() => setHudPinned((v) => !v)}
                  title={hudPinned ? "Unpin top bar" : "Pin top bar"}
                >
                  {hudPinned ? <PinOff size={12} /> : <Pin size={12} />}
                </button>

                <button
                  className="fullscreen-hud-btn primary"
                  onClick={() => onToggleFullscreen(false)}
                >
                  <Minimize2 size={12} /> Exit Full Screen
                </button>
              </div>
            </div>
          </>
        )}

        {showCaptureToast && isAlive && (
          <div className="console-capture-pill">
            Keyboard captured · Press <span className="kbd">{releaseShortcut}</span> to release
          </div>
        )}

        {dropActive && isAlive && (
          <div
            style={{
              position: "absolute",
              inset: 14,
              zIndex: 55,
              borderRadius: 14,
              border: "2px dashed var(--accent)",
              background: "rgba(14, 22, 36, 0.78)",
              backdropFilter: "blur(6px)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              pointerEvents: "none",
              color: "#e0f2fe",
              fontSize: 16,
              fontWeight: 600,
            }}
          >
            Drop file to transfer into &ldquo;{activeVm.config.name}&rdquo;
          </div>
        )}

        {isAlive && ticket ? (
          <VmConsoleCanvas
            ticket={ticket}
            scalingMode={scaling}
            hidpiEnabled={hidpi}
            crispPixels={crispPixels}
            fullscreen={fullscreen}
            releaseShortcut={releaseShortcut}
            clipboardEnabled={activeVm.config.display.clipboard_enabled}
            requestedPreset={presetReq}
            onTelemetry={setTelemetry}
            onViewportChange={(w, h) =>
              setViewportDims((prev) => (prev.width === w && prev.height === h ? prev : { width: w, height: h }))
            }
            onResizeDispatched={handleResizeDispatched}
            onInputCaptureChange={setCaptured}
            onClipboardFromGuest={handleClipboardFromGuest}
            onClientReady={(c) => {
              clientRef.current = c;
            }}
          />
        ) : (
          <div className={`console-viewport ${fullscreen ? "fullscreen" : ""}`}>
            <div className="card" style={{ maxWidth: 440, textAlign: "center", padding: 30 }}>
              <div style={{ display: "flex", justifyContent: "center", marginBottom: 14 }}>
                <OsAvatar os={activeVm.config.os_profile} />
              </div>
              <h3 style={{ margin: "0 0 8px", fontSize: 18 }}>{activeVm.config.name}</h3>
              {isAlive && activeVm.config.display.transport !== "embedded_vnc_ws" ? (
                <p style={{ color: "var(--text-secondary)", fontSize: 13.5, margin: 0 }}>
                  This machine is running in an external native window (SDL2 / SPICE). Switch
                  Display Transport to Embedded Display in Machine Settings to view it inside
                  IronBox.
                </p>
              ) : !activeVm.config.iso_path &&
                !activeVm.config.disks[0]?.backing_file &&
                activeVm.runtime.actual_disk_bytes < 5 * 1024 * 1024 ? (
                <>
                  <p style={{ color: "var(--text-secondary)", fontSize: 13.5, margin: "0 0 16px" }}>
                    This machine&apos;s virtual disk is still empty and has no installation ISO
                    attached. IronBox does not bundle OS images — download the official ISO
                    independently, then attach it here to install.
                  </p>
                  <div className="row-wrap" style={{ justifyContent: "center", gap: 10 }}>
                    <button
                      className="btn btn-primary"
                      onClick={async () => {
                        const picked = await api.pickIsoFile();
                        if (picked) {
                          await onAttachIso(activeVm.config.id, picked);
                          await onStartVm(activeVm.config.id);
                        }
                      }}
                    >
                      <Disc size={15} /> Attach ISO & Boot
                    </button>
                    <button
                      className="btn"
                      onClick={() =>
                        api
                          .openOfficialOsDownload(activeVm.config.os_profile)
                          .catch((e) => notify("error", String(e)))
                      }
                    >
                      <ExternalLink size={14} /> Get Official ISO
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <p style={{ color: "var(--text-secondary)", fontSize: 13.5, margin: "0 0 18px" }}>
                    This machine is powered off. Click below to boot with hardware acceleration.
                  </p>
                  <button
                    className="btn btn-primary"
                    onClick={() => onStartVm(activeVm.config.id)}
                  >
                    <Play size={15} /> Start Machine
                  </button>
                </>
              )}
            </div>
          </div>
        )}

        {/* Virtual Serial Console (ttyS0) Split Drawer */}
        {serialOpen && !fullscreen && isAlive && (
          <div
            style={{
              width: 390,
              borderLeft: "1px solid var(--border-subtle)",
              background: "#090c12",
              display: "flex",
              flexDirection: "column",
            }}
          >
            <div
              className="row"
              style={{
                justifyContent: "space-between",
                padding: "8px 12px",
                borderBottom: "1px solid var(--border-subtle)",
                color: "#e2e8f0",
                fontSize: 12.5,
              }}
            >
              <span className="row" style={{ gap: 6 }}>
                <Terminal size={14} /> Serial Console (ttyS0 · 127.0.0.1:{activeVm.runtime.serial_port})
              </span>
              <button className="btn btn-sm btn-ghost" onClick={() => setSerialOpen(false)}>
                Close
              </button>
            </div>
            <pre
              className="mono"
              style={{
                flex: 1,
                margin: 0,
                padding: 10,
                overflowY: "auto",
                fontSize: 11.5,
                color: "#cbd5e1",
                whiteSpace: "pre-wrap",
                wordBreak: "break-word",
              }}
            >
              {serialText || "Waiting for guest serial console output (configure console=ttyS0 in Linux GRUB)..."}
            </pre>
            <form
              className="row"
              style={{ padding: 8, borderTop: "1px solid var(--border-subtle)", gap: 6 }}
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  await api.sendSerialInput(activeVm.config.id, `${serialCmd}\r\n`);
                  setSerialCmd("");
                } catch (err) {
                  notify("error", String(err));
                }
              }}
            >
              <input
                className="input mono"
                style={{ flex: 1, fontSize: 12, padding: "6px 8px" }}
                placeholder="Type serial command + Enter..."
                value={serialCmd}
                onChange={(e) => setSerialCmd(e.target.value)}
              />
              <button type="submit" className="btn btn-sm btn-primary">
                Send
              </button>
            </form>
          </div>
        )}
      </div>

      {!fullscreen && (
        <div className="console-statusbar">
          <div className="row-wrap" style={{ gap: 16 }}>
            <span>
              {isPaused ? (
                <strong style={{ color: "var(--amber)" }}>VM Paused in RAM</strong>
              ) : captured ? (
                <>
                  Input active · Release with <span className="kbd">{releaseShortcut}</span>
                </>
              ) : (
                "Click inside screen to type & control"
              )}
            </span>
            <span
              className="mono"
              style={{ fontSize: 11.5, cursor: isAlive ? "pointer" : "default" }}
              title="Click to adjust resolution, custom size, or HiDPI scaling"
              onClick={() => {
                if (isAlive && telemetry?.extendedDesktopSizeSupported) {
                  setResMenuOpen((v) => !v);
                }
              }}
            >
              {telemetry && telemetry.width > 0 ? `${telemetry.width} × ${telemetry.height}` : "—"}
              {resizeUnapplied && (
                <span style={{ color: "var(--amber)", marginLeft: 6 }}>
                  (requested {resizeUnapplied.width}×{resizeUnapplied.height} — click for XFCE fix)
                </span>
              )}
            </span>
            {isAlive && activeVm.runtime.guest_ips.length > 0 && (
              <span className="mono" style={{ fontSize: 11.5, color: "var(--accent)" }}>
                IP: {activeVm.runtime.guest_ips.join(", ")}
              </span>
            )}
            {isAlive && activeVm.runtime.share_port && (
              <span
                className="mono"
                style={{ fontSize: 11.5, color: "var(--text-muted)", cursor: "pointer" }}
                title="Click to open Guest Tools & Shared Folder mount instructions"
                onClick={() => setGuestToolsOpen(true)}
              >
                Shares: 10.0.2.2:{activeVm.runtime.share_port}
              </span>
            )}
          </div>
          <div className="row mono" style={{ gap: 14, fontSize: 11.5 }}>
            {isAlive && (
              <span title="Live host QEMU process CPU & working set memory">
                CPU {activeVm.runtime.host_cpu_percent.toFixed(1)}% ·{" "}
                {activeVm.runtime.host_ram_mb} MiB
              </span>
            )}
            <span title="Keyboard transmission mode">
              {telemetry?.qemuExtendedKeySupported ? "XT Scancode" : "Standard Keys"}
            </span>
            <span>{telemetry?.fps ?? 0} FPS</span>
          </div>
        </div>
      )}

      {guestToolsOpen && (
        <GuestToolsModal
          vm={activeVm}
          onAttachIso={onAttachIso}
          onClose={() => setGuestToolsOpen(false)}
          notify={notify}
        />
      )}
    </div>
  );
}
