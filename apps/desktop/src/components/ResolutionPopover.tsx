import { useState } from "react";
import { Check, Maximize, Monitor, Plus, RefreshCw, Trash2, Wrench, X } from "lucide-react";
import type { DisplayScalingMode, OsGuestProfileId } from "../api/types";
import {
  alignResolutionForVirtio,
  computeTargetViewportResolution,
  loadCustomResolutions,
  PRESET_GROUPS,
  removeCustomResolution,
  RESOLUTION_PRESETS,
  saveCustomResolution,
  type CustomResolution,
} from "../utils/displayResolutions";

interface ResolutionPopoverProps {
  currentWidth: number;
  currentHeight: number;
  viewportWidth: number;
  viewportHeight: number;
  scaling: DisplayScalingMode;
  hidpi: boolean;
  osProfile: OsGuestProfileId;
  qgaConnected: boolean;
  resizeUnappliedTarget: { width: number; height: number } | null;
  onApplyResolution: (width: number, height: number, keepAutoFit?: boolean) => void;
  onFitWindowNow: () => void;
  onChangeHidpi: (next: boolean) => void;
  onRunQgaAssist: (width: number, height: number) => void;
  onOpenGuestTools: () => void;
  onClose: () => void;
}

export function ResolutionPopover({
  currentWidth,
  currentHeight,
  viewportWidth,
  viewportHeight,
  scaling,
  hidpi,
  osProfile,
  qgaConnected,
  resizeUnappliedTarget,
  onApplyResolution,
  onFitWindowNow,
  onChangeHidpi,
  onRunQgaAssist,
  onOpenGuestTools,
  onClose,
}: ResolutionPopoverProps) {
  const [customW, setCustomW] = useState<string>(String(currentWidth || 1920));
  const [customH, setCustomH] = useState<string>(String(currentHeight || 1080));
  const [savedCustom, setSavedCustom] = useState<CustomResolution[]>(() => loadCustomResolutions());

  const dpr = typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1;
  const logicalFit =
    viewportWidth >= 100 && viewportHeight >= 100
      ? computeTargetViewportResolution(viewportWidth, viewportHeight, false, dpr)
      : null;
  const physicalFit =
    viewportWidth >= 100 && viewportHeight >= 100
      ? computeTargetViewportResolution(viewportWidth, viewportHeight, true, dpr)
      : null;

  const parsedW = Number(customW);
  const parsedH = Number(customH);
  const customValid =
    Number.isFinite(parsedW) &&
    Number.isFinite(parsedH) &&
    parsedW >= 640 &&
    parsedW <= 5120 &&
    parsedH >= 480 &&
    parsedH <= 2880;
  const alignedPreview = customValid ? alignResolutionForVirtio(parsedW, parsedH) : null;

  const isLinux = !["windows10", "windows11", "windows_server"].includes(osProfile);

  function handleApplyCustom(savePreset: boolean) {
    if (!alignedPreview) return;
    if (savePreset) {
      setSavedCustom(saveCustomResolution(alignedPreview.width, alignedPreview.height));
    }
    onApplyResolution(alignedPreview.width, alignedPreview.height, false);
  }

  return (
    <div
      className="card stack"
      style={{
        position: "absolute",
        right: 0,
        top: "calc(100% + 6px)",
        width: 400,
        maxWidth: "92vw",
        maxHeight: "76vh",
        overflowY: "auto",
        zIndex: 80,
        padding: 14,
        gap: 12,
        boxShadow: "var(--shadow-lg)",
        color: "var(--text-primary)",
      }}
      onClick={(e) => e.stopPropagation()}
    >
      <div className="row" style={{ justifyContent: "space-between" }}>
        <div className="row" style={{ gap: 7 }}>
          <Monitor size={15} color="var(--accent)" />
          <strong style={{ fontSize: 13.5 }}>Display Resolution &amp; HiDPI</strong>
        </div>
        <button
          type="button"
          className="btn btn-sm btn-ghost btn-icon"
          onClick={onClose}
          title="Close resolution menu"
        >
          <X size={14} />
        </button>
      </div>

      {/* Live Status + Fit Window Now */}
      <div
        className="row-wrap"
        style={{
          justifyContent: "space-between",
          gap: 8,
          padding: "8px 10px",
          borderRadius: 8,
          background: "var(--bg-input)",
          border: "1px solid var(--border-subtle)",
          fontSize: 12,
        }}
      >
        <div>
          <div style={{ color: "var(--text-muted)", fontSize: 11 }}>Current Guest Output</div>
          <div className="mono" style={{ fontWeight: 600, fontSize: 13 }}>
            {currentWidth > 0 ? `${currentWidth} × ${currentHeight}` : "Detecting..."}
            <span style={{ fontWeight: 400, color: "var(--text-muted)", marginLeft: 6 }}>
              ({scaling === "auto_resize_guest" ? "Auto-Fit" : scaling === "native_one_to_one" ? "1:1" : "Scaled"})
            </span>
          </div>
        </div>
        <button
          type="button"
          className="btn btn-sm btn-primary"
          onClick={onFitWindowNow}
          title="Force guest resolution to match the current window viewport right now"
        >
          <Maximize size={12} /> Fit Window
          {logicalFit && (
            <span className="mono" style={{ fontSize: 11, opacity: 0.9 }}>
              ({(hidpi && physicalFit ? physicalFit : logicalFit).width}×
              {(hidpi && physicalFit ? physicalFit : logicalFit).height})
            </span>
          )}
        </button>
      </div>

      {/* HiDPI / Pixel Density Selector */}
      <div className="stack" style={{ gap: 6 }}>
        <div style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-secondary)" }}>
          HiDPI Pixel Density (Host Scale: {Math.round(dpr * 100)}%)
        </div>
        <div className="row" style={{ gap: 6 }}>
          <button
            type="button"
            className={`btn btn-sm ${!hidpi ? "btn-primary" : ""}`}
            style={{ flex: 1, flexDirection: "column", alignItems: "flex-start", gap: 2, padding: "7px 9px" }}
            onClick={() => onChangeHidpi(false)}
          >
            <span style={{ fontWeight: 600, fontSize: 12 }}>1× Logical (Recommended)</span>
            <span className="mono" style={{ fontSize: 10.5, opacity: 0.85 }}>
              {logicalFit ? `${logicalFit.width}×${logicalFit.height}` : "Readable Linux/XFCE UI"}
            </span>
          </button>
          <button
            type="button"
            className={`btn btn-sm ${hidpi ? "btn-primary" : ""}`}
            style={{ flex: 1, flexDirection: "column", alignItems: "flex-start", gap: 2, padding: "7px 9px" }}
            onClick={() => onChangeHidpi(true)}
          >
            <span style={{ fontWeight: 600, fontSize: 12 }}>Native Physical HiDPI</span>
            <span className="mono" style={{ fontSize: 10.5, opacity: 0.85 }}>
              {physicalFit ? `${physicalFit.width}×${physicalFit.height}` : "For 200% guest scaling"}
            </span>
          </button>
        </div>
      </div>

      {/* Linux / XFCE Resize Assist Banner (when guest did not adopt requested EDID mode) */}
      {isLinux && resizeUnappliedTarget && (
        <div
          className="banner banner-warn stack"
          style={{ padding: "9px 10px", fontSize: 11.5, gap: 7 }}
        >
          <div>
            <strong>Guest stayed at {currentWidth}×{currentHeight}</strong> after requesting{" "}
            <span className="mono">
              {resizeUnappliedTarget.width}×{resizeUnappliedTarget.height}
            </span>
            . X11 desktops like <strong>Kali XFCE</strong> need an <span className="mono">xrandr</span>{" "}
            nudge or udev rule to apply EDID updates.
          </div>
          <div className="row-wrap" style={{ gap: 6 }}>
            {qgaConnected && (
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() =>
                  onRunQgaAssist(resizeUnappliedTarget.width, resizeUnappliedTarget.height)
                }
              >
                <RefreshCw size={12} /> Apply via Guest Agent (xrandr)
              </button>
            )}
            <button type="button" className="btn btn-sm" onClick={onOpenGuestTools}>
              <Wrench size={12} /> XFCE Auto-Resize Setup
            </button>
          </div>
        </div>
      )}

      {/* Custom Resolution Builder */}
      <div
        className="stack"
        style={{
          gap: 7,
          padding: "10px",
          borderRadius: 8,
          background: "var(--bg-input)",
          border: "1px solid var(--border-subtle)",
        }}
      >
        <div style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-secondary)" }}>
          Custom Resolution (640×480 to 5120×2880)
        </div>
        <div className="row" style={{ gap: 6 }}>
          <input
            className="input mono"
            type="number"
            min={640}
            max={5120}
            step={8}
            style={{ width: 92, padding: "5px 8px", fontSize: 12.5 }}
            value={customW}
            onChange={(e) => setCustomW(e.target.value)}
            placeholder="Width"
            aria-label="Custom resolution width"
          />
          <span style={{ color: "var(--text-muted)" }}>×</span>
          <input
            className="input mono"
            type="number"
            min={480}
            max={2880}
            step={2}
            style={{ width: 92, padding: "5px 8px", fontSize: 12.5 }}
            value={customH}
            onChange={(e) => setCustomH(e.target.value)}
            placeholder="Height"
            aria-label="Custom resolution height"
          />
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={!customValid}
            onClick={() => handleApplyCustom(false)}
          >
            Apply
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={!customValid}
            onClick={() => handleApplyCustom(true)}
            title="Apply and save to custom presets"
          >
            <Plus size={12} /> Save
          </button>
        </div>
        {alignedPreview && alignedPreview.adjusted && (
          <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
            Aligned to{" "}
            <span className="mono" style={{ color: "var(--accent)" }}>
              {alignedPreview.width}×{alignedPreview.height}
            </span>{" "}
            (8px width EDID/Xorg safe for Kali XFCE &amp; Linux)
          </div>
        )}
      </div>

      {/* Saved Custom Resolutions */}
      {savedCustom.length > 0 && (
        <div className="stack" style={{ gap: 6 }}>
          <div style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-secondary)" }}>
            Saved Custom Resolutions
          </div>
          <div className="row-wrap" style={{ gap: 6 }}>
            {savedCustom.map((item) => {
              const active = currentWidth === item.width && currentHeight === item.height;
              return (
                <div key={`${item.width}x${item.height}`} className="row" style={{ gap: 2 }}>
                  <button
                    type="button"
                    className={`btn btn-sm ${active ? "btn-primary" : ""}`}
                    onClick={() => onApplyResolution(item.width, item.height, false)}
                  >
                    {active && <Check size={11} />}
                    <span className="mono">
                      {item.width}×{item.height}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost btn-icon"
                    style={{ padding: 4 }}
                    title="Remove saved resolution"
                    onClick={() =>
                      setSavedCustom(removeCustomResolution(item.width, item.height))
                    }
                  >
                    <Trash2 size={11} />
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Curated Grouped Presets */}
      {PRESET_GROUPS.map((group) => (
        <div key={group} className="stack" style={{ gap: 6 }}>
          <div style={{ fontSize: 11.5, fontWeight: 600, color: "var(--text-secondary)" }}>
            {group}
          </div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
              gap: 6,
            }}
          >
            {RESOLUTION_PRESETS.filter((p) => p.group === group).map((preset) => {
              const active = currentWidth === preset.width && currentHeight === preset.height;
              return (
                <button
                  key={`${preset.width}x${preset.height}`}
                  type="button"
                  className={`btn btn-sm ${active ? "btn-primary" : ""}`}
                  style={{ justifyContent: "space-between", padding: "6px 9px" }}
                  onClick={() => onApplyResolution(preset.width, preset.height, false)}
                >
                  <span className="mono" style={{ fontSize: 12 }}>
                    {preset.width}×{preset.height}
                  </span>
                  <span style={{ fontSize: 10.5, opacity: 0.78 }}>{preset.label}</span>
                </button>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );
}
