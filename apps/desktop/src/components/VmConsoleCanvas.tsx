import { useEffect, useRef, useState } from "react";
import type { DisplayScalingMode, DisplaySessionTicket } from "../api/types";
import { computeTargetViewportResolution } from "../utils/displayResolutions";
import {
  keyboardCodeToXtScancode,
  keyboardEventToKeysym,
  matchesReleaseShortcut,
} from "../utils/keymap";
import { RfbClient, type RfbTelemetry } from "../utils/rfbClient";

interface VmConsoleCanvasProps {
  ticket: DisplaySessionTicket;
  scalingMode: DisplayScalingMode;
  hidpiEnabled: boolean;
  crispPixels: boolean;
  fullscreen: boolean;
  releaseShortcut: string;
  clipboardEnabled: boolean;
  requestedPreset: { width: number; height: number; force?: boolean; nonce: number } | null;
  onTelemetry: (t: RfbTelemetry) => void;
  onViewportChange?: (width: number, height: number) => void;
  onResizeDispatched?: (width: number, height: number, isManual: boolean) => void;
  onInputCaptureChange: (captured: boolean) => void;
  onClipboardFromGuest: (text: string) => void;
  onClientReady: (client: RfbClient | null) => void;
}

export function VmConsoleCanvas({
  ticket,
  scalingMode,
  hidpiEnabled,
  crispPixels,
  fullscreen,
  releaseShortcut,
  clipboardEnabled,
  requestedPreset,
  onTelemetry,
  onViewportChange,
  onResizeDispatched,
  onInputCaptureChange,
  onClipboardFromGuest,
  onClientReady,
}: VmConsoleCanvasProps) {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const clientRef = useRef<RfbClient | null>(null);

  const [captured, setCaptured] = useState(false);
  const [guestSize, setGuestSize] = useState({ width: 1280, height: 720 });
  const [viewportSize, setViewportSize] = useState({ width: 0, height: 0 });
  const [extDesktopSupported, setExtDesktopSupported] = useState(false);
  const [canvasCursor, setCanvasCursor] = useState<string>("default");

  const buttonMaskRef = useRef(0);
  const pressedKeysRef = useRef<Map<string, { keysym: number; scancode: number }>>(new Map());
  const pendingPointerRef = useRef<{ x: number; y: number; mask: number } | null>(null);
  const pointerRafRef = useRef<number | null>(null);
  const clipboardEnabledRef = useRef(clipboardEnabled);
  const callbacksRef = useRef({
    onTelemetry,
    onViewportChange,
    onResizeDispatched,
    onClipboardFromGuest,
    onClientReady,
  });
  const autoResyncCountRef = useRef(0);
  const lastAutoTargetKeyRef = useRef("");

  useEffect(() => {
    clipboardEnabledRef.current = clipboardEnabled;
  }, [clipboardEnabled]);

  useEffect(() => {
    callbacksRef.current = {
      onTelemetry,
      onViewportChange,
      onResizeDispatched,
      onClipboardFromGuest,
      onClientReady,
    };
  }, [onTelemetry, onViewportChange, onResizeDispatched, onClipboardFromGuest, onClientReady]);

  // Connect RFB client to local authenticated WebSocket proxy
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const client = new RfbClient(canvas, {
      onStateChange: (t) => {
        if (t.width > 0 && t.height > 0) {
          setGuestSize((prev) =>
            prev.width === t.width && prev.height === t.height
              ? prev
              : { width: t.width, height: t.height }
          );
        }
        setExtDesktopSupported((prev) =>
          prev === t.extendedDesktopSizeSupported ? prev : t.extendedDesktopSizeSupported
        );
        callbacksRef.current.onTelemetry(t);
      },
      onServerClipboard: (text) => {
        if (clipboardEnabledRef.current) {
          callbacksRef.current.onClipboardFromGuest(text);
        }
      },
      onCursorChange: (cssCursor) => {
        setCanvasCursor(cssCursor);
      },
    });
    clientRef.current = client;
    callbacksRef.current.onClientReady(client);
    client.connect(ticket.ws_url, ticket.vnc_password);

    return () => {
      if (pointerRafRef.current !== null) {
        window.cancelAnimationFrame(pointerRafRef.current);
        pointerRafRef.current = null;
      }
      for (const { keysym, scancode } of pressedKeysRef.current.values()) {
        client.sendKey(keysym, false, scancode);
      }
      pressedKeysRef.current.clear();
      buttonMaskRef.current = 0;
      client.disconnect();
      clientRef.current = null;
      callbacksRef.current.onClientReady(null);
    };
  }, [ticket.ws_url, ticket.vnc_password]);

  // Track viewport container dimensions cleanly via ResizeObserver (decoupled from guestSize!)
  useEffect(() => {
    const viewport = viewportRef.current;
    if (!viewport) return;

    const updateSize = () => {
      const rect = viewport.getBoundingClientRect();
      const w = Math.floor(rect.width);
      const h = Math.floor(rect.height);
      if (w >= 100 && h >= 100) {
        setViewportSize((prev) => {
          if (prev.width === w && prev.height === h) return prev;
          callbacksRef.current.onViewportChange?.(w, h);
          return { width: w, height: h };
        });
      }
    };

    updateSize();
    const obs = new ResizeObserver(updateSize);
    obs.observe(viewport);
    return () => obs.disconnect();
  }, [fullscreen]);

  // Explicit preset or custom resolution request (supports force re-sync for XFCE/X11)
  useEffect(() => {
    if (!requestedPreset || !clientRef.current) return;
    const res = clientRef.current.requestGuestResolution(
      requestedPreset.width,
      requestedPreset.height,
      Boolean(requestedPreset.force)
    );
    if (res.sent) {
      callbacksRef.current.onResizeDispatched?.(res.width, res.height, true);
    }
  }, [requestedPreset]);

  // Debounced Automatic Guest Resolution Resize via RFB SetDesktopSize (8-pixel EDID-aligned).
  // Uses a 320ms settle debounce so XFCE/Xorg isn't flooded during window drag.
  useEffect(() => {
    if (
      scalingMode !== "auto_resize_guest" ||
      !extDesktopSupported ||
      viewportSize.width < 100 ||
      viewportSize.height < 100 ||
      !clientRef.current
    ) {
      return;
    }

    const dpr = window.devicePixelRatio || 1;
    const target = computeTargetViewportResolution(
      viewportSize.width,
      viewportSize.height,
      hidpiEnabled,
      dpr
    );
    const key = `${target.width}x${target.height}`;
    if (lastAutoTargetKeyRef.current !== key) {
      lastAutoTargetKeyRef.current = key;
      autoResyncCountRef.current = 0;
    }

    const timer = window.setTimeout(() => {
      const res = clientRef.current?.requestGuestResolution(target.width, target.height, false);
      if (res?.sent) {
        callbacksRef.current.onResizeDispatched?.(res.width, res.height, false);
      }
    }, 320);

    return () => window.clearTimeout(timer);
  }, [scalingMode, hidpiEnabled, extDesktopSupported, viewportSize.width, viewportSize.height]);

  // Smart boot/login settle re-sync: when a guest transitions through UEFI -> Kernel KMS ->
  // LightDM -> XFCE login and resets to a different mode while Auto-Fit is active, gently
  // re-assert the aligned viewport resolution (strictly capped at 3 retries per viewport size
  // so it can never oscillate).
  useEffect(() => {
    if (
      scalingMode !== "auto_resize_guest" ||
      !extDesktopSupported ||
      viewportSize.width < 100 ||
      viewportSize.height < 100 ||
      !clientRef.current
    ) {
      return;
    }
    const dpr = window.devicePixelRatio || 1;
    const target = computeTargetViewportResolution(
      viewportSize.width,
      viewportSize.height,
      hidpiEnabled,
      dpr
    );
    const mismatch =
      Math.abs(guestSize.width - target.width) > 8 ||
      Math.abs(guestSize.height - target.height) > 8;
    if (!mismatch || autoResyncCountRef.current >= 3) {
      return;
    }

    const timer = window.setTimeout(() => {
      autoResyncCountRef.current += 1;
      const res = clientRef.current?.requestGuestResolution(target.width, target.height, true);
      if (res?.sent) {
        callbacksRef.current.onResizeDispatched?.(res.width, res.height, false);
      }
    }, 700);
    return () => window.clearTimeout(timer);
  }, [
    guestSize.width,
    guestSize.height,
    scalingMode,
    hidpiEnabled,
    extDesktopSupported,
    viewportSize.width,
    viewportSize.height,
  ]);

  // Compute clean CSS canvas dimensions from current viewport + guest resolution
  const dpr = window.devicePixelRatio || 1;
  let canvasCssSize: { w: number; h: number } | null = null;
  if (viewportSize.width >= 100 && viewportSize.height >= 100) {
    if (scalingMode === "native_one_to_one") {
      const scaleDiv = hidpiEnabled ? dpr : 1;
      canvasCssSize = {
        w: Math.round(guestSize.width / scaleDiv),
        h: Math.round(guestSize.height / scaleDiv),
      };
    } else {
      const aspect = guestSize.width / Math.max(1, guestSize.height);
      let targetW = viewportSize.width;
      let targetH = targetW / aspect;
      if (targetH > viewportSize.height) {
        targetH = viewportSize.height;
        targetW = targetH * aspect;
      }
      canvasCssSize = { w: Math.round(targetW), h: Math.round(targetH) };
    }
  }

  // Only enable `image-rendering: pixelated` on exact physical 1:1 pixel mapping — never during
  // fractional Windows DPI scaling (125% / 150% / 175%) where nearest-neighbor blurs/jags fonts!
  const isOneToOnePhysical =
    canvasCssSize !== null &&
    Math.abs(canvasCssSize.w * dpr - guestSize.width) <= 2 &&
    Math.abs(canvasCssSize.h * dpr - guestSize.height) <= 2;
  const applyPixelCrisp = crispPixels && isOneToOnePhysical;

  // Keyboard capture & reliable release shortcut (keyed by physical e.code so Shift+Key
  // release ordering never leaves shifted keys stuck down in the guest!)
  useEffect(() => {
    onInputCaptureChange(captured);
    if (!captured) return;

    const releaseAllHeldKeys = () => {
      for (const { keysym, scancode } of pressedKeysRef.current.values()) {
        clientRef.current?.sendKey(keysym, false, scancode);
      }
      pressedKeysRef.current.clear();
      buttonMaskRef.current = 0;
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (matchesReleaseShortcut(e, releaseShortcut)) {
        e.preventDefault();
        e.stopPropagation();
        releaseAllHeldKeys();
        if (document.pointerLockElement) {
          document.exitPointerLock();
        }
        setCaptured(false);
        return;
      }

      const ks = keyboardEventToKeysym(e);
      const scancode = keyboardCodeToXtScancode(e.code);
      if (ks !== null || scancode > 0) {
        e.preventDefault();
        e.stopPropagation();
        const effectiveKs = ks ?? 0;
        const mapKey = e.code || `ks:${effectiveKs}`;
        pressedKeysRef.current.set(mapKey, { keysym: effectiveKs, scancode });
        clientRef.current?.sendKey(effectiveKs, true, scancode);
      }
    };

    const handleKeyUp = (e: KeyboardEvent) => {
      const ks = keyboardEventToKeysym(e);
      const scancode = keyboardCodeToXtScancode(e.code);
      const mapKey = e.code || `ks:${ks ?? 0}`;
      const recorded = pressedKeysRef.current.get(mapKey);
      if (recorded || ks !== null || scancode > 0) {
        e.preventDefault();
        e.stopPropagation();
        pressedKeysRef.current.delete(mapKey);
        const releaseKs = recorded ? recorded.keysym : ks ?? 0;
        const releaseSc = recorded ? recorded.scancode : scancode;
        clientRef.current?.sendKey(releaseKs, false, releaseSc);
      }
    };

    const handleBlur = () => {
      releaseAllHeldKeys();
      setCaptured(false);
    };

    const handleOutsideMouseDown = (e: MouseEvent) => {
      const vp = viewportRef.current;
      if (vp && e.target instanceof Node && !vp.contains(e.target)) {
        releaseAllHeldKeys();
        setCaptured(false);
      }
    };

    window.addEventListener("keydown", handleKeyDown, { capture: true });
    window.addEventListener("keyup", handleKeyUp, { capture: true });
    window.addEventListener("blur", handleBlur);
    window.addEventListener("mousedown", handleOutsideMouseDown, { capture: true });
    return () => {
      releaseAllHeldKeys();
      window.removeEventListener("keydown", handleKeyDown, { capture: true });
      window.removeEventListener("keyup", handleKeyUp, { capture: true });
      window.removeEventListener("blur", handleBlur);
      window.removeEventListener("mousedown", handleOutsideMouseDown, { capture: true });
    };
  }, [captured, releaseShortcut, onInputCaptureChange]);

  function mapPointerToGuest(e: React.MouseEvent<HTMLCanvasElement>): { x: number; y: number } {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    const scaleX = guestSize.width / Math.max(1, rect.width);
    const scaleY = guestSize.height / Math.max(1, rect.height);
    return {
      x: (e.clientX - rect.left) * scaleX,
      y: (e.clientY - rect.top) * scaleY,
    };
  }

  function updateMouseButton(button: number, down: boolean): number {
    const bit = button === 0 ? 1 : button === 1 ? 2 : button === 2 ? 4 : 0;
    if (down) buttonMaskRef.current |= bit;
    else buttonMaskRef.current &= ~bit;
    return buttonMaskRef.current;
  }

  function queuePointerMove(x: number, y: number, mask: number) {
    pendingPointerRef.current = { x, y, mask };
    if (pointerRafRef.current === null) {
      pointerRafRef.current = window.requestAnimationFrame(() => {
        pointerRafRef.current = null;
        const p = pendingPointerRef.current;
        if (p) {
          pendingPointerRef.current = null;
          clientRef.current?.sendPointer(p.x, p.y, p.mask);
        }
      });
    }
  }

  return (
    <div
      ref={viewportRef}
      className={`console-viewport ${fullscreen ? "fullscreen" : ""} ${
        scalingMode === "native_one_to_one" ? "allow-scroll" : ""
      }`}
      tabIndex={0}
      onClick={() => {
        if (!captured) setCaptured(true);
      }}
    >
      <canvas
        ref={canvasRef}
        className={`console-canvas ${fullscreen ? "fullscreen" : ""} ${
          applyPixelCrisp ? "pixel-crisp" : ""
        }`}
        style={{
          ...(canvasCssSize
            ? { width: `${canvasCssSize.w}px`, height: `${canvasCssSize.h}px` }
            : {}),
          cursor: canvasCursor,
        }}
        onContextMenu={(e) => e.preventDefault()}
        onMouseMove={(e) => {
          const { x, y } = mapPointerToGuest(e);
          queuePointerMove(x, y, buttonMaskRef.current);
        }}
        onMouseDown={(e) => {
          e.preventDefault();
          if (!captured) setCaptured(true);
          const { x, y } = mapPointerToGuest(e);
          const mask = updateMouseButton(e.button, true);
          pendingPointerRef.current = null;
          clientRef.current?.sendPointer(x, y, mask);
        }}
        onMouseUp={(e) => {
          e.preventDefault();
          const { x, y } = mapPointerToGuest(e);
          const mask = updateMouseButton(e.button, false);
          pendingPointerRef.current = null;
          clientRef.current?.sendPointer(x, y, mask);
        }}
        onWheel={(e) => {
          e.preventDefault();
          const { x, y } = mapPointerToGuest(e);
          const wheelBit = e.deltaY < 0 ? 8 : 16;
          clientRef.current?.sendPointer(x, y, buttonMaskRef.current | wheelBit);
          clientRef.current?.sendPointer(x, y, buttonMaskRef.current);
        }}
      />
    </div>
  );
}
