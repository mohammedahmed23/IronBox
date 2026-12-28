/**
 * Resolution catalog, VESA EDID/CVT 8-pixel alignment, HiDPI viewport target math,
 * and persistent custom resolution management for IronBox Linux & Windows guests.
 */

export interface ResolutionPreset {
  width: number;
  height: number;
  label: string;
  aspect: string;
  group: "16:9 Widescreen" | "16:10 Laptop / QHD+" | "Ultrawide & Classic";
}

export interface CustomResolution {
  width: number;
  height: number;
  label?: string;
}

export const MIN_GUEST_WIDTH = 640;
export const MAX_GUEST_WIDTH = 5120;
export const MIN_GUEST_HEIGHT = 480;
export const MAX_GUEST_HEIGHT = 2880;

export const RESOLUTION_PRESETS: ResolutionPreset[] = [
  // 16:9 Widescreen
  { width: 1280, height: 720, label: "HD", aspect: "16:9", group: "16:9 Widescreen" },
  { width: 1368, height: 768, label: "WXGA", aspect: "16:9", group: "16:9 Widescreen" },
  { width: 1600, height: 900, label: "HD+", aspect: "16:9", group: "16:9 Widescreen" },
  { width: 1920, height: 1080, label: "Full HD", aspect: "16:9", group: "16:9 Widescreen" },
  { width: 2560, height: 1440, label: "QHD", aspect: "16:9", group: "16:9 Widescreen" },
  { width: 3840, height: 2160, label: "4K UHD", aspect: "16:9", group: "16:9 Widescreen" },

  // 16:10 Laptop / QHD+
  { width: 1280, height: 800, label: "WXGA 16:10", aspect: "16:10", group: "16:10 Laptop / QHD+" },
  { width: 1440, height: 900, label: "WXGA+", aspect: "16:10", group: "16:10 Laptop / QHD+" },
  { width: 1680, height: 1050, label: "WSXGA+", aspect: "16:10", group: "16:10 Laptop / QHD+" },
  { width: 1920, height: 1200, label: "WUXGA", aspect: "16:10", group: "16:10 Laptop / QHD+" },
  { width: 2560, height: 1600, label: "WQXGA", aspect: "16:10", group: "16:10 Laptop / QHD+" },

  // Ultrawide & Classic
  { width: 2560, height: 1080, label: "Ultrawide FHD", aspect: "21:9", group: "Ultrawide & Classic" },
  { width: 3440, height: 1440, label: "Ultrawide QHD", aspect: "21:9", group: "Ultrawide & Classic" },
  { width: 1024, height: 768, label: "XGA", aspect: "4:3", group: "Ultrawide & Classic" },
];

export const PRESET_GROUPS: ResolutionPreset["group"][] = [
  "16:9 Widescreen",
  "16:10 Laptop / QHD+",
  "Ultrawide & Classic",
];

/**
 * Aligns any requested guest resolution to QEMU `virtio-vga` EDID / VESA CVT-safe bounds:
 * - Horizontal width clamped to `[640, 5120]` and aligned to a **multiple of 8**
 *   (required by EDID Detailed Timing Descriptors & Xorg `modesetting` / Kali XFCE).
 * - Vertical height clamped to `[480, 2880]` and aligned to an **even** integer.
 */
export function alignResolutionForVirtio(
  rawWidth: number,
  rawHeight: number
): { width: number; height: number; adjusted: boolean } {
  const safeW = Number.isFinite(rawWidth) ? Math.round(rawWidth) : 1280;
  const safeH = Number.isFinite(rawHeight) ? Math.round(rawHeight) : 720;

  const clampedW = Math.max(MIN_GUEST_WIDTH, Math.min(MAX_GUEST_WIDTH, safeW));
  const clampedH = Math.max(MIN_GUEST_HEIGHT, Math.min(MAX_GUEST_HEIGHT, safeH));

  const width = Math.max(MIN_GUEST_WIDTH, Math.floor(clampedW / 8) * 8);
  const height = Math.max(MIN_GUEST_HEIGHT, Math.floor(clampedH / 2) * 2);

  return {
    width,
    height,
    adjusted: width !== safeW || height !== safeH,
  };
}

/**
 * Computes the aligned guest framebuffer target for the current console viewport container.
 * - `hidpiEnabled = false`: uses CSS logical pixels (`1×`) so Linux & Kali XFCE text matches
 *   Windows 11's native display scaling without microscopic UI elements.
 * - `hidpiEnabled = true`: multiplies by `devicePixelRatio` for native physical pixels when
 *   the guest OS itself is configured for HiDPI (150% / 200%) scaling.
 */
export function computeTargetViewportResolution(
  viewportWidth: number,
  viewportHeight: number,
  hidpiEnabled: boolean,
  devicePixelRatio = 1
): { width: number; height: number; adjusted: boolean } {
  const scale = hidpiEnabled ? Math.max(1, devicePixelRatio || 1) : 1;
  return alignResolutionForVirtio(viewportWidth * scale, viewportHeight * scale);
}

const CUSTOM_RES_STORAGE_KEY = "ironbox.customResolutions.v1";

export function loadCustomResolutions(): CustomResolution[] {
  try {
    const raw = window.localStorage.getItem(CUSTOM_RES_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter(
        (item): item is CustomResolution =>
          item &&
          typeof item.width === "number" &&
          typeof item.height === "number" &&
          item.width >= MIN_GUEST_WIDTH &&
          item.width <= MAX_GUEST_WIDTH &&
          item.height >= MIN_GUEST_HEIGHT &&
          item.height <= MAX_GUEST_HEIGHT
      )
      .slice(0, 12);
  } catch {
    return [];
  }
}

export function saveCustomResolution(width: number, height: number, label?: string): CustomResolution[] {
  const aligned = alignResolutionForVirtio(width, height);
  const existing = loadCustomResolutions().filter(
    (r) => !(r.width === aligned.width && r.height === aligned.height)
  );
  const next: CustomResolution[] = [
    { width: aligned.width, height: aligned.height, label: label?.trim() || undefined },
    ...existing,
  ].slice(0, 12);
  try {
    window.localStorage.setItem(CUSTOM_RES_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // ignore storage quota errors
  }
  return next;
}

export function removeCustomResolution(width: number, height: number): CustomResolution[] {
  const next = loadCustomResolutions().filter(
    (r) => !(r.width === width && r.height === height)
  );
  try {
    window.localStorage.setItem(CUSTOM_RES_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // ignore
  }
  return next;
}

/**
 * Generates a copy-pasteable 1-command Linux X11/XFCE udev + xrandr auto-resize installer.
 * Makes Kali XFCE, Parrot MATE, Debian XFCE, and Arch X11 automatically apply QEMU virtio-vga
 * EDID resizes and custom resolutions on every window resize and fullscreen toggle.
 */
export const LINUX_XFCE_AUTORESIZE_SETUP_CMD = [
  `sudo tee /usr/local/bin/ironbox-xrandr-resize >/dev/null <<'EOF'`,
  `#!/bin/sh`,
  `for sock in /tmp/.X11-unix/X*; do`,
  `  [ -S "$sock" ] || continue`,
  `  DISP=":\${sock##*X}"`,
  `  XAUTH=""`,
  `  for pe in /proc/[0-9]*/environ; do`,
  `    [ -r "$pe" ] || continue`,
  `    if tr '\\0' '\\n' < "$pe" 2>/dev/null | grep -qx "DISPLAY=$DISP"; then`,
  `      C=$(tr '\\0' '\\n' < "$pe" 2>/dev/null | sed -n 's/^XAUTHORITY=//p' | head -n1)`,
  `      [ -n "$C" ] && [ -r "$C" ] && XAUTH="$C" && break`,
  `    fi`,
  `  done`,
  `  [ -z "$XAUTH" ] && for f in /home/*/.Xauthority /root/.Xauthority; do [ -r "$f" ] && XAUTH="$f" && break; done`,
  `  OUT=$(DISPLAY="$DISP" XAUTHORITY="$XAUTH" xrandr --query 2>/dev/null | awk '/ connected/{print $1; exit}')`,
  `  [ -n "$OUT" ] && DISPLAY="$DISP" XAUTHORITY="$XAUTH" xrandr --output "$OUT" --auto >/dev/null 2>&1`,
  `done`,
  `EOF`,
  `sudo chmod +x /usr/local/bin/ironbox-xrandr-resize`,
  `echo 'ACTION=="change", SUBSYSTEM=="drm", ENV{HOTPLUG}=="1", RUN+="/usr/local/bin/ironbox-xrandr-resize"' | sudo tee /etc/udev/rules.d/50-ironbox-resize.rules >/dev/null`,
  `sudo udevadm control --reload-rules`,
].join("\n");
