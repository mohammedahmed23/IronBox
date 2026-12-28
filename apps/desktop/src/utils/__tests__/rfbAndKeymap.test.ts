import { describe, expect, it } from "vitest";
import { formatBytes, formatRamMb, formatUptime, osProfileLabel } from "../format";
import {
  keyboardCodeToXtScancode,
  keyboardEventToKeysym,
  matchesReleaseShortcut,
} from "../keymap";
import {
  alignResolutionForVirtio,
  computeTargetViewportResolution,
  RESOLUTION_PRESETS,
} from "../displayResolutions";
import {
  bgraToCanvasU32,
  buildQemuExtendedKeyEvent,
  buildSetDesktopSizePacket,
  ByteStreamBuffer,
  computeVncAuthResponse,
} from "../rfbClient";

describe("RFB VNCAuth DES challenge-response", () => {
  it("produces deterministic 16-byte encrypted response and respects 8-char VNC password length", () => {
    const challenge = new Uint8Array([
      0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
      0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    ]);
    const resp1 = computeVncAuthResponse(challenge, "IronB123");
    const resp2 = computeVncAuthResponse(challenge, "IronB123EXTRA_IGNORED");
    const respDiff = computeVncAuthResponse(challenge, "OtherPwd");

    expect(resp1.length).toBe(16);
    expect(Array.from(resp1)).toEqual(Array.from(resp2));
    expect(Array.from(resp1)).not.toEqual(Array.from(respDiff));
  });
});

describe("Keyboard mapping and release shortcut detection", () => {
  it("maps standard special keys and printable ASCII to X11 KeySyms", () => {
    expect(keyboardEventToKeysym({ code: "Enter", key: "Enter" } as KeyboardEvent)).toBe(0xff0d);
    expect(keyboardEventToKeysym({ code: "Delete", key: "Delete" } as KeyboardEvent)).toBe(0xffff);
    expect(keyboardEventToKeysym({ code: "ControlLeft", key: "Control" } as KeyboardEvent)).toBe(0xffe3);
    expect(keyboardEventToKeysym({ code: "KeyA", key: "a" } as KeyboardEvent)).toBe(0x61);
    expect(keyboardEventToKeysym({ code: "KeyA", key: "A" } as KeyboardEvent)).toBe(0x41);
  });

  it("accurately evaluates release shortcuts", () => {
    const ctrlAltG = {
      code: "KeyG",
      key: "g",
      ctrlKey: true,
      altKey: true,
      shiftKey: false,
    } as KeyboardEvent;
    expect(matchesReleaseShortcut(ctrlAltG, "Ctrl+Alt+G")).toBe(true);
    expect(matchesReleaseShortcut(ctrlAltG, "RightCtrl")).toBe(false);

    const rightCtrl = {
      code: "ControlRight",
      key: "Control",
      ctrlKey: true,
      altKey: false,
      shiftKey: false,
    } as KeyboardEvent;
    expect(matchesReleaseShortcut(rightCtrl, "RightCtrl")).toBe(true);
  });
  it("maps XT Set-1 scancodes and encodes 12-byte QEMU Extended Key Event (-258) per ui/vnc.c", () => {
    expect(keyboardCodeToXtScancode("KeyA")).toBe(0x1e);
    expect(keyboardCodeToXtScancode("ArrowUp")).toBe(0xc8);
    expect(keyboardCodeToXtScancode("Delete")).toBe(0xd3);
    expect(keyboardCodeToXtScancode("ControlRight")).toBe(0x9d);

    const pkt = buildQemuExtendedKeyEvent(true, 0x0061, 0x1e);
    expect(pkt.length).toBe(12);
    const dv = new DataView(pkt.buffer);
    expect(pkt[0]).toBe(255); // VNC_MSG_CLIENT_QEMU
    expect(pkt[1]).toBe(0); // VNC_MSG_CLIENT_QEMU_EXT_KEY_EVENT
    expect(dv.getUint16(2, false)).toBe(1); // down-flag = 1
    expect(dv.getUint32(4, false)).toBe(0x0061); // keysym 'a'
    expect(dv.getUint32(8, false)).toBe(0x1e); // XT scancode KeyA
  });
});

describe("RFB pixel conversion and O(1) stream buffer", () => {
  it("converts native QEMU BGRA pixels to little-endian Canvas RGBA Uint32", () => {
    const u32 = new Uint32Array([bgraToCanvasU32(0x33, 0x22, 0x11)]);
    const bytes = new Uint8Array(u32.buffer);
    expect(Array.from(bytes)).toEqual([0x11, 0x22, 0x33, 0xff]);
  });

  it("streams, compacts, checkpoints, and grows cleanly across chunked reads", () => {
    const buf = new ByteStreamBuffer(32);
    for (let i = 0; i < 10; i++) {
      buf.push(new Uint8Array([i, i + 1, i + 2, i + 3, i + 4, i + 5, i + 6, i + 7]));
    }
    expect(buf.available).toBe(80);
    const mark = buf.checkpoint();
    expect(buf.readU16()).toBe(0x0001);
    buf.restore(mark);
    expect(buf.readU8()).toBe(0);
    expect(buf.readU8()).toBe(1);

    // Drain most bytes then push more to exercise in-place compaction
    expect(buf.readBytes(70)?.length).toBe(70);
    expect(buf.available).toBe(8);
    buf.push(new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]));
    expect(buf.available).toBe(12);
    const tail = buf.readBytes(12);
    expect(tail?.slice(-4)).toEqual(new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]));
    expect(buf.available).toBe(0);
  });
});

describe("Format helpers", () => {
  it("formats storage, RAM, uptime, and OS labels cleanly", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1024 * 1024 * 512)).toBe("512 MiB");
    expect(formatRamMb(4096)).toBe("4 GiB");
    expect(formatRamMb(512)).toBe("512 MiB");
    expect(formatUptime(3665)).toBe("1h 1m 5s");
    expect(osProfileLabel("kali_linux")).toBe("Kali Linux");
    expect(osProfileLabel("windows11")).toBe("Windows 11");
  });
});

describe("Resolution EDID alignment, HiDPI math, and RFB SetDesktopSize", () => {
  it("aligns arbitrary custom widths to multiple-of-8 EDID boundaries and even heights", () => {
    // 1462x914 -> 1456x914 (1456 % 8 === 0) so Xorg/XFCE modesetting accepts CVT EDID cleanly
    const res = alignResolutionForVirtio(1462, 914);
    expect(res).toEqual({ width: 1456, height: 914, adjusted: true });
    expect(res.width % 8).toBe(0);
    expect(res.height % 2).toBe(0);

    // Exact standard presets stay unadjusted
    expect(alignResolutionForVirtio(1920, 1080)).toEqual({
      width: 1920,
      height: 1080,
      adjusted: false,
    });
    expect(alignResolutionForVirtio(2560, 1440)).toEqual({
      width: 2560,
      height: 1440,
      adjusted: false,
    });

    // Clamps out-of-range inputs safely
    expect(alignResolutionForVirtio(200, 100)).toEqual({
      width: 640,
      height: 480,
      adjusted: true,
    });
    expect(alignResolutionForVirtio(9999, 5000)).toEqual({
      width: 5120,
      height: 2880,
      adjusted: true,
    });
  });

  it("computes 1x logical vs native HiDPI viewport targets cleanly", () => {
    // Windows 11 QHD display at 150% DPI scaling: 1462x914 logical viewport
    const logical = computeTargetViewportResolution(1462, 914, false, 1.5);
    expect(logical.width).toBe(1456);
    expect(logical.height).toBe(914);

    const physical = computeTargetViewportResolution(1462, 914, true, 1.5);
    expect(physical.width).toBe(2192);
    expect(physical.height).toBe(1370);
    expect(physical.width % 8).toBe(0);
  });

  it("encodes 24-byte SetDesktopSize preserving server screenId and flags", () => {
    const { packet, width, height } = buildSetDesktopSizePacket(1462, 914, 0x12345678, 0x00000003);
    expect(packet.length).toBe(24);
    expect(width).toBe(1456);
    expect(height).toBe(914);
    const dv = new DataView(packet.buffer);
    expect(packet[0]).toBe(251);
    expect(dv.getUint16(2, false)).toBe(1456);
    expect(dv.getUint16(4, false)).toBe(914);
    expect(packet[6]).toBe(1);
    expect(dv.getUint32(8, false)).toBe(0x12345678);
    expect(dv.getUint16(16, false)).toBe(1456);
    expect(dv.getUint16(18, false)).toBe(914);
    expect(dv.getUint32(20, false)).toBe(0x00000003);
  });

  it("ensures every built-in preset is 8px-width and 2px-height EDID-aligned", () => {
    expect(RESOLUTION_PRESETS.length).toBeGreaterThanOrEqual(12);
    for (const preset of RESOLUTION_PRESETS) {
      expect(preset.width % 8).toBe(0);
      expect(preset.height % 2).toBe(0);
    }
  });
});
