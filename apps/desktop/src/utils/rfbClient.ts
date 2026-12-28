/**
 * High-performance clean-room RFB 3.8 (RFC 6143) WebSocket client for IronBox's embedded VM console.
 *
 * Performance & Protocol Architecture:
 * - O(1) amortized ring/compacting stream buffer (eliminates O(N^2) allocations across WS chunks)
 * - Zero-rewind stateful incremental decoders for Raw (0), Hextile (5), and CopyRect (1)
 * - Persistent 32-bit `ImageData` / `Uint32Array` shadow framebuffer with single dirty-rect
 *   `requestAnimationFrame` blit (eliminates per-tile `createImageData` / `putImageData` stalls)
 * - Native QEMU PIXMAN_x8r8g8b8 (BGRA LE) pixel format to bypass server-side color conversion
 * - Security Type 1 (None) and Security Type 2 (VNCAuth with RFC 6143 bit-reversed 56-bit DES)
 * - Automatic guest resolution switching via RFB SetDesktopSize (msg 251 -> QEMU virtio-vga)
 * - QEMU Extended Key Event (-258) layout-independent XT scancodes
 * - Rich Cursor (-239) native CSS cursor rendering
 * - Bidirectional clipboard sync via ClientCutText / ServerCutText (bridged by QEMU qemu-vdagent)
 */

import { alignResolutionForVirtio } from "./displayResolutions";

export type RfbConnectionState = "disconnected" | "connecting" | "authenticating" | "connected" | "error";

export interface RfbTelemetry {
  state: RfbConnectionState;
  desktopName: string;
  width: number;
  height: number;
  fps: number;
  extendedDesktopSizeSupported: boolean;
  qemuExtendedKeySupported: boolean;
  lastResizeStatus: number;
  lastError: string | null;
}

export interface RfbClientCallbacks {
  onStateChange: (telemetry: RfbTelemetry) => void;
  onServerClipboard: (text: string) => void;
  onCursorChange?: (cssCursor: string) => void;
}

// ---- RFC 6143 VNCAuth 56-bit DES (pure TypeScript, zero external dependencies) ----

const IP = [
  58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
  62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
  57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
  61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP = [
  40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
  38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
  36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
  34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const PC1 = [
  57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
  10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
  63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
  14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];
const PC2 = [
  14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
  26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
  51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const E_TABLE = [
  32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11,
  12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
  22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const P_TABLE = [
  16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
  2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
];
const S_BOXES = [
  [
    14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
    0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
    4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
    15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
  ],
  [
    15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
    3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
    0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
    13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
  ],
  [
    10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
    13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
    13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
    1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
  ],
  [
    7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
    13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
    10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
    3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
  ],
  [
    2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
    14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
    4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
    11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
  ],
  [
    12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
    10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
    9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
    4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
  ],
  [
    4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
    13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
    1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
    6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
  ],
  [
    13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
    1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
    7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
    2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
  ],
];

function reverseByteBits(b: number): number {
  let out = 0;
  for (let i = 0; i < 8; i++) {
    out = (out << 1) | ((b >> i) & 1);
  }
  return out;
}

function getBit(bytes: Uint8Array, bitPos1Based: number): number {
  const idx = bitPos1Based - 1;
  return (bytes[idx >> 3] >> (7 - (idx & 7))) & 1;
}

function permuteBits(src: Uint8Array, table: number[]): Uint8Array {
  const out = new Uint8Array(table.length / 8);
  for (let i = 0; i < table.length; i++) {
    if (getBit(src, table[i])) {
      out[i >> 3] |= 1 << (7 - (i & 7));
    }
  }
  return out;
}

function desEncryptBlock(block: Uint8Array, key8: Uint8Array): Uint8Array {
  let c = 0;
  let d = 0;
  for (let i = 0; i < 28; i++) {
    c = (c << 1) | getBit(key8, PC1[i]);
    d = (d << 1) | getBit(key8, PC1[i + 28]);
  }
  const subkeys: Uint8Array[] = [];
  for (let r = 0; r < 16; r++) {
    const sh = SHIFTS[r];
    c = ((c << sh) | (c >>> (28 - sh))) & 0x0fffffff;
    d = ((d << sh) | (d >>> (28 - sh))) & 0x0fffffff;
    const cd = new Uint8Array(7);
    for (let i = 0; i < 28; i++) {
      if ((c >>> (27 - i)) & 1) cd[i >> 3] |= 1 << (7 - (i & 7));
      if ((d >>> (27 - i)) & 1) cd[(i + 28) >> 3] |= 1 << (7 - ((i + 28) & 7));
    }
    subkeys.push(permuteBits(cd, PC2));
  }

  const permuted = permuteBits(block, IP);
  const dv = new DataView(permuted.buffer);
  let L = dv.getUint32(0, false);
  let R = dv.getUint32(4, false);

  for (let r = 0; r < 16; r++) {
    const rBytes = new Uint8Array(4);
    new DataView(rBytes.buffer).setUint32(0, R, false);
    const expanded = permuteBits(rBytes, E_TABLE);
    for (let i = 0; i < 6; i++) expanded[i] ^= subkeys[r][i];

    let sOut = 0;
    for (let s = 0; s < 8; s++) {
      const bitOffset = s * 6;
      let six = 0;
      for (let b = 0; b < 6; b++) {
        six = (six << 1) | getBit(expanded, bitOffset + b + 1);
      }
      const row = ((six & 0x20) >> 4) | (six & 1);
      const col = (six >> 1) & 0x0f;
      sOut = (sOut << 4) | S_BOXES[s][row * 16 + col];
    }

    const sBytes = new Uint8Array(4);
    new DataView(sBytes.buffer).setUint32(0, sOut >>> 0, false);
    const pOut = permuteBits(sBytes, P_TABLE);
    const fVal = new DataView(pOut.buffer).getUint32(0, false);

    const nextR = (L ^ fVal) >>> 0;
    L = R;
    R = nextR;
  }

  const preFinal = new Uint8Array(8);
  const preDv = new DataView(preFinal.buffer);
  preDv.setUint32(0, R, false);
  preDv.setUint32(4, L, false);
  return permuteBits(preFinal, FP);
}

/** Computes the RFC 6143 VNCAuth 16-byte challenge response for an 8-char password. */
export function computeVncAuthResponse(challenge16: Uint8Array, password: string): Uint8Array {
  const key = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    const ch = i < password.length ? password.charCodeAt(i) & 0xff : 0;
    key[i] = reverseByteBits(ch);
  }
  const out = new Uint8Array(16);
  out.set(desEncryptBlock(challenge16.subarray(0, 8), key), 0);
  out.set(desEncryptBlock(challenge16.subarray(8, 16), key), 8);
  return out;
}

/**
 * Encodes a 12-byte QEMU Extended Key Event message (RFB pseudo-encoding -258).
 * Exact wire layout verified against QEMU `ui/vnc.c`:
 *   [u8 255][u8 0][u16 down_flag][u32 keysym][u32 xt_keycode]
 */
export function buildQemuExtendedKeyEvent(
  down: boolean,
  keysym: number,
  xtKeycode: number
): Uint8Array {
  const msg = new Uint8Array(12);
  const dv = new DataView(msg.buffer);
  msg[0] = 255; // VNC_MSG_CLIENT_QEMU
  msg[1] = 0; // VNC_MSG_CLIENT_QEMU_EXT_KEY_EVENT
  dv.setUint16(2, down ? 1 : 0, false);
  dv.setUint32(4, keysym >>> 0, false);
  dv.setUint32(8, xtKeycode >>> 0, false);
  return msg;
}

/**
 * Encodes an RFB SetDesktopSize (msg 251) packet with 8-pixel EDID-aligned width and
 * server-advertised `screenId` / `screenFlags` per the ExtendedDesktopSize (-308) spec.
 */
export function buildSetDesktopSizePacket(
  targetWidth: number,
  targetHeight: number,
  screenId = 0,
  screenFlags = 0
): { packet: Uint8Array; width: number; height: number } {
  const { width: w, height: h } = alignResolutionForVirtio(targetWidth, targetHeight);
  const msg = new Uint8Array(24);
  const dv = new DataView(msg.buffer);
  msg[0] = 251; // SetDesktopSize
  dv.setUint16(2, w, false);
  dv.setUint16(4, h, false);
  msg[6] = 1; // number-of-screens
  dv.setUint32(8, screenId >>> 0, false);
  dv.setUint16(12, 0, false); // x-position
  dv.setUint16(14, 0, false); // y-position
  dv.setUint16(16, w, false);
  dv.setUint16(18, h, false);
  dv.setUint32(20, screenFlags >>> 0, false);
  return { packet: msg, width: w, height: h };
}

/**
 * Converts one QEMU native PIXMAN_x8r8g8b8 little-endian pixel `[B, G, R, X]` into a
 * Canvas `ImageData` little-endian `Uint32` pixel `[R, G, B, 255]`.
 */
export function bgraToCanvasU32(b: number, g: number, r: number): number {
  return (r | (g << 8) | (b << 16) | 0xff000000) >>> 0;
}

// ---- O(1) Amortized Growable Stream Buffer ----

const MAX_STREAM_BUFFER_BYTES = 128 * 1024 * 1024; // 128 MiB hard OOM guard

export class ByteStreamBuffer {
  private buf: Uint8Array;
  private readPos = 0;
  private writePos = 0;

  constructor(initialCapacity = 256 * 1024) {
    this.buf = new Uint8Array(initialCapacity);
  }

  push(chunk: Uint8Array): void {
    const chunkLen = chunk.length;
    if (chunkLen === 0) return;

    if (this.readPos === this.writePos) {
      this.readPos = 0;
      this.writePos = 0;
    }

    const remaining = this.writePos - this.readPos;
    const needed = this.writePos + chunkLen;

    if (needed > this.buf.length) {
      if (remaining + chunkLen <= this.buf.length) {
        // Compact in-place without allocating
        this.buf.copyWithin(0, this.readPos, this.writePos);
        this.readPos = 0;
        this.writePos = remaining;
      } else {
        if (remaining + chunkLen > MAX_STREAM_BUFFER_BYTES) {
          throw new Error("RFB stream buffer exceeded 128 MiB safety limit.");
        }
        // Exponential growth for O(1) amortized append
        let newCap = Math.min(
          MAX_STREAM_BUFFER_BYTES,
          Math.max(this.buf.length * 2, remaining + chunkLen)
        );
        if (newCap < 256 * 1024) newCap = 256 * 1024;
        const next = new Uint8Array(newCap);
        if (remaining > 0) {
          next.set(this.buf.subarray(this.readPos, this.writePos), 0);
        }
        this.buf = next;
        this.readPos = 0;
        this.writePos = remaining;
      }
    }

    this.buf.set(chunk, this.writePos);
    this.writePos += chunkLen;
  }

  get available(): number {
    return this.writePos - this.readPos;
  }

  checkpoint(): number {
    return this.readPos;
  }

  restore(pos: number): void {
    this.readPos = pos;
  }

  /** Direct access to backing buffer + current offset for zero-copy pixel blits. */
  rawBuffer(): Uint8Array {
    return this.buf;
  }

  consume(n: number): number {
    const start = this.readPos;
    this.readPos += n;
    if (this.readPos === this.writePos) {
      this.readPos = 0;
      this.writePos = 0;
    }
    return start;
  }

  readBytes(n: number): Uint8Array | null {
    if (this.available < n) return null;
    const start = this.readPos;
    this.readPos += n;
    return this.buf.subarray(start, start + n);
  }

  readU8(): number | null {
    if (this.available < 1) return null;
    return this.buf[this.readPos++];
  }

  readU16(): number | null {
    if (this.available < 2) return null;
    const v = (this.buf[this.readPos] << 8) | this.buf[this.readPos + 1];
    this.readPos += 2;
    return v;
  }

  readU32(): number | null {
    if (this.available < 4) return null;
    const v =
      ((this.buf[this.readPos] << 24) |
        (this.buf[this.readPos + 1] << 16) |
        (this.buf[this.readPos + 2] << 8) |
        this.buf[this.readPos + 3]) >>>
      0;
    this.readPos += 4;
    return v;
  }

  readI32(): number | null {
    const u = this.readU32();
    return u === null ? null : u | 0;
  }
}

type ProtocolPhase =
  | "version"
  | "security_types"
  | "vnc_challenge"
  | "security_result"
  | "server_init"
  | "normal";

type ActiveRectState =
  | { kind: "raw"; x: number; y: number; w: number; h: number; row: number }
  | {
      kind: "hextile";
      rx: number;
      ry: number;
      rw: number;
      rh: number;
      tilesX: number;
      tilesY: number;
      tx: number;
      ty: number;
    }
  | { kind: "copyrect"; x: number; y: number; w: number; h: number }
  | { kind: "cursor"; hotX: number; hotY: number; w: number; h: number }
  | { kind: "ext_desktop_size"; reason: number; status: number; w: number; h: number };

export class RfbClient {
  private ws: WebSocket | null = null;
  private reader = new ByteStreamBuffer();
  private phase: ProtocolPhase = "version";
  private canvas: HTMLCanvasElement;
  private ctx: CanvasRenderingContext2D;
  private callbacks: RfbClientCallbacks;
  private password = "";

  // Persistent shadow framebuffer (eliminates per-tile ImageData allocations)
  private fbImageData: ImageData | null = null;
  private fbU32: Uint32Array | null = null;

  // Batched dirty rectangle flushed once per vsync via requestAnimationFrame
  private dirtyMinX = Infinity;
  private dirtyMinY = Infinity;
  private dirtyMaxX = 0;
  private dirtyMaxY = 0;
  private rafId: number | null = null;

  private width = 0;
  private height = 0;
  private desktopName = "";
  private extendedDesktopSizeSupported = false;
  private qemuExtendedKeySupported = false;
  private screenId = 0;
  private screenFlags = 0;
  private lastResizeStatus = 0;
  private state: RfbConnectionState = "disconnected";
  private lastError: string | null = null;

  // Stateful zero-rewind rectangle decoder
  private pendingRects = 0;
  private activeRect: ActiveRectState | null = null;
  private frameCounter = 0;
  private lastFpsSample = performance.now();
  private currentFps = 0;
  private fpsTimer: number | null = null;

  // Persistent Hextile colors (packed Canvas RGBA u32)
  private hextileBgU32 = 0xff000000;
  private hextileFgU32 = 0xffffffff;

  // Reusable tiny canvas for Rich Cursor (-239) PNG data URLs
  private cursorCanvas: HTMLCanvasElement | null = null;

  constructor(canvas: HTMLCanvasElement, callbacks: RfbClientCallbacks) {
    this.canvas = canvas;
    const ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) {
      throw new Error("Unable to acquire 2D canvas context for VM display.");
    }
    this.ctx = ctx;
    this.callbacks = callbacks;
  }

  connect(wsUrl: string, vncPassword: string): void {
    this.disconnect();
    this.password = vncPassword;
    this.phase = "version";
    this.reader = new ByteStreamBuffer();
    this.pendingRects = 0;
    this.activeRect = null;
    this.extendedDesktopSizeSupported = false;
    this.qemuExtendedKeySupported = false;
    this.screenId = 0;
    this.screenFlags = 0;
    this.lastResizeStatus = 0;
    this.lastError = null;
    this.setState("connecting");

    const ws = new WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";
    this.ws = ws;

    ws.onopen = () => {
      this.setState("authenticating");
    };

    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        try {
          this.reader.push(new Uint8Array(ev.data));
          this.processIncoming();
        } catch (err) {
          this.lastError = String(err);
          this.setState("error");
          this.disconnect();
        }
      }
    };

    ws.onerror = () => {
      this.lastError = "Display WebSocket connection error.";
      this.setState("error");
    };

    ws.onclose = () => {
      if (this.state !== "error") {
        this.setState("disconnected");
      }
      this.stopTimers();
    };

    this.fpsTimer = window.setInterval(() => {
      const now = performance.now();
      const dt = (now - this.lastFpsSample) / 1000;
      if (dt > 0) {
        this.currentFps = Math.round(this.frameCounter / dt);
        this.frameCounter = 0;
        this.lastFpsSample = now;
        this.emitTelemetry();
      }
    }, 1000);
  }

  disconnect(): void {
    this.stopTimers();
    this.activeRect = null;
    this.pendingRects = 0;
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
    this.setState("disconnected");
  }

  private stopTimers(): void {
    if (this.fpsTimer !== null) {
      window.clearInterval(this.fpsTimer);
      this.fpsTimer = null;
    }
    if (this.rafId !== null) {
      window.cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
  }

  private setState(next: RfbConnectionState): void {
    this.state = next;
    this.emitTelemetry();
  }

  private emitTelemetry(): void {
    this.callbacks.onStateChange({
      state: this.state,
      desktopName: this.desktopName,
      width: this.width,
      height: this.height,
      fps: this.currentFps,
      extendedDesktopSizeSupported: this.extendedDesktopSizeSupported,
      qemuExtendedKeySupported: this.qemuExtendedKeySupported,
      lastResizeStatus: this.lastResizeStatus,
      lastError: this.lastError,
    });
  }

  private sendBytes(bytes: Uint8Array): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(bytes);
    }
  }

  private markDirty(x: number, y: number, w: number, h: number): void {
    if (w <= 0 || h <= 0) return;
    const x2 = x + w;
    const y2 = y + h;
    if (x < this.dirtyMinX) this.dirtyMinX = x;
    if (y < this.dirtyMinY) this.dirtyMinY = y;
    if (x2 > this.dirtyMaxX) this.dirtyMaxX = x2;
    if (y2 > this.dirtyMaxY) this.dirtyMaxY = y2;

    if (this.rafId === null) {
      this.rafId = window.requestAnimationFrame(() => {
        this.rafId = null;
        this.flushDirtyRect();
      });
    }
  }

  private flushDirtyRect(): void {
    if (!this.fbImageData || this.dirtyMinX >= this.dirtyMaxX || this.dirtyMinY >= this.dirtyMaxY) {
      return;
    }
    const x = Math.max(0, Math.min(this.width, this.dirtyMinX));
    const y = Math.max(0, Math.min(this.height, this.dirtyMinY));
    const x2 = Math.max(x, Math.min(this.width, this.dirtyMaxX));
    const y2 = Math.max(y, Math.min(this.height, this.dirtyMaxY));

    this.dirtyMinX = Infinity;
    this.dirtyMinY = Infinity;
    this.dirtyMaxX = 0;
    this.dirtyMaxY = 0;

    if (x2 > x && y2 > y) {
      this.ctx.putImageData(this.fbImageData, 0, 0, x, y, x2 - x, y2 - y);
    }
  }

  private processIncoming(): void {
    while (true) {
      const mark = this.reader.checkpoint();
      let progressed = false;

      if (this.phase === "version") {
        const ver = this.reader.readBytes(12);
        if (!ver) break;
        this.sendBytes(new TextEncoder().encode("RFB 003.008\n"));
        this.phase = "security_types";
        progressed = true;
      } else if (this.phase === "security_types") {
        const count = this.reader.readU8();
        if (count === null) break;
        if (count === 0) {
          const reasonLen = this.reader.readU32();
          if (reasonLen === null) {
            this.reader.restore(mark);
            break;
          }
          if (reasonLen > 65536) {
            this.lastError = `RFB security error reason (${reasonLen} bytes) exceeds 64 KiB safety limit.`;
            this.setState("error");
            this.disconnect();
            return;
          }
          const reasonBytes = this.reader.readBytes(reasonLen);
          if (!reasonBytes) {
            this.reader.restore(mark);
            break;
          }
          this.lastError = new TextDecoder().decode(reasonBytes);
          this.setState("error");
          this.disconnect();
          return;
        }
        const types = this.reader.readBytes(count);
        if (!types) {
          this.reader.restore(mark);
          break;
        }
        if (types.includes(2)) {
          this.sendBytes(new Uint8Array([2]));
          this.phase = "vnc_challenge";
        } else if (types.includes(1)) {
          this.sendBytes(new Uint8Array([1]));
          this.phase = "security_result";
        } else {
          this.lastError = `Unsupported RFB security types: [${Array.from(types).join(", ")}]`;
          this.setState("error");
          this.disconnect();
          return;
        }
        progressed = true;
      } else if (this.phase === "vnc_challenge") {
        const challenge = this.reader.readBytes(16);
        if (!challenge) break;
        const response = computeVncAuthResponse(challenge, this.password);
        this.sendBytes(response);
        this.phase = "security_result";
        progressed = true;
      } else if (this.phase === "security_result") {
        const status = this.reader.readU32();
        if (status === null) break;
        if (status !== 0) {
          this.lastError = "VNC authentication rejected by QEMU.";
          this.setState("error");
          this.disconnect();
          return;
        }
        this.sendBytes(new Uint8Array([1]));
        this.phase = "server_init";
        progressed = true;
      } else if (this.phase === "server_init") {
        const w = this.reader.readU16();
        const h = this.reader.readU16();
        const pf = this.reader.readBytes(16);
        const nameLen = this.reader.readU32();
        if (w === null || h === null || !pf || nameLen === null) {
          this.reader.restore(mark);
          break;
        }
        if (nameLen > 65536) {
          this.lastError = `RFB desktop name length ${nameLen} exceeds 64 KiB safety limit.`;
          this.setState("error");
          this.disconnect();
          break;
        }
        const nameBytes = this.reader.readBytes(nameLen);
        if (!nameBytes) {
          this.reader.restore(mark);
          break;
        }
        this.desktopName = new TextDecoder().decode(nameBytes);
        this.resizeCanvas(w, h);
        this.sendClientPixelFormat();
        this.sendClientEncodings();
        this.phase = "normal";
        this.setState("connected");
        this.requestFramebufferUpdate(false);
        progressed = true;
      } else if (this.phase === "normal") {
        progressed = this.processNormalMessage();
      }

      if (!progressed) break;
    }
  }

  private resizeCanvas(w: number, h: number): void {
    if (w <= 0 || h <= 0 || w > 8192 || h > 8192) return;
    const changed = this.width !== w || this.height !== h || !this.fbImageData;
    this.width = w;
    this.height = h;
    if (changed) {
      this.canvas.width = w;
      this.canvas.height = h;
      this.fbImageData = this.ctx.createImageData(w, h);
      this.fbU32 = new Uint32Array(this.fbImageData.data.buffer);
      this.fbU32.fill(0xff000000);
      this.dirtyMinX = 0;
      this.dirtyMinY = 0;
      this.dirtyMaxX = w;
      this.dirtyMaxY = h;
      this.flushDirtyRect();
    }
    this.emitTelemetry();
  }

  private sendClientPixelFormat(): void {
    // Request QEMU's native PIXMAN_x8r8g8b8 little-endian format (B=0, G=8, R=16) so QEMU
    // uses its zero-overhead memcpy path instead of per-pixel software color conversion.
    const msg = new Uint8Array(20);
    msg[0] = 0; // SetPixelFormat
    msg[4] = 32; // bits-per-pixel
    msg[5] = 24; // depth
    msg[6] = 0; // big-endian = false (little-endian)
    msg[7] = 1; // true-colour = true
    const dv = new DataView(msg.buffer);
    dv.setUint16(8, 255, false); // red-max
    dv.setUint16(10, 255, false); // green-max
    dv.setUint16(12, 255, false); // blue-max
    msg[14] = 16; // red-shift
    msg[15] = 8; // green-shift
    msg[16] = 0; // blue-shift
    this.sendBytes(msg);
  }

  private sendClientEncodings(): void {
    const encodings = [
      1, // CopyRect
      5, // Hextile (fast stateful tile decoder into persistent Uint32Array)
      0, // Raw (streaming row-by-row decoder)
      -308, // ExtendedDesktopSize (enables SetDesktopSize automatic guest resize)
      -258, // QEMU Extended Key Event (layout-independent XT scancodes)
      -239, // Rich Cursor pseudo-encoding
      -223, // DesktopSize
    ];
    const msg = new Uint8Array(4 + encodings.length * 4);
    const dv = new DataView(msg.buffer);
    msg[0] = 2; // SetEncodings
    dv.setUint16(2, encodings.length, false);
    encodings.forEach((enc, idx) => {
      dv.setInt32(4 + idx * 4, enc, false);
    });
    this.sendBytes(msg);
  }

  requestFramebufferUpdate(incremental: boolean): void {
    if (this.phase !== "normal" || this.width <= 0 || this.height <= 0) return;
    const msg = new Uint8Array(10);
    const dv = new DataView(msg.buffer);
    msg[0] = 3; // FramebufferUpdateRequest
    msg[1] = incremental ? 1 : 0;
    dv.setUint16(2, 0, false);
    dv.setUint16(4, 0, false);
    dv.setUint16(6, this.width, false);
    dv.setUint16(8, this.height, false);
    this.sendBytes(msg);
  }

  private processNormalMessage(): boolean {
    if (this.activeRect !== null) {
      return this.continueActiveRect();
    }
    if (this.pendingRects > 0) {
      return this.startNextRect();
    }

    const mark = this.reader.checkpoint();
    const msgType = this.reader.readU8();
    if (msgType === null) return false;

    if (msgType === 0) {
      // FramebufferUpdate
      const pad = this.reader.readU8();
      const numRects = this.reader.readU16();
      if (pad === null || numRects === null) {
        this.reader.restore(mark);
        return false;
      }
      this.pendingRects = numRects;
      if (numRects === 0) {
        this.requestFramebufferUpdate(true);
      }
      return true;
    }

    if (msgType === 1) {
      // SetColourMapEntries (skip)
      const pad = this.reader.readU8();
      const first = this.reader.readU16();
      const count = this.reader.readU16();
      if (pad === null || first === null || count === null) {
        this.reader.restore(mark);
        return false;
      }
      if (!this.reader.readBytes(count * 6)) {
        this.reader.restore(mark);
        return false;
      }
      return true;
    }

    if (msgType === 2) {
      // Bell
      return true;
    }

    if (msgType === 3) {
      // ServerCutText (guest -> host clipboard, capped at 2 MiB against untrusted guest DoS)
      const pad = this.reader.readBytes(3);
      const len = this.reader.readU32();
      if (!pad || len === null) {
        this.reader.restore(mark);
        return false;
      }
      if (len > 2 * 1024 * 1024) {
        this.lastError = `Guest clipboard payload (${len} bytes) exceeds 2 MiB safety limit.`;
        this.setState("error");
        this.disconnect();
        return false;
      }
      const textBytes = this.reader.readBytes(len);
      if (!textBytes) {
        this.reader.restore(mark);
        return false;
      }
      const text = new TextDecoder("latin1").decode(textBytes);
      this.callbacks.onServerClipboard(text);
      return true;
    }

    this.lastError = `Unexpected RFB server message type ${msgType}`;
    this.setState("error");
    this.disconnect();
    return false;
  }

  private finishRect(): void {
    this.activeRect = null;
    this.pendingRects--;
    if (this.pendingRects === 0) {
      this.frameCounter++;
      this.requestFramebufferUpdate(true);
    }
  }

  private startNextRect(): boolean {
    const mark = this.reader.checkpoint();
    const x = this.reader.readU16();
    const y = this.reader.readU16();
    const w = this.reader.readU16();
    const h = this.reader.readU16();
    const encoding = this.reader.readI32();

    if (x === null || y === null || w === null || h === null || encoding === null) {
      this.reader.restore(mark);
      return false;
    }

    if (encoding === 0) {
      if (w === 0 || h === 0) {
        this.finishRect();
        return true;
      }
      this.activeRect = { kind: "raw", x, y, w, h, row: 0 };
      return true;
    }

    if (encoding === 1) {
      this.activeRect = { kind: "copyrect", x, y, w, h };
      return true;
    }

    if (encoding === 5) {
      if (w === 0 || h === 0) {
        this.finishRect();
        return true;
      }
      this.activeRect = {
        kind: "hextile",
        rx: x,
        ry: y,
        rw: w,
        rh: h,
        tilesX: Math.ceil(w / 16),
        tilesY: Math.ceil(h / 16),
        tx: 0,
        ty: 0,
      };
      return true;
    }

    if (encoding === -258) {
      this.qemuExtendedKeySupported = true;
      this.emitTelemetry();
      this.finishRect();
      return true;
    }

    if (encoding === -239) {
      if (w > 256 || h > 256) {
        this.lastError = `RFB Rich Cursor dimensions (${w}x${h}) exceed 256x256 safety limit.`;
        this.setState("error");
        this.disconnect();
        return false;
      }
      this.activeRect = { kind: "cursor", hotX: x, hotY: y, w, h };
      return true;
    }

    if (encoding === -223) {
      this.resizeCanvas(w, h);
      this.finishRect();
      return true;
    }

    if (encoding === -308) {
      this.activeRect = { kind: "ext_desktop_size", reason: x, status: y, w, h };
      return true;
    }

    this.lastError = `Unsupported RFB rectangle encoding ${encoding}`;
    this.setState("error");
    this.disconnect();
    return false;
  }

  private continueActiveRect(): boolean {
    const rect = this.activeRect;
    if (!rect) return false;

    if (rect.kind === "raw") {
      return this.continueRawRect(rect);
    }
    if (rect.kind === "hextile") {
      return this.continueHextileRect(rect);
    }
    if (rect.kind === "copyrect") {
      return this.continueCopyRect(rect);
    }
    if (rect.kind === "cursor") {
      return this.continueCursorRect(rect);
    }
    if (rect.kind === "ext_desktop_size") {
      return this.continueExtendedDesktopSize(rect);
    }
    return false;
  }

  private continueRawRect(
    rect: Extract<ActiveRectState, { kind: "raw" }>
  ): boolean {
    const fb = this.fbU32;
    const fbW = this.width;
    const fbH = this.height;
    const rowBytes = rect.w * 4;
    const startRow = rect.row;

    while (rect.row < rect.h) {
      if (this.reader.available < rowBytes) {
        break;
      }
      const raw = this.reader.rawBuffer();
      const srcBase = this.reader.consume(rowBytes);
      const gy = rect.y + rect.row;

      if (fb && gy >= 0 && gy < fbH) {
        const maxCols = Math.min(rect.w, fbW - rect.x);
        if (maxCols > 0) {
          let dstIdx = gy * fbW + rect.x;
          let srcIdx = srcBase;
          for (let col = 0; col < maxCols; col++) {
            fb[dstIdx++] =
              (raw[srcIdx + 2] | (raw[srcIdx + 1] << 8) | (raw[srcIdx] << 16) | 0xff000000) >>> 0;
            srcIdx += 4;
          }
        }
      }
      rect.row++;
    }

    if (rect.row > startRow) {
      this.markDirty(rect.x, rect.y + startRow, rect.w, rect.row - startRow);
    }

    if (rect.row >= rect.h) {
      this.finishRect();
      return true;
    }
    return false;
  }

  private continueCopyRect(
    rect: Extract<ActiveRectState, { kind: "copyrect" }>
  ): boolean {
    const mark = this.reader.checkpoint();
    const srcX = this.reader.readU16();
    const srcY = this.reader.readU16();
    if (srcX === null || srcY === null) {
      this.reader.restore(mark);
      return false;
    }

    const fb = this.fbU32;
    const fbW = this.width;
    const fbH = this.height;
    if (fb && rect.w > 0 && rect.h > 0) {
      const copyW = Math.min(rect.w, fbW - rect.x, fbW - srcX);
      const copyH = Math.min(rect.h, fbH - rect.y, fbH - srcY);
      if (copyW > 0 && copyH > 0) {
        if (rect.y < srcY || (rect.y === srcY && rect.x <= srcX)) {
          for (let row = 0; row < copyH; row++) {
            const dstRow = (rect.y + row) * fbW + rect.x;
            const srcRow = (srcY + row) * fbW + srcX;
            fb.copyWithin(dstRow, srcRow, srcRow + copyW);
          }
        } else {
          for (let row = copyH - 1; row >= 0; row--) {
            const dstRow = (rect.y + row) * fbW + rect.x;
            const srcRow = (srcY + row) * fbW + srcX;
            fb.copyWithin(dstRow, srcRow, srcRow + copyW);
          }
        }
        this.markDirty(rect.x, rect.y, copyW, copyH);
      }
    }

    this.finishRect();
    return true;
  }

  /**
   * Incremental zero-rewind Hextile decoder.
   * Writes pixels directly into `this.fbU32` and saves `(tx, ty)` progress between WebSocket chunks,
   * checkpointing at most a single 16x16 tile (<= 1 KiB).
   */
  private continueHextileRect(
    rect: Extract<ActiveRectState, { kind: "hextile" }>
  ): boolean {
    const fb = this.fbU32;
    const fbW = this.width;
    const fbH = this.height;
    const startTy = rect.ty;
    let decodedAny = false;

    while (rect.ty < rect.tilesY) {
      const tileY = rect.ry + rect.ty * 16;
      const tileH = Math.min(16, rect.ry + rect.rh - tileY);

      while (rect.tx < rect.tilesX) {
        const tileX = rect.rx + rect.tx * 16;
        const tileW = Math.min(16, rect.rx + rect.rw - tileX);

        const tileMark = this.reader.checkpoint();
        const sub = this.reader.readU8();
        if (sub === null) {
          this.reader.restore(tileMark);
          if (decodedAny) {
            this.markDirty(
              rect.rx,
              rect.ry + startTy * 16,
              rect.rw,
              Math.min(rect.rh - startTy * 16, (rect.ty - startTy + 1) * 16)
            );
          }
          return false;
        }

        if (sub & 1) {
          // Raw 16x16 (or edge) tile
          const rawLen = tileW * tileH * 4;
          if (this.reader.available < rawLen) {
            this.reader.restore(tileMark);
            if (decodedAny) {
              this.markDirty(
                rect.rx,
                rect.ry + startTy * 16,
                rect.rw,
                Math.min(rect.rh - startTy * 16, (rect.ty - startTy + 1) * 16)
              );
            }
            return false;
          }
          const raw = this.reader.rawBuffer();
          let srcIdx = this.reader.consume(rawLen);
          if (fb) {
            for (let row = 0; row < tileH; row++) {
              const gy = tileY + row;
              if (gy >= fbH) {
                srcIdx += tileW * 4;
                continue;
              }
              let dstIdx = gy * fbW + tileX;
              const cols = Math.min(tileW, fbW - tileX);
              for (let col = 0; col < cols; col++) {
                fb[dstIdx++] =
                  (raw[srcIdx + 2] | (raw[srcIdx + 1] << 8) | (raw[srcIdx] << 16) | 0xff000000) >>>
                  0;
                srcIdx += 4;
              }
              if (cols < tileW) srcIdx += (tileW - cols) * 4;
            }
          }
          rect.tx++;
          decodedAny = true;
          continue;
        }

        // Pre-validate required byte length for non-raw tile before mutating persistent colors
        let nextBg = this.hextileBgU32;
        let nextFg = this.hextileFgU32;

        if (sub & 2) {
          const bg = this.reader.readBytes(4);
          if (!bg) {
            this.reader.restore(tileMark);
            if (decodedAny) {
              this.markDirty(
                rect.rx,
                rect.ry + startTy * 16,
                rect.rw,
                Math.min(rect.rh - startTy * 16, (rect.ty - startTy + 1) * 16)
              );
            }
            return false;
          }
          nextBg = bgraToCanvasU32(bg[0], bg[1], bg[2]);
        }

        if (sub & 4) {
          const fg = this.reader.readBytes(4);
          if (!fg) {
            this.reader.restore(tileMark);
            if (decodedAny) {
              this.markDirty(
                rect.rx,
                rect.ry + startTy * 16,
                rect.rw,
                Math.min(rect.rh - startTy * 16, (rect.ty - startTy + 1) * 16)
              );
            }
            return false;
          }
          nextFg = bgraToCanvasU32(fg[0], fg[1], fg[2]);
        }

        let numSubrects = 0;
        const colored = (sub & 16) !== 0;
        if (sub & 8) {
          const n = this.reader.readU8();
          if (n === null) {
            this.reader.restore(tileMark);
            if (decodedAny) {
              this.markDirty(
                rect.rx,
                rect.ry + startTy * 16,
                rect.rw,
                Math.min(rect.rh - startTy * 16, (rect.ty - startTy + 1) * 16)
              );
            }
            return false;
          }
          numSubrects = n;
          const bytesPerSub = colored ? 6 : 2;
          if (this.reader.available < numSubrects * bytesPerSub) {
            this.reader.restore(tileMark);
            if (decodedAny) {
              this.markDirty(
                rect.rx,
                rect.ry + startTy * 16,
                rect.rw,
                Math.min(rect.rh - startTy * 16, (rect.ty - startTy + 1) * 16)
              );
            }
            return false;
          }
        }

        // Complete tile payload is available — commit colors & fill directly in fbU32!
        this.hextileBgU32 = nextBg;
        this.hextileFgU32 = nextFg;

        if (fb) {
          const fillW = Math.min(tileW, fbW - tileX);
          if (fillW > 0) {
            for (let row = 0; row < tileH; row++) {
              const gy = tileY + row;
              if (gy >= fbH) break;
              const start = gy * fbW + tileX;
              fb.fill(nextBg, start, start + fillW);
            }
          }

          if (numSubrects > 0) {
            const raw = this.reader.rawBuffer();
            const stride = colored ? 6 : 2;
            let ptr = this.reader.consume(numSubrects * stride);
            for (let s = 0; s < numSubrects; s++) {
              let colU32 = nextFg;
              if (colored) {
                colU32 = bgraToCanvasU32(raw[ptr], raw[ptr + 1], raw[ptr + 2]);
                ptr += 4;
              }
              const xy = raw[ptr++];
              const wh = raw[ptr++];
              const sx = tileX + ((xy >> 4) & 0x0f);
              const sy = tileY + (xy & 0x0f);
              const sw = Math.min(((wh >> 4) & 0x0f) + 1, fbW - sx);
              const sh = Math.min((wh & 0x0f) + 1, fbH - sy);
              if (sw > 0 && sh > 0) {
                for (let row = 0; row < sh; row++) {
                  const start = (sy + row) * fbW + sx;
                  fb.fill(colU32, start, start + sw);
                }
              }
            }
          }
        } else if (numSubrects > 0) {
          this.reader.consume(numSubrects * (colored ? 6 : 2));
        }

        rect.tx++;
        decodedAny = true;
      }

      rect.tx = 0;
      rect.ty++;
    }

    this.markDirty(rect.rx, rect.ry, rect.rw, rect.rh);
    this.finishRect();
    return true;
  }

  private continueCursorRect(
    rect: Extract<ActiveRectState, { kind: "cursor" }>
  ): boolean {
    const pixelLen = rect.w * rect.h * 4;
    const maskRowBytes = Math.floor((rect.w + 7) / 8);
    const maskLen = maskRowBytes * rect.h;
    const totalLen = pixelLen + maskLen;
    if (this.reader.available < totalLen) {
      return false;
    }
    const raw = this.reader.rawBuffer();
    const base = this.reader.consume(totalLen);

    if (this.callbacks.onCursorChange) {
      if (rect.w === 0 || rect.h === 0) {
        this.callbacks.onCursorChange("none");
      } else if (rect.w <= 128 && rect.h <= 128) {
        try {
          if (!this.cursorCanvas) {
            this.cursorCanvas = document.createElement("canvas");
          }
          this.cursorCanvas.width = rect.w;
          this.cursorCanvas.height = rect.h;
          const cctx = this.cursorCanvas.getContext("2d");
          if (cctx) {
            const img = cctx.createImageData(rect.w, rect.h);
            const dst = img.data;
            const maskBase = base + pixelLen;
            for (let y = 0; y < rect.h; y++) {
              for (let x = 0; x < rect.w; x++) {
                const pIdx = base + (y * rect.w + x) * 4;
                const mByte = raw[maskBase + y * maskRowBytes + (x >> 3)];
                const visible = (mByte & (0x80 >> (x & 7))) !== 0;
                const dIdx = (y * rect.w + x) * 4;
                dst[dIdx] = raw[pIdx + 2];
                dst[dIdx + 1] = raw[pIdx + 1];
                dst[dIdx + 2] = raw[pIdx];
                dst[dIdx + 3] = visible ? 255 : 0;
              }
            }
            cctx.putImageData(img, 0, 0);
            const url = this.cursorCanvas.toDataURL("image/png");
            const hx = Math.min(rect.w - 1, rect.hotX);
            const hy = Math.min(rect.h - 1, rect.hotY);
            this.callbacks.onCursorChange(`url(${url}) ${hx} ${hy}, default`);
          }
        } catch {
          this.callbacks.onCursorChange("default");
        }
      } else {
        this.callbacks.onCursorChange("default");
      }
    }

    this.finishRect();
    return true;
  }

  private continueExtendedDesktopSize(
    rect: Extract<ActiveRectState, { kind: "ext_desktop_size" }>
  ): boolean {
    const mark = this.reader.checkpoint();
    const numScreens = this.reader.readU8();
    const pad = this.reader.readBytes(3);
    if (numScreens === null || !pad) {
      this.reader.restore(mark);
      return false;
    }
    const screensBytes = this.reader.readBytes(numScreens * 16);
    if (!screensBytes) {
      this.reader.restore(mark);
      return false;
    }
    // Preserve server-assigned screen ID & flags for subsequent SetDesktopSize messages
    if (numScreens >= 1 && screensBytes.length >= 16) {
      const sdv = new DataView(
        screensBytes.buffer,
        screensBytes.byteOffset,
        screensBytes.byteLength
      );
      this.screenId = sdv.getUint32(0, false);
      this.screenFlags = sdv.getUint32(12, false);
    }
    this.extendedDesktopSizeSupported = true;
    this.lastResizeStatus = rect.status;
    // Only apply framebuffer resize when reason=0 (server-initiated) or status=0 (accepted)
    if (rect.reason === 0 || rect.status === 0) {
      this.resizeCanvas(rect.w, rect.h);
    } else {
      this.emitTelemetry();
    }
    this.finishRect();
    return true;
  }

  /**
   * Sends a key press/release event. Uses QEMU Extended Key Event (-258, 12-byte wire format
   * verified against QEMU ui/vnc.c) whenever supported & xtScancode > 0 so international
   * layouts, AltGr, and function chords map accurately independent of host locale.
   */
  sendKey(keysym: number, down: boolean, xtScancode = 0): void {
    if (this.phase !== "normal") return;
    if (this.qemuExtendedKeySupported && xtScancode > 0) {
      const msg = buildQemuExtendedKeyEvent(down, keysym, xtScancode);
      this.sendBytes(msg);
      return;
    }
    const msg = new Uint8Array(8);
    const dv = new DataView(msg.buffer);
    msg[0] = 4; // Standard RFB KeyEvent
    msg[1] = down ? 1 : 0;
    dv.setUint32(4, keysym >>> 0, false);
    this.sendBytes(msg);
  }

  sendPointer(x: number, y: number, buttonMask: number): void {
    if (this.phase !== "normal" || this.width <= 0 || this.height <= 0) return;
    const clampedX = Math.max(0, Math.min(this.width - 1, Math.round(x)));
    const clampedY = Math.max(0, Math.min(this.height - 1, Math.round(y)));
    const msg = new Uint8Array(6);
    const dv = new DataView(msg.buffer);
    msg[0] = 5; // PointerEvent
    msg[1] = buttonMask & 0xff;
    dv.setUint16(2, clampedX, false);
    dv.setUint16(4, clampedY, false);
    this.sendBytes(msg);
  }

  /** Sends host clipboard text to guest (bridged into guest via QEMU qemu-vdagent, capped at 2 MiB). */
  sendClipboard(text: string): void {
    if (this.phase !== "normal") return;
    const MAX_CLIPBOARD_BYTES = 2 * 1024 * 1024;
    const len = Math.min(text.length, MAX_CLIPBOARD_BYTES);
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = text.charCodeAt(i) & 0xff;
    }
    const msg = new Uint8Array(8 + bytes.length);
    const dv = new DataView(msg.buffer);
    msg[0] = 6; // ClientCutText
    dv.setUint32(4, bytes.length, false);
    msg.set(bytes, 8);
    this.sendBytes(msg);
  }

  /**
   * Sends RFB SetDesktopSize (msg type 251) with 8-pixel EDID-aligned width so QEMU updates
   * `dpy_set_ui_info` -> `virtio-vga` and triggers dynamic guest resolution resizing up to 5K.
   * Pass `force = true` to re-trigger a resize even if QEMU's framebuffer already reports the
   * same dimensions (useful for nudging X11/XFCE sessions after boot or login).
   */
  requestGuestResolution(
    targetWidth: number,
    targetHeight: number,
    force = false
  ): { sent: boolean; width: number; height: number } {
    const { packet, width: w, height: h } = buildSetDesktopSizePacket(
      targetWidth,
      targetHeight,
      this.screenId,
      this.screenFlags
    );
    if (this.phase !== "normal" || !this.extendedDesktopSizeSupported) {
      return { sent: false, width: w, height: h };
    }
    if (!force && w === this.width && h === this.height) {
      return { sent: true, width: w, height: h };
    }
    this.sendBytes(packet);
    return { sent: true, width: w, height: h };
  }
}
