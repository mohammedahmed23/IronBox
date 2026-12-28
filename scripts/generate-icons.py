# Generates clean PNG and ICO icons for IronBox using Python's standard library (zero external deps).
import os
import struct
import zlib

def make_rgba_icon(size: int) -> bytes:
    """Renders a crisp dark shield + virtual cube emblem at `size x size` RGBA."""
    buf = bytearray(size * size * 4)
    cx = (size - 1) / 2.0
    cy = (size - 1) / 2.0
    r_outer = size * 0.44
    r_inner = size * 0.30

    for y in range(size):
        for x in range(size):
            idx = (y * size + x) * 4
            nx = (x - cx) / r_outer
            ny = (y - cy) / r_outer
            # Rounded square badge
            ax = abs(nx)
            ay = abs(ny)
            dist = max(ax, ay)
            corner = max(ax - 0.72, 0.0) ** 2 + max(ay - 0.72, 0.0) ** 2
            in_badge = (dist <= 1.0) and (corner <= 0.28 ** 2)

            if not in_badge:
                buf[idx:idx+4] = b"\x00\x00\x00\x00"
                continue

            # Deep obsidian gradient background
            bg_r = int(15 + (y / size) * 8)
            bg_g = int(20 + (y / size) * 10)
            bg_b = int(30 + (y / size) * 14)

            # Subtle border
            border = (dist > 0.90) or (corner > 0.21 ** 2)
            if border:
                buf[idx:idx+4] = bytes([46, 68, 96, 255])
                continue

            # Inner shield / diamond accent (restrained steel-cyan)
            dx = abs(x - cx) / r_inner
            dy = abs(y - cy) / r_inner
            diamond = dx + dy
            if 0.68 <= diamond <= 1.0:
                buf[idx:idx+4] = bytes([56, 189, 248, 255])
            elif diamond < 0.35:
                buf[idx:idx+4] = bytes([148, 163, 184, 255])
            else:
                buf[idx:idx+4] = bytes([bg_r, bg_g, bg_b, 255])
    return bytes(buf)

def encode_png(width: int, height: int, rgba: bytes) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)

    raw_rows = bytearray()
    stride = width * 4
    for y in range(height):
        raw_rows.append(0)  # Filter type 0
        raw_rows.extend(rgba[y*stride:(y+1)*stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), 9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")

def encode_ico(png_entries: list[tuple[int, bytes]]) -> bytes:
    header = struct.pack("<HHH", 0, 1, len(png_entries))
    offset = 6 + 16 * len(png_entries)
    dir_entries = bytearray()
    blobs = bytearray()
    for size, png_data in png_entries:
        dim = 0 if size >= 256 else size
        dir_entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_data), offset))
        blobs.extend(png_data)
        offset += len(png_data)
    return header + bytes(dir_entries) + bytes(blobs)

def main() -> None:
    out_dir = os.path.join("apps", "desktop", "src-tauri", "icons")
    os.makedirs(out_dir, exist_ok=True)
    sizes = [32, 128, 256]
    pngs = {s: encode_png(s, s, make_rgba_icon(s)) for s in sizes}
    with open(os.path.join(out_dir, "32x32.png"), "wb") as f:
        f.write(pngs[32])
    with open(os.path.join(out_dir, "128x128.png"), "wb") as f:
        f.write(pngs[128])
    with open(os.path.join(out_dir, "128x128@2x.png"), "wb") as f:
        f.write(pngs[256])
    with open(os.path.join(out_dir, "icon.ico"), "wb") as f:
        f.write(encode_ico([(32, pngs[32]), (128, pngs[128]), (256, pngs[256])]))
    print("Generated IronBox icons in", out_dir)

if __name__ == "__main__":
    main()
