# Display Architecture & Windows Host Protocol Evaluation

Delivering crisp 1080p, 1440p (QHD), and 4K display output with reliable full-screen mode, automatic guest resizing, keyboard/mouse capture, and clipboard sync on a **Windows 11 host** is one of the hardest parts of building a QEMU-based virtualization desktop app.

---

## 1. Windows Host Display Protocol Evaluation

We evaluated every display backend available in QEMU on Windows 11 hosts (both Stefan Weil's official 64-bit Windows QEMU builds and MSYS2 UCRT64 builds):

| Protocol / Backend | Windows Host Compatibility | Embedded Inside Tauri App? | Dynamic Guest Resize | Clipboard Integration | Hardware 3D on Windows WHPX | Engineering Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Embedded RFB 3.8 (VNC) + Authenticated Loopback WS Proxy + `virtio-vga` + `qemu-vdagent`** | **Universal** across all Windows QEMU builds. | **Yes** (HTML5 Canvas inside WebView2 with HiDPI DPR control). | **Yes** — via RFB `ExtendedDesktopSize` (`-308`) & `SetDesktopSize` (`251`) -> QEMU `dpy_set_ui_info` -> `virtio-vga`. | **Yes** — via RFB `ClientCutText`/`ServerCutText` bridged by QEMU `-chardev qemu-vdagent,clipboard=on`. | **No** (fast 2D paravirtualized framebuffer only). | **Selected primary embedded architecture.** |
| **QEMU Native SDL2 (`-display sdl`)** | High stability in Windows builds. | **No** (opens detached external OS window). | Yes with `virtio-vga`. | Limited / requires vdagent. | **No** (2D blitting on Windows WHPX). | Included as optional **External SDL** transport for latency benchmarking. |
| **SPICE (`-spice ...`) + `remote-viewer`** | Compiled as **"untested"** in 64-bit Weilnetz builds; requires external `virt-viewer`/`remote-viewer` install. | **No** native Win32/WebView2 SPICE client widget; `spice-html5` lags and lacks reliable QHD/4K support. | Yes with `spice-vdagent`. | Yes with `spice-vdagent`. | **No** (VirGL 3D requires Linux DRM/GBM/EGL DMA-BUF). | Included as optional **External SPICE** loopback transport. |
| **QEMU GTK (`-display gtk`)** | Fragile on Windows (missing DLLs, HiDPI scaling artifacts). | **No**. | Inconsistent on Windows. | Limited. | **No**. | Excluded from Windows defaults. |
| **Guest-side RDP (Windows guests)** | Native to Windows Pro/Server guests. | External (`mstsc.exe`). | Native & fluid. | Native. | Direct2D/WARP remote pipeline. | Documented as an optional workflow for Windows guests over NAT port-forwarding (`127.0.0.1:33890 -> 3389`). |

---

## 2. Native Resolution vs. Scaled Output vs. Accelerated 3D Rendering

IronBox explicitly distinguishes three display concepts in both documentation and the live VM Console status bar:

1. **Native Resolution (1:1 Physical Pixels):**
   - The guest OS renders at the exact physical pixel dimensions of your monitor or viewport (e.g., `2560×1440` on a QHD monitor or `3840×2160` on a 4K monitor).
   - With **HiDPI On** and **Native 1:1 (Sharp)**, IronBox divides the canvas CSS dimensions by `window.devicePixelRatio` so 1 guest pixel maps to exactly 1 physical panel pixel with zero interpolation blur.
2. **Scaled Output (Fit Window):**
   - The guest framebuffer stays at its current resolution (e.g., `1920×1080`) while the host canvas scales proportionally to fit the console pane. Toggle **Crisp** (nearest-neighbor) vs **Smooth** (bilinear) in the console toolbar.
3. **Automatic Guest Resolution Resizing (`Auto-Resize Guest`):**
   - Resizing the IronBox window or toggling Fullscreen triggers a debounced (280 ms) RFB `SetDesktopSize` message with physical pixel dimensions (clamped to even values up to `3840×2160`).
   - QEMU updates `dpy_set_ui_info`, signaling `virtio-vga` to emit a display hotplug / EDID mode change to the guest OS.
4. **Hardware 3D Rendering (Explicit Honesty):**
   - **`virtio-vga` / `virtio-gpu-pci` under QEMU + Windows WHPX does NOT automatically provide NVIDIA RTX 4060 GPU acceleration inside guests.**
   - Guest OpenGL/Direct3D applications execute on software rasterizers (`llvmpipe` on Linux, Microsoft WARP on Windows). Desktop productivity, browsers, IDEs, terminals, and security tooling render smoothly in 2D at 1080p/1440p/4K; GPU-heavy 3D games and CUDA workloads require future hardware-accelerated display backends.

---

## 3. Guest OS Driver Matrix

| Guest OS Family | Out-of-the-Box Display | Dynamic Resolution Resize | Clipboard Sync (`qemu-vdagent`) |
| :--- | :--- | :--- | :--- |
| **Kali, Ubuntu, Debian, Fedora, Arch, Parrot** | Stock Linux kernel `virtio-gpu` DRM/KMS works from unmodified ISOs. | Works out of the box on GNOME, KDE, XFCE, and Wayland compositors once booted into desktop session. | Install & start `spice-vdagent` (`apt`/`dnf`/`pacman`). |
| **Windows 10 / 11 / Server** | Boots via UEFI GOP / Microsoft Basic Display Adapter (fixed resolution initially). | Install Fedora signed `virtio-win-guest-tools` (`viogpudo` display-only driver + `vioserial`). | Included in `virtio-win-guest-tools` (`spice-vdagent` Windows service). |

---

## 4. Input Capture & Reliable Release

- **Seamless Absolute Pointer:** Every VM attaches a USB XHCI controller + `usb-tablet` so pointer coordinates stay aligned across 1080p/1440p/4K scaling without trapping the cursor.
- **Keyboard Capture, XT Scancodes & Reliable Release:** Clicking the console captures keyboard input (including `Alt+Tab`, `Escape`, function keys). When QEMU negotiates pseudo-encoding **`-258` (QEMU Extended Key Event)**, IronBox transmits layout-independent Set-1 XT scancodes (12-byte wire format verified against `ui/vnc.c`), fixing non-US keyboard layouts and `AltGr` chords. Pressing the configured **Input Release Shortcut** (default `Ctrl+Alt+G`; also configurable to `RightCtrl`, `RightAlt`, or `Ctrl+Shift+R`) releases all held guest keys cleanly and returns keyboard focus to the host.
- **One-Click Native Windows RDP (`mstsc.exe`) & External SPICE (`remote-viewer`):** Windows 10/11/Server guests include a one-click **Enable Localhost RDP (127.0.0.1)** button in VM Settings (forwarding `127.0.0.1:33890 -> 3389` with zero LAN exposure) and an **RDP** launch button in the VM Console toolbar. External SPICE VMs automatically locate `remote-viewer` and offer one-click launch from the Console toolbar.
- **Special Chords:** Toolbar buttons send `Ctrl+Alt+Del` directly through QMP `send-key`.

---

## 5. DisplayBackendExtension Implementations

`crates/vm-display/src/profile.rs` implements three concrete `DisplayBackendExtension` backends:

1. **`EmbeddedRfbWsBackend` (`rfb-3.8-ws-loopback`):** Primary embedded cross-platform viewer (2D paravirtualized `virtio-vga`, RFB `SetDesktopSize`, `-258` XT scancodes, `-239` cursor, `qemu-vdagent` clipboard).
2. **`LinuxKvmVirglBackend` (`linux-kvm-virgl-egl`):** Implemented Linux KVM OpenGL 3D backend (`-device virtio-vga-gl` + `-display egl-headless,rendernode=/dev/dri/renderD128` or `-display sdl,gl=on`), strictly gated on Linux KVM + DRM render node availability (explicitly rejected on Windows WHPX with a clear error).
3. **`ExternalSpiceBackend` (`spice-loopback-external`):** Loopback SPICE transport paired with auto-discovered `remote-viewer`.

Planned future addition: a native Win32/DXGI shared-surface renderer embedded in a child HWND for sub-frame latency and future WDDM paravirtualized 3D offloading on Windows.
