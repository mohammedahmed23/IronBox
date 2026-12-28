# IronBox Performance Validation & Benchmark Plan

This document defines a repeatable benchmark methodology for IronBox on Windows 11 + WHPX, along with actual baseline measurements recorded on the current development host. **No synthetic or fabricated VM benchmark numbers are reported.**

---

## 1. Reference Development Hardware (Measured Baseline)

Captured directly on the current host environment (`2026-12-27`):

| Metric | Actual Measured Value |
| :--- | :--- |
| Host OS | Microsoft Windows 11 Pro (Version `10.0.26300`, Build `26300`) |
| CPU | Intel(R) Core(TM) i7-14650HX (16 physical cores / 24 logical processors) |
| Host Memory | 32,492 MiB total (~33,271,672 KB visible), ~16,074 MiB free during baseline |
| Hypervisor Layer | `WinHvPlatform.dll` present; `WHvGetCapability(HypervisorPresent) = 1` (`HRESULT 0x00000000`), `WHvCapabilityCodeFeatures = 0x2ff` |
| WebView2 Runtime | `159.0.4402.78` |
| Native QEMU on Host | **QEMU emulator version 11.2.0 (`v11.2.0-12142-g6a538989ad`)**, accelerators: `whpx`, `tcg`, chardevs include `qemu-vdagent`, `spicevmc`, audio includes `dsound` |
| Frontend Build Time (`tsc + vite build`) | **1.06 s – 1.20 s** (measured on native Windows, Node v25.8.1) |
| Frontend Unit Test Suite (`vitest run`) | **0.81 s** (5/5 tests passed) |
| Native Windows Rust Test Suite (`cargo test --workspace`, 39 tests incl. live QEMU 11.2.0 WHPX + UEFI + QCOW2 + RFB proxy + QMP screendump E2E) | **39 passed, 0 failed** (live WHPX E2E integration suite completed in **2.71 s**) |

---

## 1B. Actual Measured Windows 11 WHPX & QCOW2 Results (`docs/measurements/bench-20261227-154130.json`)

Recorded directly on this host (`Windows 11 Pro Build 26300`, `Intel Core i7-14650HX`, `QEMU 11.2.0`, `4 vCPU / 4096 MiB RAM / UEFI / virtio-vga`, 5 iterations) via `.\scripts\benchmark.ps1 -Iterations 5 -OutDir docs\measurements`:

| Benchmark | Measured Result | Notes |
| :--- | :--- | :--- |
| **WHPX + UEFI Startup -> QMP Ready** | **519 ms median** (`585, 519, 523, 519, 515` ms) | Process spawn to QMP `qmp_capabilities` + `query-status` running |
| **QEMU Initial Working Set (4 GiB VM)** | **75.8 MiB median** (`74.9–76.6` MiB) | Before guest OS pages fault in |
| **QCOW2 64 KiB Seq Write (`qemu-img bench`, QD=8, 256 MiB)** | **0.163 s (~1,570 MiB/s)** | `compat=1.1,lazy_refcounts=on` |
| **QCOW2 64 KiB Seq Read (`qemu-img bench`, QD=8, 256 MiB)** | **0.749 s (~342 MiB/s)** | 4,096 × 64 KiB requests |
| **QCOW2 4 KiB Read (`qemu-img bench`, QD=16, 8,192 IOs)** | **0.074 s (~110,700 IOPS)** | 32 MiB random/4K burst |

*(Guest-OS metrics such as in-guest `systemd-analyze`, `sysbench`, and glass-to-glass 1440p/4K RFB FPS can be appended after installing a Linux/Windows ISO into a VM.)*

---

## 2. Repeatable Benchmark Suite (`scripts/benchmark.ps1`)

Once QEMU for Windows is installed (`C:\Program Files\qemu`), run:

```powershell
.\scripts\benchmark.ps1 -IsoPath "C:\ISOs\ubuntu-24.04-desktop-amd64.iso" -Iterations 3
```

The harness captures structured JSON + Markdown results into `benchmark-results/` across seven repeatable categories:

### 1. VM Startup & QMP Readiness Latency
- **Method:** Spawns `qemu-system-x86_64.exe` with IronBox's exact WHPX flags (`-accel whpx,kernel-irqchip=off -machine q35 -cpu max,vmx=off -smp 4 -m 4096M -qmp tcp:127.0.0.1:<port>,server=on,wait=off`).
- **Metrics Recorded:**
  - `process_spawn_to_qmp_ready_ms`: Time from process creation to successful QMP `qmp_capabilities` + `query-status` response.
  - `boot_to_guest_login_s`: Wall-clock time from start to guest OS SSH/systemd-analyze `Startup finished` (for installed Linux images: `systemd-analyze time`).

### 2. CPU Virtualization Overhead (WHPX vs. Host Native)
- **Method:** Run identical CPU-bound workloads on the Windows host and inside a 4-vCPU Ubuntu/Kali guest (e.g., `sysbench cpu --threads=4 --cpu-max-prime=20000 run` or `7z b -mmt4`).
- **Metric:** `whpx_efficiency_ratio = guest_score / host_4thread_score` (target: >= 0.85 on WHPX).

### 3. QCOW2 Virtual Disk Throughput & IOPS
- **Method:**
  1. Host-side `qemu-img bench` automated by `scripts/benchmark.ps1`:
     - Sequential read/write (`-c 20000 -d 8 -s 65536`)
     - Random 4 KiB read/write (`-c 20000 -d 16 -s 4096`)
  2. In-guest `fio` on `virtio-blk` vs `sata` (`--ioengine=libaio --direct=1 --bs=4k` and `--bs=1m`).
- **Metrics:** MB/s throughput, IOPS, and p95 completion latency.

### 4. Host Memory Overhead
- **Method:** Sample QEMU process `WorkingSet64` and `PrivateMemorySize64` via `Get-Process` at idle desktop, after 5 min workload, and at shutdown.
- **Metric:** Overhead = `qemu_working_set_mb - configured_guest_ram_mb` (plus IronBox Tauri UI + WebView2 memory footprint).

### 5. Display Latency & Frame Rate
- **Method:**
  - Measure RFB client FPS telemetry in IronBox's Console status bar during 1080p and 1440p QHD desktop scrolling and video playback.
  - Compare **Embedded RFB/WS (`Hextile` + `CopyRect`)** vs **External SDL2 (`-display sdl`)** for glass-to-glass input latency using a millisecond clock/stopwatch test in guest.

### 6. Full-Screen Responsiveness
- **Method:** Measure wall-clock time from clicking **Fullscreen** to stable layout + first post-fullscreen RFB framebuffer update at `2560×1440` (QHD) and `3840×2160` (4K).

### 7. Dynamic Guest Resolution Switching Latency
- **Method:** Trigger `1920×1080 -> 2560×1440 -> 3840×2160` transitions via the Console resolution selector (`RFB SetDesktopSize -> virtio-vga`) and measure time until `ExtendedDesktopSize` confirms the new guest framebuffer dimensions without visual corruption or mouse offset drift.

---

## 3. Recording Measurements

Execute `.\scripts\benchmark.ps1` after installing QEMU and append the generated report JSON/Markdown table under `docs/measurements/` with:
- Host Windows build, QEMU exact version (`qemu-system-x86_64 --version`), guest OS & kernel/driver version, and `Iterations` count (median + p95).
