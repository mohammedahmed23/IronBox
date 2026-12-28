<div align="center">

<img src="docs/assets/ironbox-logo.svg" width="96" height="96" alt="IronBox logo" />

# IronBox

**IronBox — Fast, security-engineered desktop virtualization for Windows.**

[![CI](https://github.com/mohammedahmed23/IronBox/actions/workflows/ci.yml/badge.svg)](https://github.com/mohammedahmed23/IronBox/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mohammedahmed23/IronBox?display_name=tag&color=38bdf8)](https://github.com/mohammedahmed23/IronBox/releases/latest)
[![Rust](https://img.shields.io/badge/rust-1.78%2B-orange.svg)](https://www.rust-lang.org/)
[![Tauri 2](https://img.shields.io/badge/tauri-2.x-24C8DB.svg)](https://v2.tauri.app/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Security](https://img.shields.io/badge/control%20plane-100%25%20loopback-brightgreen.svg)](#security--privacy)
[![Platform](https://img.shields.io/badge/platform-Windows%2011%20(WHPX)%20%7C%20Linux%20(KVM)-slate.svg)](#quick-start)

A modern, open-source desktop virtualization platform built in **Rust**, **Tauri 2**, **React + TypeScript**, **SQLite**, and **QEMU + Windows Hypervisor Platform (WHPX)** — crafted for everyday developers and cybersecurity engineers.

[Features](#features) · [Benchmarks](#measured-benchmarks) · [Quick Start](#quick-start) · [Architecture](#repository-structure) · [Security](#security--privacy) · [Audit](AUDIT.md) · [Contributing](CONTRIBUTING.md)

</div>

---

## Why IronBox?

On modern Windows 11 machines with Hyper-V / VBS enabled, VirtualBox often falls back to slow NEM ("green turtle") execution, while VMware Workstation is closed-source proprietary software. Raw QEMU gives near-native performance and full transparency, but managing UEFI firmware, QMP sockets, display scaling, isolated lab switches, and snapshots from the CLI is tedious and error-prone.

**IronBox puts a fast, local-first, security-hardened Rust desktop platform in front of QEMU + WHPX** — with zero telemetry, zero silent firewall modifications, and built-in air-gapped cybersecurity lab tooling.

---

## Features

- **Native Windows 11 Hardware Acceleration (WHPX)** — Probes `WinHvPlatform.dll` (`WHvGetCapability`) directly, launches QEMU with `whpx,kernel-irqchip=on`, and **refuses silent fallback** to slow software TCG emulation unless explicitly enabled. Modular backend also supports Linux KVM.
- **Smooth HiDPI Embedded Display Console** — Clean-room, zero-rewind RFB 3.8 client over an authenticated loopback WebSocket proxy with native BGRA `Uint32Array` blitting, single-RAF dirty-rect rendering, `virtio-vga` 1080p / 1440p QHD / 4K auto-resizing (`SetDesktopSize`), XT scancode keyboard input (`-258`), Rich Cursor (`-239`), edge-to-edge fullscreen with auto-hiding HUD, reliable input-release shortcut (`Ctrl+Alt+G` / `RightCtrl`), Light & Dark themes, plus one-click Localhost RDP (`mstsc.exe`) and External SPICE (`remote-viewer`).
- **Ready-to-Boot OS Profiles (Unmodified ISOs)** — Tuned hardware profiles for Kali Linux, Parrot OS, Ubuntu, Debian, Fedora, Arch Linux, Windows 10, Windows 11 (UEFI + Secure Boot + optional `swtpm` vTPM 2.0), and Windows Server.
- **Import & Export Portability** — Non-destructive read-only import from VirtualBox (`.vbox` + `.vdi`), standalone virtual disks (`.vmdk`, `.vhd`, `.vhdx`, `.qcow2`, `.raw`), and `.ova` / `.ovf` appliances, plus portable OVF 1.0 `.ova` export with SHA-256 manifests.
- **Instant Linked Clones & Multi-Disk QCOW2 Snapshots** — Thin-provisioned QCOW2 v3 storage, sub-30 ms QCOW2 backing-chain linked clones with backing-disk deletion guards, multi-disk consistent offline snapshots with visual snapshot tree view, QCOW2 UEFI NVRAM (`efivars.qcow2`), and non-destructive grow-only resizing.
- **Air-Gapped Cyber Labs & 1-Click Packet Capture** — Group attacker/target VMs into **Cyber Labs** for 1-click Start, Stop, Snapshot, and Revert over a built-in pure-Rust MAC-learning Layer-2 switch with embedded **RFC 2131 DHCPv4 / ARP**, live visual topology map, and **1-click Wireshark-compatible `.pcap` recording** — zero admin rights required.
- **Host ↔ Guest Integration** — Embedded loopback WebDAV + HTML Shared Folder server (`http://10.0.2.2:<port>/`), native Windows Explorer drag-and-drop file transfer (direct QGA push + Dropzone fallback), live QEMU Guest Agent IP/OS telemetry, live host CPU/RAM metrics, live Pause/Resume, interactive Virtual Serial Console (`ttyS0`), and live USB device hot-plug (`usb-host` over 16-port XHCI).

---

## Measured Benchmarks

Measured **live** on Windows 11 Pro (Build 26300) · Intel Core i7-14650HX (16C/24T) · 31.7 GiB RAM using [scripts/benchmark_compare.ps1](scripts/benchmark_compare.ps1) with identical ephemeral VMs (`4 vCPU`, `4096 MiB RAM`, `20 GiB` thin disk, 3-run median). Full details in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Metric | IronBox (`QEMU 11.2 + WHPX`) | VirtualBox `7.2.12` (`NEM`) | Delta |
| --- | ---: | ---: | --- |
| **Cold VM Launch → Running** | **525.0 ms** | 7,173.6 ms | **13.7× faster** |
| **Clean Power-Off** | **114.9 ms** | 272.1 ms | **2.4× faster** |
| **Offline Snapshot Create** | **22.4 ms** | 45.1 ms | **2.0× faster** |
| **Linked Clone Create** | **28.8 ms** *(192.5 KiB)* | 45.2 ms | **1.57× faster** |
| **64K Seq Write (QD8, 256 MiB)** | **2,844.4 MiB/s** (`45.5k IOPS`) | 1,561.0 MiB/s (`25.0k IOPS`) | **1.82× faster** |
| **64K Seq Read (QD8, 256 MiB)** | 615.4 MiB/s (`9.8k IOPS`) | **4,266.7 MiB/s** (`68.3k IOPS`) | VDI flat 1 MiB map faster |
| **4K Random Read (QD16)** | **888.9 MiB/s** (`227.6k IOPS`) | 842.1 MiB/s (`215.6k IOPS`) | **+5.6% IOPS** |
| **Live Ubuntu 24.04 Boot CPU (25s)** | **25.69 CPU-sec** | 32.19 CPU-sec | **20.2% less host CPU** |
| **Local RFB Display Handshake** | **0.58 ms** | — | Sub-ms loopback |

> **Honesty note:** VMware Workstation was not installed on the benchmark host, so no VMware numbers are fabricated. Run `scripts/benchmark_compare.ps1` locally to reproduce on your hardware.

---

## Quick Start

See [BUILDING.md](BUILDING.md) for full Windows 11 and Linux instructions.

### Download Prebuilt Installer (Windows 11 x64)
Download **`IronBox_0.1.0_x64-setup.exe`** (or `.msi` / portable `.exe` + `SHA256SUMS.txt`) from the [GitHub Releases](https://github.com/mohammedahmed23/IronBox/releases/latest) page.

### Prerequisites (Windows 11)
1. Enable Windows Hypervisor Platform (elevated PowerShell, then reboot):
   ```powershell
   DISM /Online /Enable-Feature /FeatureName:HypervisorPlatform /All
   ```
2. Install Visual Studio 2022 C++ Build Tools, Rust (`x86_64-pc-windows-msvc`), Node.js 20+, and official 64-bit QEMU:
   ```powershell
   winget install -e --id SoftwareFreedomConservancy.QEMU
   ```
3. Verify your host environment:
   ```powershell
   powershell.exe -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1
   ```

### Run & Package
```powershell
# Development mode
cd apps\desktop
npm install
npm run tauri dev

# Production release binary + NSIS & MSI installers
npm run tauri build
```

---

## Repository Structure

```text
.
├── .github/workflows/ci.yml      # Automated Rust + TypeScript CI (Windows & Ubuntu)
├── apps/
│   └── desktop/                  # Tauri 2 + React + TypeScript desktop application
│       ├── src/                  # Pages, components, theme engine & clean-room RFB 3.8 client
│       └── src-tauri/            # Tauri 2 Rust host, least-privilege capabilities & IPC commands
├── crates/
│   ├── vm-security/              # Path jails, SecretString, shell-free argv, Job Objects, SHA-256 audit log
│   ├── vm-core/                  # Domain models, OS profiles, strict validator, SQLite metadata store
│   ├── vm-storage/               # QCOW2 disks, linked clones, snapshots, VirtualBox & OVA/OVF import/export
│   ├── vm-network/               # NAT, pure-Rust L2 switch, DHCPv4/ARP, PCAP capture, WebDAV share server
│   ├── vm-display/               # Display backend profiles & authenticated loopback WS-to-RFB proxy
│   └── qemu-backend/             # WHPX/KVM probes, QEMU/OVMF/USB discovery, QMP/QGA clients, runtime manager
├── docs/
│   ├── BENCHMARKS.md             # Measured head-to-head benchmark report
│   ├── BENCHMARK_PLAN.md         # Repeatable measurement methodology
│   └── DISPLAY_ARCHITECTURE.md   # Windows display protocol evaluation & 3D honesty
├── scripts/
│   ├── setup-windows.ps1         # Host prerequisite validator
│   ├── build-windows.ps1         # Test, lint & NSIS/MSI packaging script
│   ├── benchmark.ps1             # Single-engine QEMU/WHPX benchmark harness
│   ├── benchmark_compare.ps1     # Head-to-head IronBox vs VirtualBox vs VMware harness
│   └── generate-icons.py         # Deterministic stdlib PNG/ICO icon generator
└── tests/
    └── integration/              # E2E live WHPX lifecycle tests + 11-test adversarial security suite
```

---

## Security & Privacy

- **100% Local & Zero Telemetry** — No accounts, no cloud phone-home, no background network calls, and zero silent modifications to Windows Firewall or host network adapters.
- **Strictly Loopback Control Plane** — QMP, VNC, WebSocket display proxy, QGA, serial console, WebDAV share server, and isolated L2 switches bind exclusively to `127.0.0.1` (verified against the live Windows kernel TCP table in [security_suite.rs](tests/integration/tests/security_suite.rs)).
- **No Secrets on Process `argv`** — Per-session CSPRNG VNC passwords are injected via QMP `set_password`, WS tokens use 32-byte CSPRNG + constant-time comparison, and `SecretString` redacts logs and zeroizes on `Drop`.
- **Untrusted Input & Guest Hardening** — Canonical path jails (blocking `..`, NTFS ADS, Windows reserved names, OS system dirs, and IronBox's internal metadata dir), shell-free spawning with QEMU comma-escaping, bounded QGA/QMP/RFB/HTTP/PCAP memory caps, OVA/OVF overflow/traversal/XXE defenses, Windows Job Object guards, and SHA-256 hash-chained audit logging.
- **Honest Limitations:**
  - **No Windows Guest Hardware 3D GPU Acceleration Yet:** `virtio-vga` under Windows WHPX provides fast 2D output and dynamic resolution resizing, not host NVIDIA/AMD 3D acceleration inside guests (VirGL 3D is available on Linux KVM).
  - **Live RAM Snapshots on WHPX:** Upstream QEMU's Windows WHPX accelerator does not yet support dirty-memory tracking for live `savevm`; IronBox supports fast offline multi-disk QCOW2 snapshots on Windows WHPX and live `savevm` on Linux KVM.
  - **Hypervisor Escape Boundary:** QEMU runs in user space; for state-sponsored or hypervisor-aware malware analysis, pair IronBox with dedicated air-gapped hardware and keep QEMU updated.

Read the full threat model in [SECURITY.md](SECURITY.md) and our 3-round security audit & penetration test results in [AUDIT.md](AUDIT.md).

---

## Documentation

- [Architecture Overview](ARCHITECTURE.md)
- [Security Model & Threat Analysis](SECURITY.md)
- [Security Audit & Penetration Test Report](AUDIT.md)
- [Building & Packaging Guide](BUILDING.md)
- [Measured Benchmarks](docs/BENCHMARKS.md)
- [Display Architecture & Guest Drivers](docs/DISPLAY_ARCHITECTURE.md)
- [Troubleshooting Guide](TROUBLESHOOTING.md)
- [Dependencies & Licensing Review](LICENSES.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

---

## Development & Testing

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd apps\desktop
npm run test
npm run build
```

Contributions of guest OS profiles, Linux KVM improvements, display optimizations, and security tests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

Licensed under the [Apache License 2.0](LICENSE). See [LICENSES.md](LICENSES.md) for external virtualization binary (QEMU, EDK2/OVMF, `virtio-win`, `swtpm`) redistribution boundaries.
