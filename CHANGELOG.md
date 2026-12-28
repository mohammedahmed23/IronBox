# Changelog

All notable changes to **IronBox** are documented in this file.

## [0.1.0] - 2026-12-28

### Added
- **Core Rust Workspace:** Modular 6-crate architecture (`vm-security`, `vm-core`, `vm-storage`, `vm-network`, `vm-display`, `qemu-backend`) with SQLite persistence and Tauri 2 desktop shell.
- **Windows WHPX & Linux KVM Support:** Native dynamic `WinHvPlatform.dll` (`WHvGetCapability`) probing, `whpx,kernel-irqchip=on` acceleration, EDK2/OVMF UEFI firmware discovery, optional `swtpm` vTPM 2.0 for Windows 11, and strict no-silent-TCG-fallback enforcement.
- **High-DPI Embedded Display Console:** Clean-room, zero-rewind RFB 3.8 WebSocket viewer over an authenticated loopback proxy with BGRA fast-path rendering, single-RAF dirty-rect blitting, XT scancode keyboard input (`-258`), Rich Cursor (`-239`), automatic guest resolution resizing (`SetDesktopSize`), edge-to-edge fullscreen with auto-hiding HUD, Light & Dark themes, Localhost RDP (`mstsc.exe`), and External SPICE (`remote-viewer`).
- **Import, Export & Storage:** Non-destructive VirtualBox (`.vbox` + `.vdi`), standalone disk (`.vmdk`/`.vhd`/`.vhdx`/`.qcow2`/`.raw`), and `.ova`/`.ovf` import; portable OVF 1.0 `.ova` export with SHA-256 manifests; QCOW2 linked clones with backing-disk deletion guards; multi-disk consistent offline snapshots with tree view; grow-only resizing and `qemu-img check`.
- **Cybersecurity Lab Networking:** NAT with loopback-only port forwarding, pure-Rust air-gapped Layer-2 switch with embedded RFC 2131 DHCPv4/ARP, live visual topology map, 1-click Wireshark `.pcap` capture, and Cyber Labs multi-VM orchestrator.
- **Host ↔ Guest Integration:** Embedded loopback WebDAV + HTML Shared Folders server, native Explorer drag-and-drop file transfer (QGA push + Dropzone), QEMU Guest Agent IP/OS telemetry, live host CPU/RAM monitoring, Pause/Resume, Virtual Serial Console (`ttyS0`), and live USB hot-plug (`usb-host`).
- **Security & Testing:** 67 Rust unit, integration, live WHPX, and adversarial security penetration tests plus 7 Vitest frontend tests.
