# Dependencies & Licensing Review

## 1. IronBox License

IronBox's original source code in this repository is licensed under the **Apache License 2.0** (`Apache-2.0`).

---

## 2. External Virtualization Components & Redistribution Licensing

IronBox intentionally **discovers and invokes external virtualization binaries out-of-process** rather than linking or embedding GPLv2 code inside the IronBox Rust binary. This establishes a clean legal and architectural boundary.

| Component | Upstream Source | License | Redistribution / Integration Notes |
| :--- | :--- | :--- | :--- |
| **QEMU (`qemu-system-x86_64`, `qemu-img`)** | [qemu.org](https://www.qemu.org/) / Stefan Weil official Windows builds ([qemu.weilnetz.de/w64/](https://qemu.weilnetz.de/w64/)) / `winget` (`SoftwareFreedomConservancy.QEMU`) | **GPLv2** (core), with components under LGPLv2.1, BSD, MIT | IronBox communicates with QEMU solely via external process execution (`argv`), QMP JSON-RPC over loopback TCP, and standard RFB/socket protocols. **If you later bundle QEMU binaries inside a commercial or distributed IronBox installer**, you MUST comply with GPLv2 (include the GPLv2 license text, copyright notices, and corresponding complete source code or written source offer for the exact QEMU build and its GPL/LGPL runtime DLLs). |
| **EDK2 / OVMF UEFI Firmware (`edk2-x86_64-code.fd`, `OVMF_*.fd`)** | [TianoCore EDK2](https://github.com/tianocore/edk2) (bundled in QEMU `share/`) | **BSD-2-Clause-Patent** | Permissive; requires retaining copyright & license notices if redistributed. Secure Boot variable templates containing Microsoft KEK/db certificates are distributed by upstream Linux/QEMU packagers under their respective terms; verify certificate provenance before bundling. |
| **VirtIO Windows Guest Drivers (`virtio-win`)** | [Fedora virtio-win](https://github.com/virtio-win/virtio-win-pkg-scripts) | **BSD-3-Clause** (most drivers) / **GPLv2** (`viogpudo`, `vioserial` components vary) | Signed Windows WHQL binaries are downloaded directly by the user from Fedora's official distribution. Do not re-sign or bundle without reviewing each driver's individual license in `virtio-win`. |
| **SPICE Guest Tools / `spice-vdagent`** | [spice-space.org](https://www.spice-space.org/) | **GPLv2+ / LGPLv2.1+** | Installed optionally inside guest OSes by the user via distro package managers (`apt`/`dnf`/`pacman`) or official Windows installer. |
| **`swtpm` & `libtpms` (Optional Windows 11 vTPM 2.0)** | [stefanberger/swtpm](https://github.com/stefanberger/swtpm) | **BSD-3-Clause** | Invoked externally out-of-process if present on host. |
| **OpenVPN TAP-Windows6 (Optional Bridged Mode)** | [OpenVPN/tap-windows6](https://github.com/OpenVPN/tap-windows6) | **GPLv2** | Optional user-installed host NDIS6 kernel driver; IronBox only queries existing adapters read-only. |
| **Microsoft Edge WebView2 Runtime** | Microsoft Windows 11 built-in / evergreen bootstrapper | Proprietary (Microsoft Free Redistributable) | Pre-installed on Windows 11; Tauri 2 uses the official `embedBootstrapper` mode for older Windows 10 systems. |

---

## 3. Direct Rust & Frontend Dependencies

All direct Rust crates and JavaScript packages were selected for permissive open-source licensing and active maintenance:

### Rust Workspace Crates
- **Tauri 2 (`tauri`, `tauri-build`, `tauri-plugin-dialog`)**: Apache-2.0 OR MIT
- **Tokio (`tokio`, `futures-util`)**: MIT / Apache-2.0
- **`tokio-tungstenite`**: MIT
- **`serde`, `serde_json`, `thiserror`, `anyhow`, `tracing`, `tracing-subscriber`, `uuid`, `hex`, `sha2`, `getrandom`, `base64`, `dirs`, `tempfile`**: MIT OR Apache-2.0
- **`chrono`**: MIT OR Apache-2.0
- **`sysinfo`**: MIT
- **`rusqlite` (`bundled` SQLite 3)**: MIT (bindings) + **Public Domain** (SQLite C amalgamation)

### Frontend npm Packages
- **React & React DOM**: MIT
- **TypeScript**: Apache-2.0
- **Vite & Vitest**: MIT
- **`lucide-react`**: ISC
- **`@tauri-apps/api`, `@tauri-apps/plugin-dialog`, `@tauri-apps/cli`**: Apache-2.0 OR MIT

> **Recommendation for Production Releases:** Run `cargo deny check licenses` and `npx license-checker --summary` in CI before cutting public installers to generate a full transitive third-party notice bundle (`THIRD_PARTY_NOTICES.txt`).
