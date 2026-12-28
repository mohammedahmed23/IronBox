# Building & Packaging IronBox

This guide covers exact prerequisites, development commands, automated tests, and Windows installer packaging (`NSIS` `.exe` and `MSI`).

---

## 1. Windows 11 Prerequisites (Primary Target)

### A. Enable Hardware Virtualization (WHPX)
1. Ensure **Intel VT-x** (or **AMD-V**) is enabled in your UEFI BIOS.
2. Open an **Administrator PowerShell** and enable Windows Hypervisor Platform:
   ```powershell
   DISM /Online /Enable-Feature /FeatureName:HypervisorPlatform /All
   ```
3. **Reboot Windows.**

### B. Install Official Build & Runtime Dependencies
Run `.\scripts\setup-windows.ps1` to check what is currently installed on your system.

1. **Microsoft Visual Studio 2022 Build Tools (Required for `x86_64-pc-windows-msvc` & Tauri 2):**
   - Download from [visualstudio.microsoft.com/visual-cpp-build-tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) or via `winget`:
     ```powershell
     winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
     ```
   - Ensure **"Desktop development with C++"** and the **Windows 10/11 SDK** are installed.
2. **Rust Toolchain (`x86_64-pc-windows-msvc`):**
   - Download `rustup-init.exe` from [rustup.rs](https://rustup.rs/) or:
     ```powershell
     winget install Rustlang.Rustup
     ```
   - Confirm `rustc --version`, `cargo --version`, `rustfmt --version`, and `cargo clippy --version`.
3. **Node.js 20+ (LTS or Current):**
   - [nodejs.org](https://nodejs.org/) or `winget install OpenJS.NodeJS.LTS`.
4. **Microsoft Edge WebView2 Runtime:**
   - Pre-installed on Windows 11.
5. **Official 64-bit QEMU for Windows (External Hypervisor Engine):**
   - Official Windows builds by Stefan Weil ([qemu.weilnetz.de/w64/](https://qemu.weilnetz.de/w64/)) or via `winget`:
     ```powershell
     winget install SoftwareFreedomConservancy.QEMU
     ```
   - Default installation directory (`C:\Program Files\qemu`) includes `qemu-system-x86_64.exe`, `qemu-img.exe`, and EDK2/OVMF UEFI firmware (`share\edk2-x86_64-code.fd`, `share\edk2-i386-vars.fd`).
6. **Optional — Virtual TPM 2.0 (`swtpm`) for Unmodified Windows 11 Guests:**
   - Official Windows QEMU installers do not bundle `swtpm`. If you need TPM 2.0 for unmodified Windows 11 installation, install MSYS2 ([msys2.org](https://www.msys2.org/)) and check available packages, or build `libtpms` + `swtpm` under MSYS2 UCRT64 and point **Preferences -> swtpm Binary Path** to `swtpm.exe`.
7. **Optional — Signed Windows Guest Drivers (`virtio-win`):**
   - Download the official Fedora signed VirtIO driver ISO (`virtio-win.iso`) from [fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/](https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/) and attach it as the **Secondary ISO** in VM Settings for Windows 10/11/Server guests.

---

## 2. Exact Build, Test & Lint Commands

> **PowerShell ExecutionPolicy Note:** If Windows PowerShell blocks `npm.ps1` with `PSSecurityException`, use `npm.cmd` (or run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`).

### Frontend Dependencies, Typecheck, Unit Tests & Bundle
```powershell
cd apps\desktop
npm.cmd install
npm.cmd run typecheck
npm.cmd run test
npm.cmd run build
```

### Rust Formatting, Clippy Lints & Workspace Tests
```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Launch Desktop Application in Development Mode
```powershell
cd apps\desktop
npm.cmd run tauri dev
```

### Build Release Windows Installers (NSIS `.exe` and WiX `.msi`)
```powershell
.\scripts\build-windows.ps1
```
Or directly:
```powershell
cd apps\desktop
npm.cmd run tauri build
```
Packaged outputs appear under:
- `target\release\ironbox-desktop.exe`
- `target\release\bundle\nsis\IronBox_0.1.0_x64-setup.exe`
- `target\release\bundle\msi\IronBox_0.1.0_x64_en-US.msi`

---

## 3. Linux Build & Verification (Modular KVM Support)

All six core Rust crates (`vm-security`, `vm-core`, `vm-storage`, `vm-network`, `vm-display`, `qemu-backend`) and integration tests build and run natively on Linux (including WSL2 Ubuntu):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

To compile the Tauri 2 GUI binary on Linux desktop hosts, install Tauri's Linux prerequisites (`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`) and run `cargo build --workspace`.
