# Troubleshooting Guide

## 1. Windows Virtualization & WHPX Issues

### `VirtualizationFirmwareEnabled` shows `False` in PowerShell / WMI, even though VT-x is enabled
- **Why:** On Windows 11 with Hyper-V, WSL2, or Memory Integrity (VBS/HVCI) active, Windows boots inside the root partition of the hypervisor. WMI `Win32_Processor.VirtualizationFirmwareEnabled` frequently reports `False` while `Win32_ComputerSystem.HypervisorPresent` reports `True`.
- **How IronBox handles it:** IronBox does **not** rely on `VirtualizationFirmwareEnabled`. Instead, it dynamically loads `WinHvPlatform.dll` and calls Microsoft's `WHvGetCapability(WHvCapabilityCodeHypervisorPresent)` directly.

### "Hardware virtualization acceleration unavailable" when starting a VM
- **Why:** IronBox enforces `AccelerationPolicy::HardwareRequired` by default and refuses to silently fall back to extremely slow software TCG emulation.
- **Fix:**
  1. Open **Logs & Diagnostics** inside IronBox to inspect the exact WHPX / QEMU check result.
  2. Enable Windows Hypervisor Platform in an elevated PowerShell:
     ```powershell
     DISM /Online /Enable-Feature /FeatureName:HypervisorPlatform /All
     ```
  3. Confirm Intel VT-x / AMD-V is enabled in UEFI BIOS and reboot.
  4. Verify QEMU supports `whpx`:
     ```powershell
     & "C:\Program Files\qemu\qemu-system-x86_64.exe" -accel help
     ```
  5. Only if you explicitly want slow emulation for debugging, open **VM Settings -> Acceleration Policy** and opt into **Allow Software TCG Fallback**.

### VM freezes or fails to boot under WHPX on Intel 13th/14th-gen Hybrid CPUs
- IronBox automatically passes `-accel whpx,kernel-irqchip=off -cpu max,vmx=off` on Windows WHPX to avoid known WHPX in-kernel irqchip lockups and nested-VMX feature mismatches on hybrid P/E-core processors (such as Intel Core i7-14650HX).
- Check **Logs & Diagnostics -> VM QEMU / QMP Runtime Logs** for exact stderr messages from QEMU if a specific ISO fails to boot.

### Coexistence with VirtualBox / VMware Workstation / Docker Desktop / WSL2
- Because IronBox uses **WHPX** (which sits cleanly on top of Windows' native Hyper-V hypervisor), it **coexists cleanly with WSL2, Docker Desktop, and Windows 11 Memory Integrity (HVCI)** without needing to disable VBS or Hyper-V!

---

## 2. UEFI Firmware & Windows 11 Requirements

### "UEFI firmware (edk2-x86_64-code.fd / OVMF_CODE.fd) not found"
- Ensure QEMU 64-bit is installed (`C:\Program Files\qemu\share\edk2-x86_64-code.fd` and `edk2-i386-vars.fd`), or open **Preferences -> EDK2 / OVMF UEFI Firmware Directory** and point it to the folder containing your EDK2/OVMF `.fd` images.

### Windows 11 installer reports "This PC can't run Windows 11"
Unmodified Windows 11 retail ISOs check for:
1. **UEFI + Secure Boot** (`OVMF_CODE.secboot.fd` + pre-enrolled Microsoft keys in `OVMF_VARS.ms.fd`)
2. **TPM 2.0** (`swtpm` running alongside QEMU)
3. **>= 4 GiB RAM**, **>= 2 vCPUs**, **>= 64 GiB disk**

If `swtpm` is not installed on your Windows host, IronBox will display an explicit `swtpm` diagnostic warning. Either install `swtpm` (see `BUILDING.md`) or disable TPM only for custom/lab images.

---

## 3. Display, Resolution Resizing & Clipboard

### Guest resolution does not auto-resize when resizing the console or entering Fullscreen
- **Linux guests (Kali, Ubuntu, Debian, Fedora, Arch, Parrot):** Make sure the VM uses **`virtio-vga`** (default) and Scaling Mode is set to **Auto-Resize Guest**. Note that Linux live installers before desktop session startup may run on simple framebuffer (`efifb`) until the kernel loads `virtio-gpu` DRM/KMS.
- **Windows guests (10 / 11 / Server):** Unmodified Windows boots with Microsoft Basic Display Adapter (fixed UEFI GOP resolution). Attach Fedora's official `virtio-win.iso` as Secondary ISO and install **`virtio-win-guest-tools.exe`** (which installs `viogpudo`, `vioserial`, and `spice-vdagent`).
- **Text looks slightly soft on QHD (1440p) or 4K monitors:** Switch Display Scaling to **Native 1:1 (Sharp)** with **HiDPI On** and **Crisp** rendering enabled, or select **2560×1440** / **3840×2160** from the resolution selector.

### Clipboard copy/paste does not sync between host and guest
- Host-side: Verify your QEMU binary supports `qemu-vdagent` (`qemu-system-x86_64 -chardev help` lists `qemu-vdagent`).
- Guest-side:
  - **Linux:** Install and start `spice-vdagent` (`sudo apt install spice-vdagent` or `sudo dnf install spice-vdagent`).
  - **Windows:** Install `virtio-win-guest-tools` (includes `vioserial` + `spice-vdagent` Windows service).
- Click **Sync Clipboard** in the VM Console toolbar to push host clipboard text into the guest.

### Keyboard or mouse feels stuck inside the VM Console
- Press your configured **Input Release Shortcut** (default: **`Ctrl+Alt+G`**, configurable to **`RightCtrl`** or **`RightAlt`** in VM Settings). All currently held guest keys are automatically released cleanly.

---

## 4. Snapshots & Networking

### "Live snapshots are not supported for this VM configuration"
- **On Windows WHPX:** Upstream QEMU's WHPX accelerator (verified live on QEMU 11.2.0) currently blocks live RAM `savevm` (`State blocked due to missing dirty memory tracking support,And some system register/state save-restore`). Shut down the VM to create or restore fast, atomic **Offline QCOW2 Disk Snapshots**.
- **On Linux KVM:** All newly created UEFI VMs default to QCOW2-backed NVRAM (`efivars.qcow2`), enabling both offline and live RAM+disk snapshots. Legacy raw `efivars.fd` VMs can be upgraded via **Snapshots -> Convert UEFI NVRAM to QCOW2**.

### Official Windows QEMU 11.x omits `edk2-i386-vars.fd`
- Official Windows QEMU 11.2.0 installers ship `share\edk2-x86_64-code.fd` and `edk2-x86_64-secure-code.fd` without `edk2-i386-vars.fd`.
- IronBox handles this automatically by attaching `edk2-x86_64-code.fd` read-only (`unit=0`), allowing OVMF's built-in **EMU Variable FVB** to boot unmodified Linux and Windows UEFI ISOs out of the box. If you need persistent EFI boot entries across cold reboots, place a valid `OVMF_VARS.fd` / `OVMF_VARS.ms.fd` template in **Preferences -> Firmware Directory**.

### Bridged mode fails over Wi-Fi
- Windows 802.11 wireless drivers frequently reject bridged Ethernet frames with foreign guest MAC addresses. Use **NAT** for guest internet over Wi-Fi, **Isolated Lab Networks** for inter-VM traffic, or bridge over wired **Ethernet + OpenVPN TAP-Windows**.

### PowerShell blocks `npm` (`npm.ps1 cannot be loaded`)
- Invoke `npm.cmd` instead of `npm` in PowerShell, or run:
  ```powershell
  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
  ```
