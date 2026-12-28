# IronBox Architecture

## 1. System Overview

IronBox separates user interface, desktop IPC orchestration, security policy, storage, virtual networking, display transport, and hypervisor control into cleanly bounded Rust crates plus a TypeScript/React frontend hosted inside Tauri 2 (WebView2 on Windows).

```mermaid
flowchart TB
    subgraph UI["Tauri 2 Desktop Frontend (React + TypeScript + WebView2)"]
        Pages["Dashboard · Library · Wizard · Settings · Snapshots · Networks · Diagnostics"]
        Console["VmConsoleCanvas (Clean-Room RFB 3.8 Client + HiDPI + SetDesktopSize)"]
    end

    subgraph Host["IronBox Rust Core (apps/desktop/src-tauri)"]
        IPC["Tauri IPC Commands (Strict Least-Privilege Capabilities)"]
        State["AppState"]
        SQLite["vm-core::MetadataStore (SQLite WAL)"]
        Audit["vm-security::AuditLogger (SHA-256 Hash Chain)"]
        Proxy["vm-display::DisplayProxyManager (127.0.0.1 Auth WS <-> RFB)"]
        Switch["vm-network::IsolatedSwitchManager (127.0.0.1 Pure-Rust L2 Switch)"]
        Runtime["qemu-backend::VmRuntimeManager + QmpClient"]
        Storage["vm-storage (qemu-img QCOW2 & Snapshot Guards)"]
    end

    subgraph External["External Hypervisor Processes (Shell-Free Spawn + Windows Job Object)"]
        QEMU["qemu-system-x86_64 (-accel whpx,kernel-irqchip=off | -accel kvm)"]
        SWTPM["swtpm (Optional Windows 11 vTPM 2.0)"]
    end

    Pages -->|"Typed Tauri invoke()"| IPC
    Console -->|"ws://127.0.0.1:<port>/rfb?token=<CSPRNG>"| Proxy
    IPC --> State
    State --> SQLite
    State --> Audit
    State --> Runtime
    State --> Storage
    Runtime -->|"QMP 1.0 JSON-RPC (127.0.0.1)"| QEMU
    Proxy -->|"RFB 3.8 + QMP VNCAuth (127.0.0.1)"| QEMU
    Switch <-->|"Length-Prefixed L2 Frames (127.0.0.1)"| QEMU
    QEMU <-->|"Optional UNIX/Socket TPM2"| SWTPM
```

---

## 2. Crate Responsibilities

| Crate | Purpose | Key Dependencies |
| :--- | :--- | :--- |
| `vm-security` | Security primitives: canonical path validation & storage root confinement, Windows reserved name & NTFS ADS rejection, shell-free `SafeCommandSpec`, QEMU comma escaping, `SecretString` with zeroize-on-drop, constant-time token compare, loopback-only IP enforcement, Win32 Job Objects (`ProcessJobGuard`), tamper-evident SHA-256 hash-chained `AuditLogger`. | `sha2`, `getrandom`, `hex`, `chrono`, `serde` |
| `vm-core` | Domain models (`VmConfig`, `VmRuntimeStatus`, `VirtualNetwork`, `SnapshotRecord`, `AppPreferences`), 11 guest OS profiles (all 9 prioritized Linux/Windows profiles + Custom), strict `validate_vm_config`, `MetadataStore` (SQLite WAL + foreign keys), and `BackendKind` / `BackendCapabilities` abstractions. | `rusqlite` (bundled), `vm-security`, `uuid`, `chrono` |
| `vm-storage` | `qemu-img` shell-free wrapper (`create`, `info --output=json`, `convert`, grow-only `resize`, `check`), safe explicit-confirmation VM directory deletion, and `validate_snapshot_constraints` enforcing QCOW2 and UEFI pflash NVRAM rules. | `tokio`, `vm-core`, `vm-security` |
| `vm-network` | NAT (SLIRP) argument builder with loopback-only `hostfwd`, embedded pure-Rust Layer-2 MAC-learning virtual Ethernet switch (`IsolatedSwitchManager`) for air-gapped multi-VM labs with zero admin privileges, and read-only host TAP-Windows discovery + guidance. | `tokio`, `vm-core`, `vm-security` |
| `vm-display` | Display profile generator (`virtio-vga`, `virtio-gpu-pci`, `VGA`, `bochs-display`, `usb-tablet`, `qemu-vdagent`), Windows display protocol evaluation, `DisplayBackendExtension` trait, and `DisplayProxyManager` (authenticated loopback WebSocket <-> RFB proxy). | `tokio`, `tokio-tungstenite`, `vm-core`, `vm-security` |
| `qemu-backend` | Dynamic `WinHvPlatform.dll` (`WHvGetCapability`) probe on Windows, `/dev/kvm` probe on Linux, QEMU & EDK2/OVMF/`swtpm` discovery, strict no-silent-TCG-fallback policy (`resolve_accelerator`), shell-free QEMU CLI builder, async QMP 1.0 client, and `VmRuntimeManager` process supervisor with bounded stdout/stderr log buffers. | `sysinfo`, `tokio`, `vm-core`, `vm-display`, `vm-network`, `vm-security`, `vm-storage` |
| `apps/desktop/src-tauri` | Tauri 2 host binary wiring `AppState`, least-privilege capabilities, strict CSP (`connect-src 'self' ws://127.0.0.1:*`), native dialogs, and clean VM shutdown on app exit. | `tauri 2`, `tauri-plugin-dialog`, all 6 workspace crates |

---

## 3. Virtual Machine Boot & Control Flow

1. **Pre-Flight Diagnostics & Acceleration Gate:** `start_vm` invokes `collect_host_diagnostics` and `resolve_accelerator`. Under the default `AccelerationPolicy::HardwareRequired`, if Windows WHPX (or Linux KVM) is unavailable, launch fails immediately with an actionable `BackendError::AccelerationUnavailable` message rather than silently degrading to slow TCG emulation.
2. **Network Preparation:** Any NIC configured with `NetworkMode::Isolated` ensures its dedicated `IsolatedSwitchManager` L2 switch is listening on `127.0.0.1:<ephemeral_port>`.
3. **UEFI NVRAM Isolation:** For `FirmwareMode::Uefi` and `UefiSecureBoot`, IronBox clones the read-only EDK2/OVMF variables template (`edk2-i386-vars.fd` or `OVMF_VARS.ms.fd`) into `<vm_storage_dir>/<vm_id>/efivars.fd`, ensuring host templates are never mutated and every VM has isolated EFI variables.
4. **Shell-Free Spawn & Job Object Guard:** QEMU is spawned via `tokio::process::Command` with typed arguments (`CREATE_NO_WINDOW` on Windows) and attached to a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + soft memory ceiling = guest RAM + 2 GiB).
5. **QMP Handshake & Secret Injection:** `QmpClient` connects over `127.0.0.1:<qmp_port>`, verifies the QMP greeting, negotiates `qmp_capabilities`, generates an 8-character CSPRNG VNC password, and injects it via QMP `set_password` — keeping secrets completely out of process command lines.
6. **Authenticated Display Session:** `DisplayProxyManager` starts a loopback WebSocket bridge with a 32-byte CSPRNG `?token=` validated in constant time. The React `VmConsoleCanvas` connects and runs RFB 3.8 (Raw, CopyRect, Hextile, ExtendedDesktopSize/SetDesktopSize, ClientCutText/ServerCutText).

---

## 4. Snapshot Architecture & QCOW2 UEFI NVRAM

QEMU internal QCOW2 snapshots (`qemu-img snapshot` and QMP `savevm`) impose two hard constraints that IronBox handles cleanly:

1. **Disk Format Constraint:** Only `qcow2` disks support internal snapshots; `raw` disks are blocked with an explicit explanation.
2. **QCOW2-Backed UEFI NVRAM (`efivars.qcow2`):** QEMU's live `savevm` refuses to snapshot a running VM if writable UEFI `pflash` NVRAM is stored as a raw `.fd` file. IronBox solves this by converting the host EDK2/OVMF variables template (`edk2-i386-vars.fd` / `OVMF_VARS.ms.fd`) into a per-VM **`efivars.qcow2`** (`qemu-img convert -f raw -O qcow2`) and mounting it as `-drive if=pflash,format=qcow2,unit=1,file=efivars.qcow2`. Both **offline QCOW2 snapshots** and **live RAM+disk `savevm`/`loadvm` snapshots** work on UEFI VMs, and any legacy raw `efivars.fd` VM can be upgraded in one click inside **Snapshot Manager**.

---

## 5. Extension Points & Implemented Backends

- **Linux KVM Support & VirGL 3D:** `BackendKind::QemuKvm`, `/dev/kvm` probing, `-accel kvm -cpu host`, and `LinuxKvmVirglBackend` (`-device virtio-vga-gl -display egl-headless,rendernode=/dev/dri/renderD128`) are implemented and strictly gated on Linux KVM + DRM render node availability.
- **Isolated Lab Embedded DHCPv4 & ARP:** `vm-network::dhcp::EmbeddedLabDhcpServer` plugs into `IsolatedSwitchManager`, answering ARP and DHCPv4 DORA (`Discover -> Offer -> Request -> Ack`) entirely in memory over `127.0.0.1` and exposing live leases (`IP`, `MAC`, `hostname`) to the UI.
- **Native Windows RDP & External SPICE Launchers:** Windows guests support one-click loopback NAT RDP forwarding (`127.0.0.1:33890 -> 3389`) with shell-free `mstsc.exe` launch, and External SPICE VMs auto-discover and launch `remote-viewer`.
- **Future Direct3D/DXGI Native Surface Backend:** `vm-display::DisplayBackendExtension` allows plugging a future Windows DXGI shared-surface renderer in alongside `EmbeddedRfbWsBackend`, `LinuxKvmVirglBackend`, and `ExternalSpiceBackend`.
