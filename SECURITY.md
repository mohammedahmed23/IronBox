# Security Engineering & Threat Model

IronBox is designed for both general desktop users and cybersecurity engineers who routinely run untrusted operating systems, malware analysis sandboxes, and red/blue-team lab networks.

---

## 1. Host–Guest Security Boundary

The primary security boundary is between the **Windows host OS** and each **guest virtual machine**:

1. **Hardware Virtualization Isolation (WHPX / KVM):** Guest code executes inside a hardware-isolated VM partition managed by the Windows Hypervisor Platform (Hyper-V root hypervisor) or Linux KVM, mediated by QEMU's emulated/paravirtualized device models.
2. **Reduced Virtual Attack Surface:** IronBox launches QEMU with `-nodefaults`, explicitly attaching only configured devices (no legacy floppy, parallel, or unneeded serial/PCI devices).
3. **Process Isolation & Lifecycle Containment:** Each VM runs as an unprivileged child `qemu-system-x86_64` process attached to a dedicated Windows **Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + job memory ceiling = guest RAM + 4 GiB headroom). If the IronBox desktop app crashes or exits, Windows deterministically reaps child QEMU processes.
4. **Network Containment:**
   - **Isolated Lab Networks** run over an in-process Rust Layer-2 virtual switch bound strictly to `127.0.0.1` with frame-size bounds (`14..=16384` bytes) and bounded per-port backpressure channels. Zero packets from an isolated network ever reach the host NIC, LAN, or internet.
   - **NAT (SLIRP)** blocks inbound connections by default; any user-configured `hostfwd` rule is validated to bind strictly to loopback (`127.0.0.1`/`::1`) and non-privileged ports (`>= 1024`).
   - **Zero Silent Host Network Changes:** IronBox never modifies Windows Firewall rules, routing tables, Hyper-V virtual switches, or physical adapter bindings silently.

> **Important Limitation:** QEMU itself is a large C codebase executing in user space. While WHPX + Job Objects + `-nodefaults` substantially harden the host boundary, **no Type-2 / QEMU-based hypervisor provides an absolute guarantee against zero-day QEMU device-emulation escape vulnerabilities**. For analyzing active state-sponsored or hypervisor-aware malware, combine IronBox with dedicated air-gapped lab hardware and keep QEMU patched to the latest upstream release.

---

## 2. Untrusted Configuration & Input Validation

All VM configurations, API parameters, filenames, and user-selected media paths are validated as untrusted input in `vm-security` and `vm-core`:

- **Canonical Path Validation & Storage Root Jail (`vm-security::path`):**
  - Canonicalizes paths (including non-existent leaf targets by canonicalizing the deepest existing ancestor).
  - Rejects `..` path traversal, NUL bytes, ASCII control characters, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and NTFS Alternate Data Streams (`:` outside drive prefix).
  - Enforces that all managed QCOW2 disks and UEFI `efivars.fd` files reside strictly inside the configured `vm_storage_dir`.
  - Enforces `.iso` / `.img` regular-file verification for optical media.
- **Shell-Free Process Execution (`vm-security::process`):**
  - Never invokes `cmd.exe`, `powershell.exe` (except a fixed read-only WMI adapter query with zero user-controlled arguments), or `/bin/sh` to spawn QEMU, `qemu-img`, or `swtpm`.
  - Escapes commas (`,` -> `,,`) in every file path or name interpolated into QEMU's comma-delimited option syntax to prevent option-injection attacks from filenames like `evil,readonly=off.iso`.
- **Network & Identifier Validation:**
  - Enforces unicast IEEE 802 MAC addresses (rejects broadcast, multicast, all-zero, and duplicate MACs).
  - Validates snapshot tags and VM IDs against strict ASCII identifier rules before passing them to `qemu-img` or QMP/HMP.

---

## 3. Management, Display & Secret Protection

- **Loopback-Only Control, Display & Shared Folder Endpoints:**
  - QMP binds exclusively to `tcp:127.0.0.1:<ephemeral_port>,server=on,wait=off`.
  - QEMU VNC binds exclusively to `127.0.0.1:<display_num>,password=on`.
  - The WebSocket display proxy binds exclusively to `127.0.0.1:<ephemeral_port>` and verifies `peer.ip().is_loopback()`.
  - Each VM's embedded WebDAV Shared Folder server binds exclusively to `127.0.0.1:<ephemeral_port>`, requires a **unique per-VM 128-bit CSPRNG session password** (`Authorization: Basic` or `Bearer`, constant-time verified across all HTTP methods including `OPTIONS`/`PROPFIND`, never accepted in URL query strings) so other local processes or guests cannot access a VM's shares, enforces strict **`Host`** validation against DNS rebinding, rejects cross-origin **`Origin`** and **`Sec-Fetch-Site`** browser requests (preventing CSRF / drive-by localhost attacks), and sandboxes active file downloads (`.html`, `.svg`, `.js`, `.xml`) with `Content-Security-Policy: default-src 'none'; sandbox` + `Content-Disposition: attachment`.
- **No Secrets on Command Line:**
  - Per-session VNC passwords are generated from the OS CSPRNG (`getrandom`) and injected dynamically via QMP `set_password` after startup — never passed on process `argv` where local tools (`wmic`, Process Explorer) could inspect them.
  - WebSocket upgrade tokens are 32-byte CSPRNG hex secrets verified in constant time (`constant_time_eq`).
  - `SecretString` redacts `Debug`/`Display` output (`[REDACTED]`) and volatile-zeroes its buffer on `Drop`.
- **Tauri 2 Least-Privilege Capabilities & CSP:**
  - `apps/desktop/src-tauri/capabilities/default.json` grants only window fullscreen/title and file-picker dialog permissions.
  - `tauri.conf.json` enforces a strict Content Security Policy restricting network connections to `'self'`, `ws://127.0.0.1:*`, and local Tauri IPC.

---

## 4. Data Safety & Tamper-Evident Audit Logging

- **Explicit Deletion Confirmation:** Removing a VM requires typing the exact VM display name, and disk deletion defaults to `false` (metadata-only removal). `delete_vm_directory_safely` additionally asserts the target is a direct child directory of canonical `vm_storage_dir` before calling `remove_dir_all`.
- **Tamper-Evident Audit Log (`audit.jsonl`):** All lifecycle mutations (create, update, rename, clone, delete, start, stop, restart, media change, snapshot create/restore/delete, network edits, preference edits, and denied security checks) are appended to `%LOCALAPPDATA%\IronBox\audit.jsonl` with a SHA-256 chain hash (`prev_hash` -> `entry_hash`). Users can verify chain integrity anytime in **Logs & Diagnostics**.

---

## 5. Privilege Boundaries

| Operation | Windows Privileges Required |
| :--- | :--- |
| Running IronBox desktop app | Standard User (Non-Admin) |
| Running WHPX hardware-accelerated VMs | Standard User (once WHPX feature is enabled) |
| NAT networking & Isolated Lab L2 Switches | Standard User (Non-Admin) |
| Enabling Windows Hypervisor Platform (`DISM`) | Administrator (one-time host setup) |
| Installing QEMU / Visual Studio Build Tools | Administrator (one-time host setup) |
| Installing TAP-Windows & bridging to physical Ethernet | Administrator (optional, user-initiated only) |
