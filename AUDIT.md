# Security Audit & Penetration Test Summary

This document summarizes the three-round internal code audit and automated adversarial penetration test suite ([tests/integration/tests/security_suite.rs](tests/integration/tests/security_suite.rs)) completed prior to IronBox v0.1.0.

## Audit Scope

- All 6 Rust crates (`vm-security`, `vm-core`, `vm-storage`, `vm-network`, `vm-display`, `qemu-backend`)
- Tauri 2 host IPC commands, CSP (`tauri.conf.json`), and capabilities (`capabilities/default.json`)
- React/TypeScript frontend and clean-room RFB 3.8 protocol parser

## Verified Security Controls (17/17 Live Penetration Tests Passing)

| Test | Attack Surface | Verified Defenses |
| --- | --- | --- |
| `sec_path_jail_blocks_traversal_ads_reserved_names_and_sensitive_host_dirs` | Host filesystem boundaries | Rejects `..`, NTFS ADS (`:stream`), Windows reserved device names (`CON`, `NUL`, `AUX`, `COM1`, `LPT9`), NUL/control bytes, `.exe` ISOs, root drives (`C:\`), OS dirs (`%SystemRoot%`, `Program Files`), IronBox's internal metadata dir (`%LOCALAPPDATA%\IronBox`), and unconfirmed VM directory deletion. |
| `sec_qemu_argv_injection_and_secret_redaction` | Process spawning & CLI args | Escapes commas (`,,`) in QEMU key=value options (VM name, disk paths, TAP interfaces), rejects newlines/NULs, validates USB VID/PID hex, blocks non-loopback/privileged/duplicate port forwards and non-unicast MACs, redacts `SecretString`, never puts VNC passwords on `argv`. |
| `sec_display_ws_proxy_blocks_unauthenticated_and_forged_tokens` | Display WebSocket proxy | Rejects missing, empty, wrong, truncated, extended, and duplicate-query-param tokens (`401`); enforces constant-time comparison on 64-hex CSPRNG bearer tokens. |
| `sec_webdav_enforces_session_auth_cross_vm_isolation_and_browser_origin_guards` | Shared folder auth, cross-VM isolation & browser origins | Enforces per-VM 128-bit CSPRNG Basic/Bearer auth across ALL HTTP verbs (`401` + `WWW-Authenticate: Basic`), rejects query-string tokens and cross-VM credentials, blocks DNS-rebinding `Host` headers and cross-origin `Origin` / `Sec-Fetch-Site` browser requests (`403`, zero permissive CORS), and sandboxes `.html`/`.svg` downloads (`CSP: default-src 'none'; sandbox` + `Content-Disposition: attachment`). |
| `sec_webdav_share_server_resists_traversal_smuggling_dos_and_readonly_bypass` | Embedded WebDAV server | Blocks `../`, `%2e%2e`, `..%5c`, `%3A` ADS, `%00`, share-root `DELETE` (`403`), dir `PUT` (`409`), read-only `PUT`/`POST`/`MKCOL`/`DELETE` (`403`), `>64 KiB` header bombs (`431`), `>256 MiB` uploads (`413`), invalid/conflicting `Content-Length` (`400`), truncated EOF uploads (`400`), and 70-socket connection floods (`64`-conn semaphore + `15s` timeouts). |
| `sec_hostile_guest_qga_oom_and_timeout_resilience` | Untrusted guest QGA socket | Bounded line reader caps guest QGA responses at `1 MiB` (blocks unterminated OOM streams) and rejects `\0` in guest paths. |
| `sec_hostile_qmp_event_flood_and_oversized_line_protection` | QMP JSON-RPC client | Caps skipped async events at `64` and single QMP lines at `4 MiB`. |
| `sec_isolated_switch_resists_4gb_frame_attack_mac_flood_and_dhcp_fuzz` | Isolated L2 switch & DHCPv4 | Drops `0xFFFF_FFFF` (`4 GiB`) frame length bombs immediately, bounds MAC table at `4096` entries and switch ports at `128`, caps `.pcap` files at `2 GiB`, and fuzz-tests malformed/truncated ARP & DHCP frames with zero panics. |
| `sec_malicious_ova_ovf_and_vbox_appliances_blocked` | Appliance/XML parsers | Rejects PAX `u64::MAX` and GNU base-256 TAR size overflows, truncated TAR bounds, `../` TAR members, symlinks, `.ovf` disk path traversal, `>4 MiB` `.vbox` files, and `.vbox` XXE entities (zero external file disclosure). |
| `sec_audit_chain_tamper_detection_and_multithreaded_integrity` | SHA-256 audit log | Serializes concurrent writers/readers under mutex (80 multi-threaded entries + live verifier, zero torn reads) and detects single-byte edits, line deletions, and line swaps. |
| `sec_tauri_csp_and_capabilities_hardening_check` | Tauri desktop sandbox | Verifies strict CSP (`default-src 'self'`, `script-src 'self'`, loopback-only WS, no `unsafe-eval`) and least-privilege capabilities (no `shell:allow-execute`, no arbitrary `fs:allow-write`). |
| `sec_live_whpx_vm_exposes_zero_non_loopback_ports_and_no_cli_secrets` | Live Windows WHPX runtime | Boots a live WHPX QEMU VM with QMP, VNC, WS proxy, QGA, serial, WebDAV, and L2 switch active, queries Windows `Get-NetTCPConnection`, and verifies 100% of ports listen exclusively on `127.0.0.1` / `::1` with zero secret leakage into logs. |
| `sec_round3_untrusted_disk_imports_block_backing_files_and_vmdk_descriptors` | External disk & OVA/OVF/VBOX import | Rejects QCOW2/VMDK backing files, QCOW2 external `data-file`, VMDK text descriptors / multi-extent VMDKs, unrecognized formats, and >16 TiB virtual sizes before `qemu-img convert`, and pins `-f <format>`. |
| `sec_round3_path_hygiene_preferences_binary_allowlist_and_vbox_unc_guard` | Path jail, Preferences & `.vbox` parser | Blocks UNC paths (`\\server\share`), device namespaces (`\\.\...`), trailing-space/dot reserved device names (`CON .qcow2`), arbitrary executable paths in Preferences, unsafe storage/transfer dirs (`.ssh`, OS dirs, IronBox metadata dir), dangling symlinks, and external/UNC `<HardDisk>` paths in `.vbox` XML. |
| `sec_round3_ws_proxy_blocks_cswsh_origin_bad_host_wrong_path_and_dup_tokens` | Display WS proxy (CSWSH) | Enforces strict Tauri/local `Origin` allowlist, loopback `Host` header, exact `/rfb` path, duplicate-token rejection, `16`-conn cap, `10s` handshake timeout, and `16 MiB` WS frame cap. |
| `sec_round3_webdav_chunked_streaming_te_cl_smuggling_and_double_slash` | Embedded WebDAV streaming & smuggling | Rejects `Transfer-Encoding` + `Content-Length` smuggling (`400`), unknown `Transfer-Encoding` (`501`), and body-bearing `GET`s (`400`) pre-read; streams fixed & `chunked` uploads atomically via temp file + rename with `120s` total deadline; handles `//` cleanly and hides escaping symlinks. |
| `sec_round3_switch_per_port_mac_quota_dhcp_antispoof_ovf_and_spice_hardening` | L2 switch, DHCPv4, OVF & SPICE | Enforces `64`-MAC per-port switch quota (prevents CAM-flood eviction of peer VMs), rejects spoofed `chaddr != eth_src` DHCP frames & separates short-lived `DHCPOFFER`s from confirmed leases, fixes OVF UEFI false positives & PAX header-count bypass, brackets IPv6 `[::1]` port forwards, and enforces QMP ticketed authentication on External SPICE. |

## Static & Dependency Checks

- **Zero non-test `unwrap()` / `expect()` / `panic!()` / `todo!()`** in Rust production code.
- **Only 3 documented `unsafe` blocks** across the workspace: dynamic `WinHvPlatform.dll` FFI probe (`diagnostics.rs`), Windows Job Object FFI (`process.rs`), and `SecretString::drop` volatile zeroization (`secret.rs`).
- **Zero frontend XSS/eval sinks** (`dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function`).
- **Zero production npm vulnerabilities** (`npm audit --omit=dev`).
- **Zero compiler or clippy warnings** (`cargo clippy --workspace --all-targets -- -D warnings`).
