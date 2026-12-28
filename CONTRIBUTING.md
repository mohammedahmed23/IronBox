# Contributing to IronBox

Thank you for your interest in contributing to **IronBox**!

## Engineering Standards

IronBox is a security-engineered virtualization platform. Please follow these core principles in every pull request:

1. **Treat guest input and VM configs as untrusted.** Validate paths with canonical root jails (`vm-security::path`), escape QEMU comma-delimited options (`escape_qemu_opt_value`), and enforce bounded memory/time limits on guest-facing sockets (QGA, RFB, WebDAV, L2 switch).
2. **Keep control planes strictly loopback-only (`127.0.0.1` / `::1`).** Never bind QMP, VNC, WebSocket proxies, shared folders, or isolated switches to `0.0.0.0`.
3. **Zero shell interpolation.** Always spawn external binaries (`qemu-system-x86_64`, `qemu-img`, `swtpm`) via `SafeCommandSpec` / `Command::new` with explicit argv vectors and `CREATE_NO_WINDOW` on Windows background probes.
4. **Honest capabilities.** Never claim unsupported acceleration (e.g., Windows guest 3D pass-through) or fabricate benchmark data.
5. **No `unwrap()` / `expect()` in production code.** Workspace clippy lints enforce zero warnings (`-D warnings`).

## Local Verification Checklist

Before opening a pull request, run:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cd apps\desktop
npm run test
npm run build
```

## Reporting Security Vulnerabilities

Please do **not** open public GitHub issues for security vulnerabilities. Use **GitHub Private Vulnerability Reporting** (Security Advisories) in the repository's **Security** tab instead.

## Licensing

By submitting a contribution, you agree that your work is licensed under the [Apache License 2.0](LICENSE).
