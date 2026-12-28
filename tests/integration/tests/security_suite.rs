#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::File;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use qemu_backend::{
    build_qemu_command, push_file_via_guest_agent, query_guest_agent, FirmwarePaths, QemuDiscovery,
    QmpClient,
};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use vm_core::profiles::{build_vm_from_profile, CreateVmRequest};
use vm_core::{
    validate_vm_config, BackendKind, FirmwareMode, NetworkMode, OsGuestProfileId, PortForwardRule,
    SharedFolderConfig, UsbPassthroughRule,
};
use vm_display::DisplayProxyManager;
use vm_network::{
    build_qemu_nic_args, EmbeddedLabDhcpServer, IsolatedSwitchManager, ResolvedNicEndpoints,
    SharedFolderServerManager,
};
use vm_security::{
    escape_qemu_opt_value, validate_iso_path, validate_mac_address, validate_path_within_root,
    validate_port_forward, validate_safe_identifier, validate_shared_folder_path,
    validate_usb_hex_id, AuditEventType, AuditLogger, AuditOutcome, SafeCommandSpec, SecretString,
};
use vm_storage::{delete_vm_directory_safely, inspect_ova_or_ovf, parse_vbox_file};

// ---------------------------------------------------------------------------
// 1. Path Jail, NTFS ADS, Reserved Device Names & Sensitive Host Directories
// ---------------------------------------------------------------------------

#[test]
fn sec_path_jail_blocks_traversal_ads_reserved_names_and_sensitive_host_dirs() {
    let root = tempdir().unwrap();

    // Parent traversal, Windows ADS, reserved names, control chars, NUL byte
    let bad_paths = [
        root.path().join("..").join("escape.qcow2"),
        root.path()
            .join("vm1")
            .join("..")
            .join("..")
            .join("pwn.qcow2"),
        root.path().join("disk.qcow2:hidden_stream"),
        root.path().join("CON.qcow2"),
        root.path().join("NUL"),
        root.path().join("AUX.img"),
        root.path().join("COM1.qcow2"),
        root.path().join("LPT9.qcow2"),
        Path::new("bad\0name.qcow2").to_path_buf(),
        Path::new("bad\nname.qcow2").to_path_buf(),
    ];
    for p in &bad_paths {
        assert!(
            validate_path_within_root(root.path(), p).is_err(),
            "Expected path jail to reject: {}",
            p.display()
        );
    }

    // Safe identifier validation blocks shell metachars, spaces, reserved names, traversal
    for bad_id in [
        "",
        "snap; rm -rf /",
        "snap && calc",
        "../evil",
        ".hidden",
        "CON",
        "nul",
        "a b",
        "snap\nquit",
    ] {
        assert!(
            validate_safe_identifier(bad_id, 64).is_err(),
            "Expected identifier validator to reject '{bad_id}'"
        );
    }

    // ISO validator rejects non-ISO executables
    let exe = root.path().join("payload.exe");
    std::fs::write(&exe, b"MZ").unwrap();
    assert!(validate_iso_path(&exe).is_err());

    // Shared folder validator must reject root drives, OS system dirs, and IronBox internal dir
    #[cfg(windows)]
    {
        assert!(validate_shared_folder_path(Path::new(r"C:\")).is_err());
        assert!(validate_shared_folder_path(Path::new(r"C:\Windows")).is_err());
        assert!(validate_shared_folder_path(Path::new(r"C:\Windows\System32")).is_err());
        assert!(validate_shared_folder_path(Path::new(r"C:\Program Files")).is_err());
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let ironbox_dir = Path::new(&local_app_data).join("IronBox");
            if ironbox_dir.is_dir() {
                assert!(
                    validate_shared_folder_path(&ironbox_dir).is_err(),
                    "IronBox internal metadata directory must never be shareable to a guest"
                );
            }
        }
    }

    // Safe user subdirectory IS allowed
    let safe_share = root.path().join("user-exchange");
    std::fs::create_dir_all(&safe_share).unwrap();
    assert!(validate_shared_folder_path(&safe_share).is_ok());

    // Safe deletion boundary
    let vm_dir = root.path().join("vm-01");
    std::fs::create_dir_all(&vm_dir).unwrap();
    assert!(delete_vm_directory_safely(root.path(), &vm_dir, false).is_err());
    assert!(delete_vm_directory_safely(root.path(), root.path(), true).is_err());
    assert!(delete_vm_directory_safely(root.path(), &vm_dir.join("nested"), true).is_err());
}

// ---------------------------------------------------------------------------
// 2. QEMU Argument Injection, Network Guard & Credential Redaction
// ---------------------------------------------------------------------------

#[test]
fn sec_qemu_argv_injection_and_secret_redaction() {
    let dir = tempdir().unwrap();
    let fake_qemu = dir.path().join("qemu-system-x86_64.exe");
    std::fs::write(&fake_qemu, b"bin").unwrap();

    // Comma escaping neutralizes QEMU key=value option injection
    let escaped = escape_qemu_opt_value("vm,id=evil,file=C:\\secret").unwrap();
    assert_eq!(escaped, "vm,,id=evil,,file=C:\\secret");
    assert!(escape_qemu_opt_value("bad\ninjection").is_err());
    assert!(escape_qemu_opt_value("bad\0injection").is_err());

    // SafeCommandSpec rejects control chars / newlines
    let mut spec = SafeCommandSpec::new(&fake_qemu).unwrap();
    assert!(spec.arg("-name\n-evil").is_err());
    assert!(spec.arg("arg\0with-nul").is_err());

    // Build VM with comma-laden name -> verify escaped in argv & zero VNC password in argv
    let mut vm = build_vm_from_profile(
        CreateVmRequest {
            name: "Lab,id=pwn,file=evil".into(),
            description: None,
            os_profile: OsGuestProfileId::KaliLinux,
            vcpus: Some(2),
            ram_mb: Some(2048),
            disk_size_gb: Some(20),
            firmware: Some(FirmwareMode::Bios),
            enable_tpm: Some(false),
            iso_path: None,
            network_mode: None,
            network_id: None,
            acceleration: None,
        },
        dir.path(),
    );

    let discovery = QemuDiscovery {
        qemu_system_x86_64: Some(fake_qemu),
        qemu_img: None,
        swtpm: None,
        remote_viewer: None,
        qemu_version: Some("QEMU 11.2.0".into()),
        supported_accelerators: vec!["whpx".into()],
        qemu_vdagent_supported: true,
        spice_supported: false,
        virgl_3d_supported: false,
        firmware: FirmwarePaths::default(),
    };

    let plan = build_qemu_command(
        &vm,
        &discovery,
        dir.path(),
        BackendKind::QemuWhpx,
        14900,
        Some(5915),
        None,
        &ResolvedNicEndpoints::default(),
        None,
    )
    .unwrap();

    let name_arg = plan
        .command
        .args()
        .iter()
        .find(|a| a.starts_with("guest="))
        .unwrap();
    assert!(name_arg.starts_with("guest=Lab,,id=pwn,,file=evil,process=ironbox-"));

    // Verify VNC uses QMP-injected password (`password=on`) and NEVER puts plaintext secrets on argv
    assert!(plan
        .command
        .args()
        .iter()
        .any(|a| a == "127.0.0.1:15,password=on"));
    assert!(!plan.command.args().iter().any(|a| a.contains("0.0.0.0")));

    // SecretString redaction
    let secret = SecretString::random_vnc_password().unwrap();
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");

    // Bridged TAP comma injection is safely doubled
    vm.nics[0].mode = NetworkMode::Bridged;
    vm.nics[0].bridge_interface = Some("IronBoxTap0,script=/tmp/pwn.sh".into());
    let nic_args = build_qemu_nic_args(&vm.nics, &ResolvedNicEndpoints::default()).unwrap();
    assert!(nic_args
        .iter()
        .any(|a| a.contains("ifname=IronBoxTap0,,script=/tmp/pwn.sh")));

    // USB VID/PID injection blocked
    assert!(validate_usb_hex_id("0bda,id=pwn").is_err());
    assert!(validate_usb_hex_id("zzzz").is_err());
    assert!(validate_usb_hex_id("0x0bda;calc").is_err());
    assert_eq!(validate_usb_hex_id("0x0BDA").unwrap(), "0bda");

    // Non-loopback & privileged port forwarding blocked
    assert!(validate_port_forward("tcp", IpAddr::V4(Ipv4Addr::UNSPECIFIED), 2222, 22).is_err());
    assert!(
        validate_port_forward("tcp", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 2222, 22).is_err()
    );
    assert!(validate_port_forward("tcp", IpAddr::V4(Ipv4Addr::LOCALHOST), 80, 80).is_err());
    assert!(validate_port_forward("tcp", IpAddr::V4(Ipv4Addr::LOCALHOST), 445, 445).is_err());
    assert!(validate_port_forward("icmp", IpAddr::V4(Ipv4Addr::LOCALHOST), 2222, 22).is_err());

    // Duplicate port forwards & bad USB/MAC rules caught by full VM validation
    vm.nics[0].mode = NetworkMode::Nat;
    vm.nics[0].bridge_interface = None;
    vm.nics[0].port_forwards = vec![
        PortForwardRule {
            id: "pf1".into(),
            label: "SSH1".into(),
            protocol: "tcp".into(),
            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_port: 2222,
            guest_port: 22,
        },
        PortForwardRule {
            id: "pf2".into(),
            label: "SSH2".into(),
            protocol: "tcp".into(),
            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_port: 2222,
            guest_port: 2222,
        },
    ];
    vm.usb_devices.push(UsbPassthroughRule {
        id: "u1".into(),
        vendor_id: "bad!".into(),
        product_id: "1234".into(),
        label: "Evil USB".into(),
    });
    let report = validate_vm_config(&vm, dir.path(), Some(8), Some(16384)).unwrap();
    assert!(!report.valid);
    assert!(report
        .errors
        .iter()
        .any(|e| e.contains("Duplicate host port forward")));
    assert!(report
        .errors
        .iter()
        .any(|e| e.contains("vendor ID invalid")));

    // Broadcast / multicast / zero MACs rejected
    assert!(validate_mac_address("ff:ff:ff:ff:ff:ff").is_err());
    assert!(validate_mac_address("00:00:00:00:00:00").is_err());
    assert!(validate_mac_address("01:00:5e:00:00:01").is_err());
}

// ---------------------------------------------------------------------------
// 3. Display WebSocket Proxy Token Auth & Query Smuggling Defense
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sec_display_ws_proxy_blocks_unauthenticated_and_forged_tokens() {
    let mock_vnc = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let vnc_port = mock_vnc.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = mock_vnc.accept().await {
            let _ = s.write_all(b"RFB 003.008\n").await;
        }
    });

    let mgr = DisplayProxyManager::new();
    let ticket = mgr
        .start_proxy("vm-sec-ws", vnc_port, SecretString::new("s3cr3t99"))
        .await
        .unwrap();
    let real_token = ticket.ws_url.split("token=").nth(1).unwrap().to_string();
    assert_eq!(real_token.len(), 64);

    let attack_urls = [
        format!("ws://127.0.0.1:{}/rfb", ticket.proxy_port),
        format!("ws://127.0.0.1:{}/rfb?token=", ticket.proxy_port),
        format!("ws://127.0.0.1:{}/rfb?token=deadbeef", ticket.proxy_port),
        format!(
            "ws://127.0.0.1:{}/rfb?token={}",
            ticket.proxy_port,
            &real_token[..63]
        ),
        format!(
            "ws://127.0.0.1:{}/rfb?token={}0",
            ticket.proxy_port, real_token
        ),
        format!(
            "ws://127.0.0.1:{}/rfb?token=wrong&token={}",
            ticket.proxy_port, real_token
        ),
    ];

    for url in &attack_urls {
        assert!(
            tokio_tungstenite::connect_async(url).await.is_err(),
            "WS proxy MUST reject unauthorized URL: {url}"
        );
    }

    // Valid token succeeds
    assert!(tokio_tungstenite::connect_async(&ticket.ws_url)
        .await
        .is_ok());

    mgr.stop_proxy("vm-sec-ws").await;
}

// ---------------------------------------------------------------------------
// 4. WebDAV Shared Folder Adversarial HTTP Penetration Suite
// ---------------------------------------------------------------------------

async fn raw_http(port: u16, payload: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = s.write_all(payload).await;
    let _ = s.shutdown().await;
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp)).await;
    String::from_utf8_lossy(&resp).into_owned()
}

fn basic_auth(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Authorization: Basic {encoded}")
}

#[tokio::test]
async fn sec_webdav_enforces_session_auth_cross_vm_isolation_and_browser_origin_guards() {
    let outer = tempdir().unwrap();
    let vm_a_dir = outer.path().join("vm-a");
    let vm_b_dir = outer.path().join("vm-b");
    std::fs::create_dir_all(&vm_a_dir).unwrap();
    std::fs::create_dir_all(&vm_b_dir).unwrap();
    std::fs::write(vm_a_dir.join("classified.txt"), b"VM_A_SECRET_DATA").unwrap();
    std::fs::write(vm_a_dir.join("evil.html"), b"<script>alert(1)</script>").unwrap();
    std::fs::write(vm_a_dir.join("evil.svg"), b"<svg onload=alert(1)/>").unwrap();

    let mgr = SharedFolderServerManager::new();
    let ticket_a = mgr
        .start_for_vm(
            "vm-a",
            vec![SharedFolderConfig {
                id: "s-a".into(),
                name: "vault".into(),
                host_path: vm_a_dir.clone(),
                read_only: false,
                auto_mount: true,
            }],
        )
        .await
        .unwrap();
    let ticket_b = mgr
        .start_for_vm(
            "vm-b",
            vec![SharedFolderConfig {
                id: "s-b".into(),
                name: "scratch".into(),
                host_path: vm_b_dir.clone(),
                read_only: false,
                auto_mount: true,
            }],
        )
        .await
        .unwrap();

    assert_ne!(
        ticket_a.password, ticket_b.password,
        "Each VM must receive a unique CSPRNG session password"
    );
    assert_eq!(ticket_a.password.len(), 32);

    let port_a = ticket_a.port;
    let host_a = format!("Host: 127.0.0.1:{port_a}");
    let valid_auth_a = basic_auth(&ticket_a.username, &ticket_a.password);
    let valid_auth_b = basic_auth(&ticket_b.username, &ticket_b.password);

    // 1. Unauthenticated access MUST fail with 401 across EVERY HTTP method (zero info leak)
    for req in [
        format!("GET / HTTP/1.1\r\n{host_a}\r\n\r\n"),
        format!("GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\n\r\n"),
        format!("HEAD /vault/classified.txt HTTP/1.1\r\n{host_a}\r\n\r\n"),
        format!("OPTIONS / HTTP/1.1\r\n{host_a}\r\n\r\n"),
        format!("PROPFIND / HTTP/1.1\r\n{host_a}\r\nDepth: 1\r\n\r\n"),
        format!("PUT /vault/pwn.txt HTTP/1.1\r\n{host_a}\r\nContent-Length: 3\r\n\r\npwn"),
        format!("POST /vault/pwn.txt HTTP/1.1\r\n{host_a}\r\nContent-Length: 3\r\n\r\npwn"),
        format!("MKCOL /vault/dir HTTP/1.1\r\n{host_a}\r\n\r\n"),
        format!("DELETE /vault/classified.txt HTTP/1.1\r\n{host_a}\r\n\r\n"),
    ] {
        let resp = raw_http(port_a, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "Expected 401 for unauthenticated '{req}', got '{resp}'"
        );
        assert!(resp.contains("WWW-Authenticate: Basic"));
        assert!(!resp.contains("VM_A_SECRET_DATA"));
        assert!(!resp.contains("vault"));
    }
    assert!(vm_a_dir.join("classified.txt").exists());
    assert!(!vm_a_dir.join("pwn.txt").exists());

    // 2. Wrong user, wrong pass, malformed Basic, wrong Bearer, query-string secret, AND VM B's token -> ALL 401
    let bad_auth_requests = [
        format!(
            "GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\n{}\r\n\r\n",
            basic_auth("admin", &ticket_a.password)
        ),
        format!(
            "GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\n{}\r\n\r\n",
            basic_auth(&ticket_a.username, "wrongpassword")
        ),
        format!(
            "GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\nAuthorization: Basic !!!notbase64!!!\r\n\r\n"
        ),
        format!(
            "GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\nAuthorization: Bearer wrongtoken\r\n\r\n"
        ),
        format!(
            "GET /vault/classified.txt?token={} HTTP/1.1\r\n{host_a}\r\n\r\n",
            ticket_a.password
        ),
        // Cross-VM isolation: VM B's legitimate credentials MUST NOT unlock VM A's share server!
        format!(
            "GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\n{valid_auth_b}\r\n\r\n"
        ),
        format!(
            "GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\nAuthorization: Bearer {}\r\n\r\n",
            ticket_b.password
        ),
    ];
    for req in &bad_auth_requests {
        let resp = raw_http(port_a, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 401"),
            "Expected 401 for bad/cross-VM auth, got '{resp}'"
        );
        assert!(!resp.contains("VM_A_SECRET_DATA"));
    }

    // 3. DNS Rebinding & Missing/Duplicate Host headers -> 403/400 EVEN WITH valid auth
    for req in [
        format!("GET /vault/classified.txt HTTP/1.1\r\n{valid_auth_a}\r\n\r\n"),
        format!("GET /vault/classified.txt HTTP/1.1\r\nHost: evil.rebind.attacker:{port_a}\r\n{valid_auth_a}\r\n\r\n"),
        format!("GET /vault/classified.txt HTTP/1.1\r\nHost: 192.168.1.50:{port_a}\r\n{valid_auth_a}\r\n\r\n"),
        format!("GET /vault/classified.txt HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n{valid_auth_a}\r\n\r\n"),
    ] {
        let resp = raw_http(port_a, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Expected 403 for bad Host header, got '{resp}'"
        );
        assert!(!resp.contains("VM_A_SECRET_DATA"));
    }

    // 4. Browser Cross-Origin CSRF & Fetch Metadata attacks -> 403 EVEN WITH valid auth
    for req in [
        format!("GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\nOrigin: https://evil.com\r\n{valid_auth_a}\r\n\r\n"),
        format!("PUT /vault/csrf.txt HTTP/1.1\r\n{host_a}\r\nOrigin: https://evil.com\r\n{valid_auth_a}\r\nContent-Length: 4\r\n\r\ncsrf"),
        format!("GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\nOrigin: null\r\n{valid_auth_a}\r\n\r\n"),
        format!("GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\nOrigin: http://127.0.0.1:9999\r\n{valid_auth_a}\r\n\r\n"),
        format!("GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\nSec-Fetch-Site: cross-site\r\n{valid_auth_a}\r\n\r\n"),
        format!("GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\nSec-Fetch-Site: same-site\r\n{valid_auth_a}\r\n\r\n"),
    ] {
        let resp = raw_http(port_a, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Expected 403 for cross-origin/cross-site request, got '{resp}'"
        );
        assert!(!resp.contains("VM_A_SECRET_DATA"));
        assert!(!resp.to_ascii_lowercase().contains("access-control-allow-origin"));
    }
    assert!(!vm_a_dir.join("csrf.txt").exists());

    // 5. Same-origin authenticated browser request succeeds AND enforces strict response security headers
    let ok_same_origin = raw_http(
        port_a,
        format!(
            "GET /vault/classified.txt HTTP/1.1\r\n{host_a}\r\nOrigin: http://127.0.0.1:{port_a}\r\nSec-Fetch-Site: same-origin\r\n{valid_auth_a}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(ok_same_origin.starts_with("HTTP/1.1 200"));
    assert!(ok_same_origin.contains("X-Content-Type-Options: nosniff"));
    assert!(ok_same_origin.contains("Cross-Origin-Resource-Policy: same-origin"));
    assert!(ok_same_origin.contains("X-Frame-Options: DENY"));
    assert!(ok_same_origin.contains("Content-Security-Policy: default-src 'none'; sandbox"));
    assert!(ok_same_origin.ends_with("VM_A_SECRET_DATA"));

    // 6. Stored-XSS defense on uploaded .html and .svg files: forced download + sandboxed CSP + octet-stream
    for active_file in ["evil.html", "evil.svg"] {
        let resp = raw_http(
            port_a,
            format!("GET /vault/{active_file} HTTP/1.1\r\n{host_a}\r\n{valid_auth_a}\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(resp.contains("Content-Type: application/octet-stream"));
        assert!(resp.contains("Content-Disposition: attachment"));
        assert!(resp.contains("Content-Security-Policy: default-src 'none'; sandbox"));
    }

    mgr.stop_for_vm("vm-a").await;
    mgr.stop_for_vm("vm-b").await;
}

#[tokio::test]
async fn sec_webdav_share_server_resists_traversal_smuggling_dos_and_readonly_bypass() {
    let outer = tempdir().unwrap();
    let rw_dir = outer.path().join("rw");
    let ro_dir = outer.path().join("ro");
    std::fs::create_dir_all(&rw_dir).unwrap();
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::write(outer.path().join("host-secret.txt"), b"TOP_SECRET").unwrap();
    std::fs::write(ro_dir.join("readme.txt"), b"public-ro").unwrap();

    let mgr = SharedFolderServerManager::new();
    let ticket = mgr
        .start_for_vm(
            "vm-sec-dav",
            vec![
                SharedFolderConfig {
                    id: "rw".into(),
                    name: "rw".into(),
                    host_path: rw_dir.clone(),
                    read_only: false,
                    auto_mount: true,
                },
                SharedFolderConfig {
                    id: "ro".into(),
                    name: "ro".into(),
                    host_path: ro_dir.clone(),
                    read_only: true,
                    auto_mount: true,
                },
            ],
        )
        .await
        .unwrap();
    let port = ticket.port;
    let host = format!("Host: 127.0.0.1:{port}");
    let auth = basic_auth(&ticket.username, &ticket.password);

    // 4a. Traversal, encoded traversal, backslash, ADS, NUL byte -> ALL 403 Forbidden (even when authenticated!)
    for req in [
        format!("GET /rw/../host-secret.txt HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n"),
        format!("GET /rw/%2e%2e/host-secret.txt HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n"),
        format!("GET /rw/..%5chost-secret.txt HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n"),
        format!(
            "PUT /rw/file.txt%3Ahidden HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 1\r\n\r\na"
        ),
        format!("GET /rw/file%00.txt HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n"),
        format!("DELETE /rw/ HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n"),
    ] {
        let resp = raw_http(port, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Expected 403 for '{req}', got '{resp}'"
        );
        assert!(!resp.contains("TOP_SECRET"));
    }
    assert!(rw_dir.exists());

    // 4b. Read-only share rejects every mutating HTTP verb (even when authenticated!)
    for req in [
        format!("PUT /ro/pwn.txt HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 3\r\n\r\npwn"),
        format!("POST /ro/pwn.txt HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 3\r\n\r\npwn"),
        format!("MKCOL /ro/newdir HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n"),
        format!("DELETE /ro/readme.txt HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n"),
    ] {
        let resp = raw_http(port, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Expected 403 on read-only share for '{req}', got '{resp}'"
        );
    }
    assert!(ro_dir.join("readme.txt").exists());
    assert!(!ro_dir.join("pwn.txt").exists());

    // 4c. Directory overwrite -> 409 Conflict
    let dir_put = raw_http(
        port,
        format!("PUT /rw/ HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 3\r\n\r\nabc").as_bytes(),
    )
    .await;
    assert!(dir_put.starts_with("HTTP/1.1 409"));

    // 4d. Oversized header (>64 KiB) -> 431
    let mut big_hdr = b"GET /ro/readme.txt HTTP/1.1\r\nX-Pad: ".to_vec();
    big_hdr.extend(vec![b'A'; 70 * 1024]);
    big_hdr.extend_from_slice(b"\r\n\r\n");
    let big_resp = raw_http(port, &big_hdr).await;
    assert!(big_resp.starts_with("HTTP/1.1 431"));

    // 4e. Oversized Content-Length (>256 MiB) -> 413 without allocating 256 MiB
    let huge_cl = raw_http(
        port,
        format!(
            "PUT /rw/huge.bin HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 999999999\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(huge_cl.starts_with("HTTP/1.1 413"));

    // 4f. Invalid & conflicting Content-Length (request smuggling) -> 400
    let bad_cl = raw_http(
        port,
        format!("PUT /rw/a.txt HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: notanumber\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(bad_cl.starts_with("HTTP/1.1 400"));

    let dup_cl = raw_http(
        port,
        format!(
            "PUT /rw/a.txt HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
        )
        .as_bytes(),
    )
    .await;
    assert!(dup_cl.starts_with("HTTP/1.1 400"));

    // 4g. Truncated body on premature EOF -> 400 and file NOT written
    let trunc = raw_http(
        port,
        format!(
            "PUT /rw/partial.txt HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 100\r\n\r\nhello"
        )
        .as_bytes(),
    )
    .await;
    assert!(trunc.starts_with("HTTP/1.1 400"));
    assert!(!rw_dir.join("partial.txt").exists());

    // 4h. Connection flood (70 idle sockets) -> server sheds load cleanly & recovers
    let mut conns = Vec::new();
    for _ in 0..70 {
        if let Ok(c) = TcpStream::connect(("127.0.0.1", port)).await {
            conns.push(c);
        }
    }
    drop(conns);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let ok_after = raw_http(
        port,
        format!("GET /ro/readme.txt HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(ok_after.ends_with("public-ro"));

    mgr.stop_for_vm("vm-sec-dav").await;
}

// ---------------------------------------------------------------------------
// 5. Hostile Untrusted Guest QGA OOM & Malformed JSON Resilience
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sec_hostile_guest_qga_oom_and_timeout_resilience() {
    // Hostile guest streams 2 MiB with no newline (OOM DoS attempt)
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req = [0u8; 256];
                let _ = s.read(&mut req).await;
                let bomb = vec![b'X'; 2 * 1024 * 1024];
                let _ = s.write_all(&bomb).await;
            }
        }
    });

    // Telemetry poll returns disconnected cleanly
    let snap = query_guest_agent(port).await;
    assert!(!snap.connected);

    // Direct push fails cleanly with safety limit error
    let err = push_file_via_guest_agent(port, "/tmp/test.txt", b"hi")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("safety limit"),
        "Unexpected QGA error: {err}"
    );

    // NUL byte in guest path rejected before touching network
    let nul_err = push_file_via_guest_agent(port, "/tmp/ok\0evil", b"hi")
        .await
        .unwrap_err();
    assert!(nul_err
        .to_string()
        .contains("Invalid guest destination path"));
}

// ---------------------------------------------------------------------------
// 6. Hostile QMP Event Flood & Oversized Line Protection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sec_hostile_qmp_event_flood_and_oversized_line_protection() {
    // 6a. Event flood DoS (>64 async events with no reply)
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let _ = w
            .write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n")
            .await;
        let mut line = String::new();
        let _ = reader.read_line(&mut line).await; // qmp_capabilities
        let _ = w.write_all(b"{\"return\":{}}\n").await;
        line.clear();
        let _ = reader.read_line(&mut line).await; // query-status
        for _ in 0..80 {
            if w.write_all(b"{\"event\":\"FLOOD\"}\n").await.is_err() {
                break;
            }
        }
    });

    let client = QmpClient::connect_loopback(port, Duration::from_secs(2))
        .await
        .unwrap();
    let err = client.query_status().await.unwrap_err();
    assert!(err.to_string().contains("event skip limit"));

    // 6b. 5 MiB unterminated greeting line rejected immediately
    let listener2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener2.accept().await {
            let chunk = vec![b'Z'; 512 * 1024];
            for _ in 0..12 {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        }
    });
    let err2 = QmpClient::connect_loopback(port2, Duration::from_secs(2))
        .await
        .err()
        .unwrap();
    assert!(err2.to_string().contains("4 MiB safety limit"));
}

// ---------------------------------------------------------------------------
// 7. Isolated L2 Switch 4 GiB Length-Prefix Attack, MAC Flood & DHCP Fuzzer
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sec_isolated_switch_resists_4gb_frame_attack_mac_flood_and_dhcp_fuzz() {
    let mgr = IsolatedSwitchManager::new();
    let port = mgr
        .ensure_switch_configured("sec-lab-net", "10.99.0.0/24", true)
        .await
        .unwrap();

    // Attacker sends 0xFFFF_FFFF (4 GiB) length prefix -> switch must reject & drop attacker immediately
    {
        let mut attacker = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        attacker.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        attacker.flush().await.unwrap();
    }

    // Second attacker sends 4,500 frames with unique source MACs (MAC table flood)
    {
        let mut flooder = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut frame = vec![0u8; 60];
        frame[0..6].copy_from_slice(&[0xff; 6]);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        let len_hdr = (frame.len() as u32).to_be_bytes();
        for i in 0u32..4500 {
            // Unicast locally administered MAC (LSB of byte 0 == 0)
            frame[6] = 0x02;
            frame[7] = ((i >> 16) & 0xff) as u8;
            frame[8] = ((i >> 8) & 0xff) as u8;
            frame[9] = (i & 0xff) as u8;
            if flooder.write_all(&len_hdr).await.is_err() {
                break;
            }
            if flooder.write_all(&frame).await.is_err() {
                break;
            }
        }
        let _ = flooder.flush().await;
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let metrics = mgr.metrics_all().await;
    let sw = metrics
        .iter()
        .find(|m| m.network_id == "sec-lab-net")
        .unwrap();
    assert!(
        sw.learned_macs <= 4096,
        "MAC table exceeded 4096 safety cap: {}",
        sw.learned_macs
    );
    assert!(
        sw.frames_dropped >= 1,
        "Oversized frame should be counted as dropped"
    );

    // Fuzz embedded DHCPv4 / ARP responder with hostile truncated & out-of-bounds payloads (zero panics)
    let mut dhcp = EmbeddedLabDhcpServer::from_cidr("10.99.0.0/24");
    let fuzz_inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0u8; 13],
        vec![0xff; 14],
        vec![0xff; 42],
        // Valid-looking ARP header but truncated
        [
            &[0xff; 6][..],
            &[0x02, 0, 0, 0, 0, 1],
            &[0x08, 0x06],
            &[0; 10],
        ]
        .concat(),
        // Valid-looking IPv4/UDP DHCP frame with truncated options + option length 255 overflow
        {
            let mut f = vec![0u8; 14 + 20 + 8 + 240];
            f[0..6].copy_from_slice(&[0xff; 6]);
            f[6..12].copy_from_slice(&[0x52, 0x54, 0, 0, 0, 1]);
            f[12..14].copy_from_slice(&[0x08, 0x00]);
            f[14] = 0x45; // IPv4 IHL=5
            f[23] = 17; // UDP
            f[34..36].copy_from_slice(&68u16.to_be_bytes());
            f[36..38].copy_from_slice(&67u16.to_be_bytes());
            f[42] = 1; // BOOTREQUEST
            f[42 + 236..42 + 240].copy_from_slice(&[99, 130, 83, 99]); // DHCP magic
            f.extend_from_slice(&[53, 255, 1]); // option len 255 exceeds remaining buffer!
            f
        },
        // IPv4 IHL=0 (malformed header length)
        {
            let mut f = vec![0u8; 64];
            f[12..14].copy_from_slice(&[0x08, 0x00]);
            f[14] = 0x40;
            f
        },
    ];
    for payload in &fuzz_inputs {
        let _ = dhcp.handle_ethernet_frame(payload);
    }

    mgr.shutdown_switch("sec-lab-net").await;
}

// ---------------------------------------------------------------------------
// 8. Malicious .ova / .ovf / .vbox Archive & XXE Attacks
// ---------------------------------------------------------------------------

fn make_raw_ustar_hdr(name: &str, size_bytes: [u8; 12], typeflag: u8) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    hdr[100..107].copy_from_slice(b"0000644");
    hdr[124..136].copy_from_slice(&size_bytes);
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let chk: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    hdr[148..156].copy_from_slice(format!("{chk:06o}\0 ").as_bytes());
    hdr
}

#[test]
fn sec_malicious_ova_ovf_and_vbox_appliances_blocked() {
    let dir = tempdir().unwrap();

    // 8a. GNU base-256 size overflow inside .ova TAR header
    let b256_ova = dir.path().join("base256-overflow.ova");
    {
        let mut f = File::create(&b256_ova).unwrap();
        let hdr = make_raw_ustar_hdr(
            "evil.ovf",
            [
                0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
            b'0',
        );
        f.write_all(&hdr).unwrap();
        f.write_all(&[0u8; 1024]).unwrap();
    }
    assert!(inspect_ova_or_ovf(&b256_ova).is_err());

    // 8b. Truncated .ova claiming 100 MiB member inside 1.5 KiB file
    let trunc_ova = dir.path().join("truncated.ova");
    {
        let mut f = File::create(&trunc_ova).unwrap();
        let mut sz = [0u8; 12];
        sz[..11].copy_from_slice(format!("{:011o}", 100 * 1024 * 1024u64).as_bytes());
        let hdr = make_raw_ustar_hdr("big.vmdk", sz, b'0');
        f.write_all(&hdr).unwrap();
        f.write_all(&[0u8; 1024]).unwrap();
    }
    assert!(inspect_ova_or_ovf(&trunc_ova).is_err());

    // 8c. Traversal member path inside .ova
    let trav_ova = dir.path().join("traversal.ova");
    {
        let mut f = File::create(&trav_ova).unwrap();
        let mut sz = [0u8; 12];
        sz[..11].copy_from_slice(b"00000000000");
        let hdr = make_raw_ustar_hdr("../escape.ovf", sz, b'0');
        f.write_all(&hdr).unwrap();
        f.write_all(&[0u8; 1024]).unwrap();
    }
    assert!(inspect_ova_or_ovf(&trav_ova).is_err());

    // 8d. Symlink member (`typeflag = b'2'`) inside .ova is ignored (not indexed as an OVF)
    let sym_ova = dir.path().join("symlink.ova");
    {
        let mut f = File::create(&sym_ova).unwrap();
        let mut sz = [0u8; 12];
        sz[..11].copy_from_slice(b"00000000000");
        let hdr = make_raw_ustar_hdr("secret.ovf", sz, b'2');
        f.write_all(&hdr).unwrap();
        f.write_all(&[0u8; 1024]).unwrap();
    }
    assert!(inspect_ova_or_ovf(&sym_ova).is_err());

    // 8e. .ovf XML referencing absolute Windows path disk -> rejected
    let abs_ovf = dir.path().join("abs.ovf");
    std::fs::write(
        &abs_ovf,
        r#"<Envelope><References><File ovf:href="C:\Windows\evil.vmdk"/></References><VirtualSystem><Name>X</Name></VirtualSystem></Envelope>"#,
    )
    .unwrap();
    assert!(inspect_ova_or_ovf(&abs_ovf).is_err());

    // 8f. Oversized .vbox (>4 MiB) -> rejected
    let big_vbox = dir.path().join("bomb.vbox");
    std::fs::write(&big_vbox, vec![b' '; 5 * 1024 * 1024]).unwrap();
    assert!(parse_vbox_file(&big_vbox).is_err());

    // 8g. XXE inside .vbox -> NEVER expands external entities
    let xxe_vbox = dir.path().join("xxe.vbox");
    std::fs::write(
        &xxe_vbox,
        r#"<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini"> ]>
<VirtualBox><Machine name="&xxe;" OSType="Ubuntu_64"><Hardware><Memory RAMSize="2048"/><CPU count="2"/></Hardware></Machine></VirtualBox>"#,
    )
    .unwrap();
    let parsed = parse_vbox_file(&xxe_vbox).unwrap();
    assert_eq!(parsed.name, "&xxe;");
    assert!(!parsed.name.contains("[fonts]"));
}

// ---------------------------------------------------------------------------
// 9. Concurrent Audit Log Thread-Safety & Tamper Detection
// ---------------------------------------------------------------------------

#[test]
fn sec_audit_chain_tamper_detection_and_multithreaded_integrity() {
    let dir = tempdir().unwrap();
    let log_path = dir.path().join("audit.jsonl");
    let logger = Arc::new(AuditLogger::open(&log_path).unwrap());

    let mut handles = Vec::new();
    for t in 0..8 {
        let l = Arc::clone(&logger);
        handles.push(std::thread::spawn(move || {
            for i in 0..10 {
                l.record(
                    AuditEventType::VmUpdated,
                    AuditOutcome::Success,
                    Some(format!("vm-{t}")),
                    format!("Thread {t} event {i}"),
                )
                .unwrap();
            }
        }));
    }
    let verifier = {
        let l = Arc::clone(&logger);
        std::thread::spawn(move || {
            for _ in 0..40 {
                assert!(
                    l.verify_chain().unwrap(),
                    "Concurrent verify_chain observed torn write!"
                );
                let _ = l.read_recent(20).unwrap();
            }
        })
    };

    for h in handles {
        h.join().unwrap();
    }
    verifier.join().unwrap();

    assert_eq!(logger.read_recent(200).unwrap().len(), 80);
    assert!(logger.verify_chain().unwrap());

    // Tamper test A: delete a middle line -> chain MUST break
    let original = std::fs::read_to_string(&log_path).unwrap();
    let mut lines: Vec<&str> = original.lines().collect();
    lines.remove(40);
    std::fs::write(&log_path, lines.join("\n") + "\n").unwrap();
    assert!(!logger.verify_chain().unwrap());

    // Tamper test B: swap two adjacent lines -> chain MUST break
    let mut swapped: Vec<&str> = original.lines().collect();
    swapped.swap(10, 11);
    std::fs::write(&log_path, swapped.join("\n") + "\n").unwrap();
    assert!(!logger.verify_chain().unwrap());
}

// ---------------------------------------------------------------------------
// 10. Tauri CSP & Least-Privilege Capability Verification
// ---------------------------------------------------------------------------

#[test]
fn sec_tauri_csp_and_capabilities_hardening_check() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();

    let tauri_conf_path = repo_root.join("apps/desktop/src-tauri/tauri.conf.json");
    let tauri_conf: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&tauri_conf_path).unwrap()).unwrap();
    let csp = tauri_conf["app"]["security"]["csp"].as_str().unwrap();

    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("unsafe-eval"));
    assert!(!csp.contains("https://*"));
    assert!(!csp.contains("http://*"));
    assert!(csp.contains("ws://127.0.0.1:*"));

    let caps_path = repo_root.join("apps/desktop/src-tauri/capabilities/default.json");
    let caps_str = std::fs::read_to_string(&caps_path).unwrap();
    assert!(!caps_str.contains("shell:allow-execute"));
    assert!(!caps_str.contains("fs:allow-write"));
    assert!(!caps_str.contains("http:default"));
}

// ---------------------------------------------------------------------------
// 11. Live Windows WHPX VM Socket-Binding & No-Secret-Leak Penetration Check
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[tokio::test]
async fn sec_live_whpx_vm_exposes_zero_non_loopback_ports_and_no_cli_secrets() {
    use vm_core::{AppPreferences, MetadataStore};
    use vm_storage::create_qcow2_disk;

    let dir = tempdir().unwrap();
    let prefs = AppPreferences {
        vm_storage_dir: dir.path().to_path_buf(),
        ..AppPreferences::default()
    };
    let diag = qemu_backend::collect_host_diagnostics(&prefs);
    if !diag.hardware_acceleration_ready
        || diag.qemu.qemu_system_x86_64.is_none()
        || diag.qemu.qemu_img.is_none()
    {
        return;
    }

    let qemu_img = diag.qemu.qemu_img.clone().unwrap();
    let mut vm = build_vm_from_profile(
        CreateVmRequest {
            name: "SecLiveAuditVM".into(),
            description: None,
            os_profile: OsGuestProfileId::Ubuntu,
            vcpus: Some(2),
            ram_mb: Some(1024),
            disk_size_gb: Some(2),
            firmware: Some(FirmwareMode::Bios),
            enable_tpm: Some(false),
            iso_path: None,
            network_mode: Some(NetworkMode::Isolated),
            network_id: Some("net-cyber-lab".into()),
            acceleration: Some(vm_core::AccelerationPolicy::HardwareRequired),
        },
        dir.path(),
    );
    vm.disks[0].path = create_qcow2_disk(&qemu_img, dir.path(), &vm.disks[0].path, 2)
        .await
        .unwrap();

    let switches = Arc::new(IsolatedSwitchManager::new());
    let proxies = Arc::new(DisplayProxyManager::new());
    let runtime = qemu_backend::VmRuntimeManager::new(Arc::clone(&switches), proxies);
    let store = MetadataStore::open_in_memory().unwrap();
    let nets = store.list_networks().unwrap();

    let status = runtime.start_vm(&vm, &prefs, &nets).await.unwrap();
    let ticket = runtime.display_ticket(&vm.id).await.unwrap();

    // Collect EVERY listening port created for this live VM
    let mut vm_ports: Vec<u16> = Vec::new();
    for p in [
        status.qmp_port,
        status.vnc_port,
        status.ws_proxy_port,
        status.qga_port,
        status.serial_port,
        status.share_port,
    ]
    .into_iter()
    .flatten()
    {
        vm_ports.push(p);
    }
    for sw in switches.metrics_all().await {
        vm_ports.push(sw.listen_port);
    }
    assert!(
        vm_ports.len() >= 5,
        "Expected QMP, VNC, WS proxy, QGA, Serial, Share, and Switch ports"
    );

    // Query live Windows kernel TCP table via Get-NetTCPConnection to verify ZERO non-loopback binds!
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let port_csv = vm_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let ps_cmd = format!(
        "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object {{ $_.LocalPort -in @({port_csv}) }} | Select-Object LocalAddress, LocalPort | ConvertTo-Json -Compress"
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    let listeners = match parsed.as_array() {
        Some(a) => a.clone(),
        None => vec![parsed],
    };
    assert!(
        !listeners.is_empty(),
        "Expected live OS listeners on VM ports"
    );
    for entry in &listeners {
        let addr = entry["LocalAddress"].as_str().unwrap_or("");
        assert!(
            addr == "127.0.0.1" || addr == "::1",
            "SECURITY VIOLATION: VM port {} bound to non-loopback address '{}'!",
            entry["LocalPort"],
            addr
        );
    }

    // Verify VNC session password, WS bearer token & WebDAV share password NEVER appear in logs!
    let ws_token = ticket.ws_url.split("token=").nth(1).unwrap();
    let share_ticket = runtime.share_ticket(&vm.id).await.unwrap();
    let logs = runtime.get_logs(&vm.id).await;
    for log in &logs {
        assert!(
            !log.message.contains(&ticket.vnc_password),
            "SECURITY VIOLATION: VNC password leaked into VM log!"
        );
        assert!(
            !log.message.contains(ws_token),
            "SECURITY VIOLATION: WS bearer token leaked into VM log!"
        );
        assert!(
            !log.message.contains(&share_ticket.password),
            "SECURITY VIOLATION: WebDAV share password leaked into VM log!"
        );
    }

    // Verify live VM's WebDAV share port rejects unauthenticated requests with 401
    let unauth_live = raw_http(
        share_ticket.port,
        format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            share_ticket.port
        )
        .as_bytes(),
    )
    .await;
    assert!(
        unauth_live.starts_with("HTTP/1.1 401"),
        "Live VM shared folder server MUST reject unauthenticated requests"
    );

    runtime.force_stop(&vm.id).await.unwrap();
    switches.shutdown_switch("net-cyber-lab").await;
}
