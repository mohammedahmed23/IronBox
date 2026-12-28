#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::time::Duration;

use futures_util::StreamExt;
use qemu_backend::{
    build_qemu_command, check_windows11_readiness, collect_host_diagnostics, resolve_accelerator,
    BackendError, FirmwarePaths, QemuDiscovery, QmpClient, SwtpmEndpoint,
};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use vm_core::profiles::{build_vm_from_profile, CreateVmRequest};
use vm_core::{
    all_guest_profiles, validate_vm_config, AccelerationPolicy, AppPreferences, BackendKind,
    FirmwareMode, MetadataStore, NetworkMode, OsGuestProfileId,
};
use vm_display::DisplayProxyManager;
use vm_network::{IsolatedSwitchManager, ResolvedNicEndpoints};
use vm_security::{AuditEventType, AuditLogger, AuditOutcome, SecretString};
use vm_storage::{delete_vm_directory_safely, validate_snapshot_constraints};

#[test]
fn all_prioritized_os_profiles_exist_and_validate() {
    let dir = tempdir().unwrap();
    let profiles = all_guest_profiles();
    let required = [
        OsGuestProfileId::KaliLinux,
        OsGuestProfileId::Ubuntu,
        OsGuestProfileId::Debian,
        OsGuestProfileId::Fedora,
        OsGuestProfileId::ArchLinux,
        OsGuestProfileId::ParrotOs,
        OsGuestProfileId::Windows10,
        OsGuestProfileId::Windows11,
        OsGuestProfileId::WindowsServer,
    ];
    for os in required {
        assert!(
            profiles.iter().any(|p| p.id == os),
            "Missing prioritized OS profile {os:?}"
        );
        let vm = build_vm_from_profile(
            CreateVmRequest {
                name: format!("Test-{os:?}"),
                description: Some("Automated profile validation".into()),
                os_profile: os,
                vcpus: None,
                ram_mb: None,
                disk_size_gb: None,
                firmware: None,
                enable_tpm: None,
                iso_path: None,
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );
        let report = validate_vm_config(&vm, dir.path(), Some(24), Some(32768)).unwrap();
        assert!(
            report.valid,
            "Profile {os:?} failed validation: {:?}",
            report.errors
        );
    }
}

#[test]
fn strict_no_silent_tcg_fallback_and_safe_deletion() {
    let dir = tempdir().unwrap();
    let prefs = AppPreferences {
        vm_storage_dir: dir.path().to_path_buf(),
        ..AppPreferences::default()
    };

    let mut diag = collect_host_diagnostics(&prefs);
    diag.hardware_acceleration_ready = false;
    diag.recommended_backend = None;

    // Default HardwareRequired MUST fail instead of silently dropping to TCG
    let err = resolve_accelerator(AccelerationPolicy::HardwareRequired, &diag).unwrap_err();
    assert!(matches!(err, BackendError::AccelerationUnavailable { .. }));

    // Safe VM data deletion refuses unconfirmed deletion
    let vm_dir = dir.path().join("vm-important");
    std::fs::create_dir_all(&vm_dir).unwrap();
    std::fs::write(vm_dir.join("system.qcow2"), b"user-vm-disk").unwrap();
    assert!(delete_vm_directory_safely(dir.path(), &vm_dir, false).is_err());
    assert!(vm_dir.join("system.qcow2").exists());
    delete_vm_directory_safely(dir.path(), &vm_dir, true).unwrap();
    assert!(!vm_dir.exists());
}

#[tokio::test]
async fn end_to_end_vm_metadata_qmp_display_proxy_isolated_switch_and_audit() {
    let dir = tempdir().unwrap();
    let store = MetadataStore::open(&dir.path().join("meta.sqlite")).unwrap();
    let audit = AuditLogger::open(dir.path().join("audit.jsonl")).unwrap();

    // Create two cybersecurity lab VMs on the same air-gapped Isolated network
    let kali = build_vm_from_profile(
        CreateVmRequest {
            name: "Kali Attacker".into(),
            description: Some("Red team console".into()),
            os_profile: OsGuestProfileId::KaliLinux,
            vcpus: Some(4),
            ram_mb: Some(4096),
            disk_size_gb: Some(40),
            firmware: Some(FirmwareMode::Uefi),
            enable_tpm: Some(false),
            iso_path: None,
            network_mode: Some(NetworkMode::Isolated),
            network_id: Some("net-cyber-lab".into()),
            acceleration: Some(AccelerationPolicy::HardwareRequired),
        },
        dir.path(),
    );
    store.insert_vm(&kali).unwrap();
    audit
        .record(
            AuditEventType::VmCreated,
            AuditOutcome::Success,
            Some(kali.id.clone()),
            "Created Kali Attacker VM",
        )
        .unwrap();

    // Verify default QCOW2 UEFI NVRAM unlocks offline snapshots everywhere and live snapshots on KVM
    let snap_caps = validate_snapshot_constraints(&kali);
    assert!(snap_caps.offline_snapshots_supported);
    assert_eq!(snap_caps.live_snapshots_supported, !cfg!(windows));
    assert!(!snap_caps.can_upgrade_nvram_to_qcow2);

    // Start real pure-Rust Isolated L2 Ethernet Switch WITH embedded DHCPv4/ARP server
    let switches = IsolatedSwitchManager::new();
    let switch_port = switches
        .ensure_switch_configured("net-cyber-lab", "10.66.0.0/24", true)
        .await
        .unwrap();
    let mut nic_endpoints = ResolvedNicEndpoints::default();
    nic_endpoints
        .isolated_switch_ports
        .insert("net-cyber-lab".into(), switch_port);

    // Verify generated WHPX QEMU command line uses our isolated switch, loopback QMP, and loopback VNC
    let fake_qemu = dir.path().join("qemu-system-x86_64.exe");
    let fake_code = dir.path().join("edk2-x86_64-code.fd");
    let fake_vars = dir.path().join("edk2-i386-vars.fd");
    std::fs::write(&fake_qemu, b"bin").unwrap();
    std::fs::write(&fake_code, b"code").unwrap();
    std::fs::write(&fake_vars, b"vars").unwrap();

    let discovery = QemuDiscovery {
        qemu_system_x86_64: Some(fake_qemu),
        qemu_img: None,
        swtpm: None,
        remote_viewer: None,
        qemu_version: Some("QEMU 9.2.0".into()),
        supported_accelerators: vec!["whpx".into(), "tcg".into()],
        qemu_vdagent_supported: true,
        spice_supported: false,
        virgl_3d_supported: false,
        firmware: FirmwarePaths {
            ovmf_code: Some(fake_code),
            ovmf_vars: Some(fake_vars),
            ovmf_code_secboot: None,
            ovmf_vars_secboot: None,
            searched_dirs: vec![],
        },
    };

    let plan = build_qemu_command(
        &kali,
        &discovery,
        dir.path(),
        BackendKind::QemuWhpx,
        14900,
        Some(5915),
        None,
        &nic_endpoints,
        None,
    )
    .unwrap();
    assert!(plan
        .command
        .args()
        .iter()
        .any(|a| a.contains(&format!("connect=127.0.0.1:{switch_port}"))));
    assert!(plan
        .command
        .args()
        .iter()
        .any(|a| a == "127.0.0.1:15,password=on"));

    // Simulate two VMs exchanging Ethernet frames across the isolated L2 switch
    let mut vm1 = TcpStream::connect(("127.0.0.1", switch_port))
        .await
        .unwrap();
    let mut vm2 = TcpStream::connect(("127.0.0.1", switch_port))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let frame = vec![
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // dst broadcast
        0x52, 0x54, 0x00, 0x11, 0x22, 0x33, // src Kali
        0x08, 0x06, 0x00, 0x01, // ARP payload
    ];
    vm1.write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .unwrap();
    vm1.write_all(&frame).await.unwrap();
    let mut len_buf = [0u8; 4];
    vm2.read_exact(&mut len_buf).await.unwrap();
    let mut rx = vec![0u8; u32::from_be_bytes(len_buf) as usize];
    vm2.read_exact(&mut rx).await.unwrap();
    assert_eq!(rx, frame);

    // Mock QEMU QMP + RFB server for full QMP & authenticated display proxy verification
    let qmp_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let qmp_port = qmp_listener.local_addr().unwrap().port();
    let seen_commands = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_clone = seen_commands.clone();

    tokio::spawn(async move {
        let (stream, _) = qmp_listener.accept().await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        w.write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":9,\"minor\":2,\"micro\":0}},\"capabilities\":[]}}\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            let val: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            let cmd = val["execute"].as_str().unwrap().to_string();
            seen_clone.lock().await.push(cmd.clone());
            if cmd == "query-status" {
                w.write_all(b"{\"return\":{\"running\":true,\"singlestep\":false,\"status\":\"running\"}}\r\n")
                    .await
                    .unwrap();
            } else {
                w.write_all(b"{\"return\":{}}\r\n").await.unwrap();
            }
            line.clear();
        }
    });

    let qmp = QmpClient::connect_loopback(qmp_port, Duration::from_secs(2))
        .await
        .unwrap();
    let vnc_pw = SecretString::random_vnc_password().unwrap();
    qmp.set_vnc_password(&vnc_pw).await.unwrap();
    assert!(qmp.query_status().await.unwrap().running);
    qmp.send_key_combo(&["ctrl", "alt", "delete"])
        .await
        .unwrap();
    qmp.change_cdrom_iso("cdrom0_dev", Path::new("kali.iso"))
        .await
        .unwrap();
    qmp.eject_cdrom("cdrom0_dev").await.unwrap();
    qmp.system_powerdown().await.unwrap();

    let cmds = seen_commands.lock().await.clone();
    assert!(cmds.contains(&"qmp_capabilities".to_string()));
    assert!(cmds.contains(&"set_password".to_string()));
    assert!(cmds.contains(&"send-key".to_string()));
    assert!(cmds.contains(&"blockdev-change-medium".to_string()));
    assert!(cmds.contains(&"system_powerdown".to_string()));

    // Authenticated WebSocket display proxy test
    let mock_vnc = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let vnc_port = mock_vnc.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = mock_vnc.accept().await {
            let _ = s.write_all(b"RFB 003.008\n").await;
        }
    });
    let display_mgr = DisplayProxyManager::new();
    let ticket = display_mgr
        .start_proxy(&kali.id, vnc_port, vnc_pw)
        .await
        .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(&ticket.ws_url)
        .await
        .unwrap();
    let first = ws.next().await.unwrap().unwrap();
    assert_eq!(first, Message::Binary(b"RFB 003.008\n".to_vec()));

    // Audit chain remains tamper-free
    assert!(audit.verify_chain().unwrap());
    display_mgr.stop_proxy(&kali.id).await;
    switches.shutdown_switch("net-cyber-lab").await;
}

#[tokio::test]
async fn isolated_lab_switch_serves_live_dhcpv4_leases_over_loopback() {
    let switches = IsolatedSwitchManager::new();
    let port = switches
        .ensure_switch_configured("lab-dhcp-test", "10.88.0.0/24", true)
        .await
        .unwrap();

    let mut guest = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Build a minimal valid Ethernet + IPv4 + UDP + DHCPDISCOVER frame from guest Kali MAC
    let guest_mac = [0x52, 0x54, 0x00, 0xde, 0xad, 0x01];
    let mut bootp = vec![0u8; 240];
    bootp[0] = 1;
    bootp[1] = 1;
    bootp[2] = 6;
    bootp[4..8].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    bootp[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    bootp[28..34].copy_from_slice(&guest_mac);
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
    bootp.extend_from_slice(&[53, 1, 1, 12, 4, b'k', b'a', b'l', b'i', 255]);

    let udp_len = (8 + bootp.len()) as u16;
    let mut udp = Vec::new();
    udp.extend_from_slice(&68u16.to_be_bytes());
    udp.extend_from_slice(&67u16.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(&bootp);

    let ip_len = (20 + udp.len()) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[16..20].copy_from_slice(&[255, 255, 255, 255]);

    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&guest_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&udp);

    guest
        .write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .unwrap();
    guest.write_all(&frame).await.unwrap();

    let mut len_buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), guest.read_exact(&mut len_buf))
        .await
        .unwrap()
        .unwrap();
    let mut reply = vec![0u8; u32::from_be_bytes(len_buf) as usize];
    guest.read_exact(&mut reply).await.unwrap();

    // Verify DHCPOFFER gives 10.88.0.100 (short-lived pending offer, not committed lease yet)
    let bootp_reply = &reply[14 + 20 + 8..];
    assert_eq!(&bootp_reply[16..20], &[10, 88, 0, 100]);
    assert_eq!(&bootp_reply[240..243], &[53, 1, 2]); // DHCPOFFER

    // Complete RFC 2131 DORA handshake with DHCPREQUEST (msg type 3) -> DHCPACK (msg type 5)
    let mut req_frame = frame.clone();
    // Option 53 value sits at offset 14 (eth) + 20 (ip) + 8 (udp) + 240 (bootp) + 2 = 284
    req_frame[14 + 20 + 8 + 240 + 2] = 3; // DHCPREQUEST
    guest
        .write_all(&(req_frame.len() as u32).to_be_bytes())
        .await
        .unwrap();
    guest.write_all(&req_frame).await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), guest.read_exact(&mut len_buf))
        .await
        .unwrap()
        .unwrap();
    let mut ack_reply = vec![0u8; u32::from_be_bytes(len_buf) as usize];
    guest.read_exact(&mut ack_reply).await.unwrap();
    let ack_bootp = &ack_reply[14 + 20 + 8..];
    assert_eq!(&ack_bootp[16..20], &[10, 88, 0, 100]);
    assert_eq!(&ack_bootp[240..243], &[53, 1, 5]); // DHCPACK

    let metrics = switches.metrics_all().await;
    let m = metrics
        .iter()
        .find(|m| m.network_id == "lab-dhcp-test")
        .unwrap();
    assert!(m.dhcp_enabled);
    assert_eq!(m.dhcp_leases.len(), 1);
    assert_eq!(m.dhcp_leases[0].ip_address, "10.88.0.100");
    assert_eq!(m.dhcp_leases[0].hostname.as_deref(), Some("kali"));
    switches.shutdown_switch("lab-dhcp-test").await;
}

#[test]
fn windows11_readiness_and_tcp_swtpm_and_qcow2_pflash_args() {
    let dir = tempdir().unwrap();
    let fake_qemu = dir.path().join("qemu-system-x86_64.exe");
    let fake_code = dir.path().join("OVMF_CODE.secboot.fd");
    let fake_vars = dir.path().join("OVMF_VARS.ms.fd");
    std::fs::write(&fake_qemu, b"bin").unwrap();
    std::fs::write(&fake_code, b"code").unwrap();
    std::fs::write(&fake_vars, b"vars").unwrap();

    let win11 = build_vm_from_profile(
        CreateVmRequest {
            name: "Win11 Enterprise".into(),
            description: None,
            os_profile: OsGuestProfileId::Windows11,
            vcpus: Some(4),
            ram_mb: Some(8192),
            disk_size_gb: Some(80),
            firmware: Some(FirmwareMode::UefiSecureBoot),
            enable_tpm: Some(true),
            iso_path: None,
            network_mode: None,
            network_id: None,
            acceleration: None,
        },
        dir.path(),
    );

    // Pre-create QCOW2 NVRAM file to verify QEMU emits format=qcow2,unit=1
    let nvram_qcow2 = win11.nvram_path.clone().unwrap();
    std::fs::create_dir_all(nvram_qcow2.parent().unwrap()).unwrap();
    std::fs::write(&nvram_qcow2, b"QFI\xfb").unwrap();

    let discovery = QemuDiscovery {
        qemu_system_x86_64: Some(fake_qemu),
        qemu_img: None,
        swtpm: Some(dir.path().join("swtpm.exe")),
        remote_viewer: None,
        qemu_version: Some("QEMU 9.2.0".into()),
        supported_accelerators: vec!["whpx".into(), "tcg".into()],
        qemu_vdagent_supported: true,
        spice_supported: false,
        virgl_3d_supported: false,
        firmware: FirmwarePaths {
            ovmf_code: Some(fake_code.clone()),
            ovmf_vars: Some(fake_vars.clone()),
            ovmf_code_secboot: Some(fake_code),
            ovmf_vars_secboot: Some(fake_vars),
            searched_dirs: vec![],
        },
    };

    let plan = build_qemu_command(
        &win11,
        &discovery,
        dir.path(),
        BackendKind::QemuWhpx,
        15100,
        Some(5920),
        None,
        &ResolvedNicEndpoints::default(),
        Some(&SwtpmEndpoint::TcpLoopback { port: 18123 }),
    )
    .unwrap();

    let args = plan.command.args();
    assert!(args
        .iter()
        .any(|a| a.starts_with("if=pflash,format=qcow2,unit=1,")));
    assert!(args
        .iter()
        .any(|a| a == "socket,id=chrtpm,host=127.0.0.1,port=18123"));
    assert!(args.iter().any(|a| a == "tpm-crb,tpmdev=tpm0"));

    // Readiness check passes when all requirements + swtpm are present
    let prefs = AppPreferences {
        vm_storage_dir: dir.path().to_path_buf(),
        ..AppPreferences::default()
    };
    let mut diag = collect_host_diagnostics(&prefs);
    diag.qemu = discovery;
    let readiness = check_windows11_readiness(&win11, &diag);
    assert!(readiness.ready_for_unmodified_iso);
}

#[cfg(windows)]
#[test]
fn windows_whpx_diagnostic_probe_executes_safely() {
    let prefs = AppPreferences::default();
    let report = collect_host_diagnostics(&prefs);
    assert_eq!(report.whpx_probe.platform, "windows");
    assert!(!report.checks.is_empty());
}

#[cfg(windows)]
#[tokio::test]
async fn windows_live_qemu_whpx_uefi_disk_snapshot_display_and_qmp_lifecycle() {
    use std::sync::Arc;
    use vm_storage::{
        apply_offline_snapshot, check_disk, create_offline_snapshot, create_qcow2_disk,
        delete_offline_snapshot, inspect_disk, list_qcow2_snapshots,
    };

    let dir = tempdir().unwrap();
    let prefs = AppPreferences {
        vm_storage_dir: dir.path().to_path_buf(),
        ..AppPreferences::default()
    };

    let diag = collect_host_diagnostics(&prefs);
    if !diag.hardware_acceleration_ready || diag.qemu.qemu_system_x86_64.is_none() {
        // Gracefully skip live QEMU spawn on hosts without WHPX/QEMU installed
        return;
    }
    let qemu_img = diag.qemu.qemu_img.clone().unwrap();

    // 1. Create a real Kali Linux UEFI VM config on an Isolated Lab network with built-in DHCP
    let vm = build_vm_from_profile(
        CreateVmRequest {
            name: "Live WHPX Test VM".into(),
            description: Some("Automated live Windows 11 WHPX E2E test".into()),
            os_profile: OsGuestProfileId::KaliLinux,
            vcpus: Some(2),
            ram_mb: Some(1024),
            disk_size_gb: Some(4),
            firmware: Some(FirmwareMode::Uefi),
            enable_tpm: Some(false),
            iso_path: None,
            network_mode: Some(NetworkMode::Isolated),
            network_id: Some("net-cyber-lab".into()),
            acceleration: Some(AccelerationPolicy::HardwareRequired),
        },
        dir.path(),
    );

    // 2. Create real QCOW2 v3 disk, inspect, check, and test full offline snapshot lifecycle
    let disk_path = &vm.disks[0].path;
    create_qcow2_disk(&qemu_img, dir.path(), disk_path, 4)
        .await
        .unwrap();
    let info = inspect_disk(&qemu_img, dir.path(), disk_path)
        .await
        .unwrap();
    assert_eq!(info.format, "qcow2");
    assert_eq!(info.virtual_size_bytes, 4 * 1024 * 1024 * 1024);

    let chk = check_disk(&qemu_img, dir.path(), disk_path).await.unwrap();
    assert!(chk.healthy);

    create_offline_snapshot(&qemu_img, dir.path(), disk_path, "snap-clean")
        .await
        .unwrap();
    let snaps = list_qcow2_snapshots(&qemu_img, dir.path(), disk_path)
        .await
        .unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].name, "snap-clean");
    apply_offline_snapshot(&qemu_img, dir.path(), disk_path, "snap-clean")
        .await
        .unwrap();
    delete_offline_snapshot(&qemu_img, dir.path(), disk_path, "snap-clean")
        .await
        .unwrap();
    assert!(list_qcow2_snapshots(&qemu_img, dir.path(), disk_path)
        .await
        .unwrap()
        .is_empty());

    // 2b. Verify QCOW2 linked-clone creation & resize bounds against live qemu-img on Windows
    let linked_path = dir.path().join("linked-clone-test").join("system.qcow2");
    let linked_created =
        vm_storage::create_linked_clone_disk(&qemu_img, dir.path(), disk_path, &linked_path)
            .await
            .unwrap();
    let linked_info = inspect_disk(&qemu_img, dir.path(), &linked_created)
        .await
        .unwrap();
    assert_eq!(linked_info.format, "qcow2");
    assert!(linked_info.backing_filename.is_some());
    assert!(
        vm_storage::resize_qcow2_disk(&qemu_img, dir.path(), &linked_created, 2)
            .await
            .is_err(),
        "Shrinking must be rejected"
    );
    assert!(
        vm_storage::resize_qcow2_disk(&qemu_img, dir.path(), &linked_created, 20_000)
            .await
            .is_err(),
        "Exceeding 16384 GiB must be rejected"
    );
    vm_storage::resize_qcow2_disk(&qemu_img, dir.path(), &linked_created, 6)
        .await
        .unwrap();
    let grown_info = inspect_disk(&qemu_img, dir.path(), &linked_created)
        .await
        .unwrap();
    assert_eq!(grown_info.virtual_size_bytes, 6 * 1024 * 1024 * 1024);

    // 3. Boot the real VM under QEMU + WHPX + UEFI + virtio-vga + qemu-vdagent + Isolated L2 Switch
    let switches = Arc::new(IsolatedSwitchManager::new());
    let proxies = Arc::new(DisplayProxyManager::new());
    let runtime = qemu_backend::VmRuntimeManager::new(switches, proxies);

    let store = MetadataStore::open_in_memory().unwrap();
    let nets = store.list_networks().unwrap();

    let status = runtime.start_vm(&vm, &prefs, &nets).await.unwrap();
    assert_eq!(status.state, vm_core::VmState::Running);
    assert!(status
        .accelerator_active
        .as_deref()
        .unwrap_or("")
        .contains("WHPX"));

    // 4. Connect to real authenticated local WebSocket RFB proxy -> verify live QEMU RFB 3.8 banner
    let ticket = runtime.display_ticket(&vm.id).await.unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(&ticket.ws_url)
        .await
        .unwrap();
    let banner = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(banner, Message::Binary(b"RFB 003.008\n".to_vec()));
    drop(ws);

    // 5. Verify live QMP pause/resume, key injection, and PNG framebuffer screendump
    runtime.pause_vm(&vm.id).await.unwrap();
    assert_eq!(runtime.status_of(&vm).await.state, vm_core::VmState::Paused);
    runtime.resume_vm(&vm.id).await.unwrap();
    assert_eq!(
        runtime.status_of(&vm).await.state,
        vm_core::VmState::Running
    );

    runtime
        .send_key_combo(&vm.id, &["ctrl", "alt", "delete"])
        .await
        .unwrap();
    let shot_path = dir.path().join("live-whpx-shot.png");
    runtime
        .capture_screenshot(&vm.id, &shot_path)
        .await
        .unwrap();
    assert!(shot_path.exists());
    assert!(std::fs::metadata(&shot_path).unwrap().len() > 100);

    // 6. Cleanly stop the live VM
    runtime.force_stop(&vm.id).await.unwrap();
    assert!(!runtime.is_running(&vm.id).await);
}
