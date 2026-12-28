use std::collections::{HashMap, HashSet, VecDeque};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{info, warn};
use vm_core::{
    AppPreferences, DisplayTransportMode, NetworkMode, SharedFolderConfig, VirtualNetwork,
    VmConfig, VmRuntimeStatus, VmState,
};
use vm_display::{DisplayProxyManager, DisplaySessionTicket};
use vm_network::{
    IsolatedSwitchManager, ResolvedNicEndpoints, ShareSessionTicket, SharedFolderServerManager,
};
use vm_security::{ProcessJobGuard, SecretString};
use vm_storage::calculate_disks_actual_bytes;

use crate::args::{build_qemu_command_with_aux, AuxRuntimePorts, SwtpmEndpoint};
use crate::diagnostics::{collect_host_diagnostics, resolve_accelerator};
use crate::error::BackendError;
use crate::qga::{
    apply_linux_resolution_via_guest_agent, push_file_via_guest_agent, query_guest_agent,
    GuestAgentSnapshot,
};
use crate::qmp::QmpClient;

const MAX_LOG_LINES_PER_VM: usize = 500;
const MAX_SERIAL_CHARS_PER_VM: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmLogEntry {
    pub timestamp: DateTime<Utc>,
    pub stream: String,
    pub message: String,
}

struct RunningVm {
    vm_id: String,
    launch_id: u64,
    child: Arc<Mutex<Child>>,
    swtpm_child: Option<Arc<Mutex<Child>>>,
    qmp: Option<Arc<QmpClient>>,
    _job_guard: Option<ProcessJobGuard>,
    state: VmState,
    pid: Option<u32>,
    accelerator: String,
    qmp_port: u16,
    vnc_port: Option<u16>,
    spice_port: Option<u16>,
    spice_password: Option<SecretString>,
    ws_proxy_port: Option<u16>,
    qga_port: Option<u16>,
    serial_port: Option<u16>,
    share_port: Option<u16>,
    serial_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    attached_usb_ids: Vec<String>,
    guest_snapshot: GuestAgentSnapshot,
    started_at: DateTime<Utc>,
    last_error: Option<String>,
}

/// Coordinates QEMU VM process lifecycles, QMP sessions, isolated switches, display proxies,
/// WebDAV shared folders, serial console bridges, QGA guest telemetry, Windows Job Object guards,
/// and bounded per-VM stdout/stderr diagnostic logs.
pub struct VmRuntimeManager {
    running: Arc<Mutex<HashMap<String, RunningVm>>>,
    starting: Arc<Mutex<HashSet<String>>>,
    next_launch_id: AtomicU64,
    logs: Arc<Mutex<HashMap<String, VecDeque<VmLogEntry>>>>,
    serial_output: Arc<Mutex<HashMap<String, String>>>,
    sys: Arc<Mutex<System>>,
    switches: Arc<IsolatedSwitchManager>,
    display_proxies: Arc<DisplayProxyManager>,
    share_servers: Arc<SharedFolderServerManager>,
}

impl VmRuntimeManager {
    pub fn new(
        switches: Arc<IsolatedSwitchManager>,
        display_proxies: Arc<DisplayProxyManager>,
    ) -> Self {
        Self {
            running: Arc::new(Mutex::new(HashMap::new())),
            starting: Arc::new(Mutex::new(HashSet::new())),
            next_launch_id: AtomicU64::new(1),
            logs: Arc::new(Mutex::new(HashMap::new())),
            serial_output: Arc::new(Mutex::new(HashMap::new())),
            sys: Arc::new(Mutex::new(System::new())),
            switches,
            display_proxies,
            share_servers: Arc::new(SharedFolderServerManager::new()),
        }
    }

    async fn append_log(&self, vm_id: &str, stream: &str, message: impl Into<String>) {
        let mut map = self.logs.lock().await;
        let buf = map.entry(vm_id.to_string()).or_default();
        if buf.len() >= MAX_LOG_LINES_PER_VM {
            buf.pop_front();
        }
        buf.push_back(VmLogEntry {
            timestamp: Utc::now(),
            stream: stream.to_string(),
            message: message.into(),
        });
    }

    pub async fn get_logs(&self, vm_id: &str) -> Vec<VmLogEntry> {
        let map = self.logs.lock().await;
        map.get(vm_id)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub async fn read_serial_console(&self, vm_id: &str) -> String {
        let map = self.serial_output.lock().await;
        map.get(vm_id).cloned().unwrap_or_default()
    }

    pub async fn send_serial_input(&self, vm_id: &str, text: &str) -> Result<(), BackendError> {
        let tx = {
            let guard = self.running.lock().await;
            guard
                .get(vm_id)
                .and_then(|r| r.serial_tx.clone())
                .ok_or_else(|| {
                    BackendError::NotRunning(format!(
                        "Serial console is not connected for VM '{vm_id}'"
                    ))
                })?
        };
        tx.send(text.as_bytes().to_vec())
            .await
            .map_err(|_| BackendError::Process("Serial console bridge closed".into()))
    }

    pub async fn is_running(&self, vm_id: &str) -> bool {
        if self.starting.lock().await.contains(vm_id) {
            return true;
        }
        let guard = self.running.lock().await;
        guard
            .get(vm_id)
            .map(|r| {
                matches!(
                    r.state,
                    VmState::Starting | VmState::Running | VmState::Paused | VmState::Stopping
                )
            })
            .unwrap_or(false)
    }

    /// Starts a VM after atomically reserving its lifecycle slot (preventing concurrent double-start
    /// or mid-boot QCOW2 mutation), running strict hardware-acceleration checks, preparing isolated
    /// L2 switches, spawning WebDAV shared folders, spawning QEMU safely without shell interpolation,
    /// connecting QMP/QGA/serial, setting per-session VNC/SPICE passwords via QMP, and launching the display proxy.
    pub async fn start_vm(
        &self,
        vm: &VmConfig,
        prefs: &AppPreferences,
        networks: &[VirtualNetwork],
    ) -> Result<VmRuntimeStatus, BackendError> {
        {
            let mut starting = self.starting.lock().await;
            let running = self.running.lock().await;
            if starting.contains(&vm.id) || running.contains_key(&vm.id) {
                return Err(BackendError::AlreadyRunning(vm.name.clone()));
            }
            starting.insert(vm.id.clone());
        }

        let res = self.start_vm_inner(vm, prefs, networks).await;
        self.starting.lock().await.remove(&vm.id);
        res
    }

    async fn start_vm_inner(
        &self,
        vm: &VmConfig,
        prefs: &AppPreferences,
        networks: &[VirtualNetwork],
    ) -> Result<VmRuntimeStatus, BackendError> {
        let diag = collect_host_diagnostics(prefs);
        let accelerator = resolve_accelerator(vm.acceleration, &diag)?;

        // Prepare isolated L2 virtual switches (including built-in DHCPv4 when enabled on the network)
        let mut endpoints = ResolvedNicEndpoints::default();
        for nic in &vm.nics {
            if nic.mode == NetworkMode::Isolated && nic.link_up {
                let net_id = nic
                    .network_id
                    .clone()
                    .unwrap_or_else(|| "net-cyber-lab".into());
                let (cidr, dhcp_enabled) = networks
                    .iter()
                    .find(|n| n.id == net_id)
                    .map(|n| (n.cidr.as_str(), n.dhcp_enabled))
                    .unwrap_or(("10.66.0.0/24", true));
                let port = self
                    .switches
                    .ensure_switch_configured(&net_id, cidr, dhcp_enabled)
                    .await?;
                endpoints.isolated_switch_ports.insert(net_id, port);
            }
        }

        // Start embedded loopback WebDAV Shared Folder server (always includes a safe per-VM `dropzone` folder!)
        let dropzone_dir = prefs.vm_storage_dir.join(&vm.id).join("dropzone");
        let _ = std::fs::create_dir_all(&dropzone_dir);
        let mut active_shares = vm.shared_folders.clone();
        if !active_shares
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case("dropzone"))
        {
            active_shares.push(SharedFolderConfig {
                id: "builtin-dropzone".into(),
                name: "dropzone".into(),
                host_path: dropzone_dir,
                read_only: false,
                auto_mount: true,
            });
        }
        let share_port = self
            .share_servers
            .start_for_vm(&vm.id, active_shares)
            .await
            .ok()
            .map(|t| t.port);

        // Allocate guaranteed-unique ephemeral local loopback ports for QMP, Display, QGA, and Serial
        let mut used_ports = std::collections::HashSet::new();
        let qmp_port = allocate_unique_loopback_port(10000, &mut used_ports)?;
        let (vnc_port, spice_port) = match vm.display.transport {
            DisplayTransportMode::EmbeddedVncWs => (
                Some(allocate_unique_loopback_port(5900, &mut used_ports)?),
                None,
            ),
            DisplayTransportMode::ExternalSdl => (None, None),
            DisplayTransportMode::ExternalSpice => (
                None,
                Some(allocate_unique_loopback_port(5930, &mut used_ports)?),
            ),
        };
        let qga_port = if vm.guest_agent_enabled {
            allocate_unique_loopback_port(12000, &mut used_ports).ok()
        } else {
            None
        };
        let serial_port = if vm.serial_console_enabled {
            allocate_unique_loopback_port(13000, &mut used_ports).ok()
        } else {
            None
        };

        // Optionally spawn swtpm daemon when Virtual TPM 2.0 is enabled on this VM
        let mut swtpm_child_handle: Option<Arc<Mutex<Child>>> = None;
        let mut swtpm_endpoint: Option<SwtpmEndpoint> = None;
        if vm.tpm.enabled {
            let swtpm_bin = diag.qemu.swtpm.as_ref().ok_or_else(|| {
                BackendError::SwtpmMissing(
                    "Virtual TPM 2.0 is enabled on this VM (required by unmodified Windows 11 installers), but `swtpm` was not found. Install swtpm (see BUILDING.md) or disable TPM in VM Settings.".into(),
                )
            })?;
            let tpm_dir = prefs.vm_storage_dir.join(&vm.id).join("tpm");
            std::fs::create_dir_all(&tpm_dir)?;

            let mut swtpm_cmd = Command::new(swtpm_bin);
            #[cfg(windows)]
            {
                let ctrl_port = allocate_unique_loopback_port(18000, &mut used_ports)?;
                let data_port = allocate_unique_loopback_port(18500, &mut used_ports)?;
                swtpm_cmd.args([
                    "socket".to_string(),
                    "--tpm2".to_string(),
                    "--tpmstate".to_string(),
                    format!("dir={}", tpm_dir.to_string_lossy()),
                    "--ctrl".to_string(),
                    format!("type=tcp,bindaddr=127.0.0.1,port={ctrl_port}"),
                    "--server".to_string(),
                    format!("type=tcp,bindaddr=127.0.0.1,port={data_port}"),
                ]);
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                swtpm_cmd.creation_flags(CREATE_NO_WINDOW);
                swtpm_endpoint = Some(SwtpmEndpoint::TcpLoopback { port: ctrl_port });
            }
            #[cfg(not(windows))]
            {
                let sock = tpm_dir.join("swtpm.sock");
                if sock.exists() {
                    let _ = std::fs::remove_file(&sock);
                }
                swtpm_cmd.args([
                    "socket".to_string(),
                    "--tpm2".to_string(),
                    "--tpmstate".to_string(),
                    format!("dir={}", tpm_dir.to_string_lossy()),
                    "--ctrl".to_string(),
                    format!("type=unixio,path={}", sock.to_string_lossy()),
                ]);
                swtpm_endpoint = Some(SwtpmEndpoint::UnixSocket(sock));
            }

            swtpm_cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);

            let swtpm_proc = swtpm_cmd.spawn().map_err(|e| {
                BackendError::SwtpmMissing(format!("Failed to start swtpm daemon: {e}"))
            })?;
            swtpm_child_handle = Some(Arc::new(Mutex::new(swtpm_proc)));
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        let aux = AuxRuntimePorts {
            qga_port,
            serial_port,
        };
        let plan = match build_qemu_command_with_aux(
            vm,
            &diag.qemu,
            &prefs.vm_storage_dir,
            accelerator,
            qmp_port,
            vnc_port,
            spice_port,
            &endpoints,
            swtpm_endpoint.as_ref(),
            &aux,
        ) {
            Ok(p) => p,
            Err(e) => {
                self.share_servers.stop_for_vm(&vm.id).await;
                if let Some(sw) = &swtpm_child_handle {
                    let mut s = sw.lock().await;
                    let _ = s.kill().await;
                }
                return Err(e);
            }
        };

        for w in &plan.warnings {
            self.append_log(&vm.id, "system", format!("WARNING: {w}"))
                .await;
        }
        self.append_log(
            &vm.id,
            "system",
            format!(
                "Launching QEMU ({}): {}",
                accelerator.label(),
                plan.command.redacted_preview()
            ),
        )
        .await;

        let mut command = Command::new(plan.command.program());
        command
            .args(plan.command.args())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) => {
                self.share_servers.stop_for_vm(&vm.id).await;
                if let Some(sw) = &swtpm_child_handle {
                    let mut s = sw.lock().await;
                    let _ = s.kill().await;
                }
                return Err(BackendError::Process(format!(
                    "Failed to spawn {}: {e}",
                    plan.command.program().display()
                )));
            }
        };

        let pid = child.id();
        let job_guard = pid.and_then(|p| {
            let cap_bytes = (vm.ram_mb.saturating_add(4096)).saturating_mul(1024 * 1024);
            match ProcessJobGuard::attach(p, Some(cap_bytes)) {
                Ok(g) => Some(g),
                Err(e) => {
                    warn!("Could not attach ProcessJobGuard to PID {p}: {e}");
                    None
                }
            }
        });

        // Capture QEMU stdout & stderr asynchronously into the per-VM ring buffer
        if let Some(stdout) = child.stdout.take() {
            let logs = Arc::clone(&self.logs);
            let vid = vm.id.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let mut map = logs.lock().await;
                    let q = map.entry(vid.clone()).or_default();
                    if q.len() >= MAX_LOG_LINES_PER_VM {
                        q.pop_front();
                    }
                    q.push_back(VmLogEntry {
                        timestamp: Utc::now(),
                        stream: "stdout".into(),
                        message: line,
                    });
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let logs = Arc::clone(&self.logs);
            let vid = vm.id.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let mut map = logs.lock().await;
                    let q = map.entry(vid.clone()).or_default();
                    if q.len() >= MAX_LOG_LINES_PER_VM {
                        q.pop_front();
                    }
                    q.push_back(VmLogEntry {
                        timestamp: Utc::now(),
                        stream: "stderr".into(),
                        message: line,
                    });
                }
            });
        }

        // Connect to QMP (wait up to 6 seconds while QEMU initializes WHPX/UEFI)
        let qmp_res = QmpClient::connect_loopback(qmp_port, Duration::from_secs(6)).await;
        let qmp = match qmp_res {
            Ok(client) => Arc::new(client),
            Err(e) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                self.share_servers.stop_for_vm(&vm.id).await;
                if let Some(sw) = &swtpm_child_handle {
                    let mut s = sw.lock().await;
                    let _ = s.kill().await;
                    let _ = s.wait().await;
                }
                let logs = self.get_logs(&vm.id).await;
                let stderr_hint = logs
                    .iter()
                    .rev()
                    .find(|l| l.stream == "stderr")
                    .map(|l| l.message.clone())
                    .unwrap_or_default();
                let msg = if stderr_hint.is_empty() {
                    format!("QEMU exited or failed QMP handshake: {e}")
                } else {
                    format!("QEMU failed to initialize: {stderr_hint} ({e})")
                };
                self.append_log(&vm.id, "system", &msg).await;
                return Err(BackendError::Process(msg));
            }
        };

        // Set per-session VNC or SPICE password via QMP and start local authenticated WebSocket proxy
        let mut ws_proxy_port = None;
        let mut spice_password: Option<SecretString> = None;
        let display_init_res: Result<(), BackendError> = async {
            if let Some(vp) = vnc_port {
                let vnc_password = SecretString::random_vnc_password()?;
                qmp.set_vnc_password(&vnc_password).await?;
                let ticket = self
                    .display_proxies
                    .start_proxy(&vm.id, vp, vnc_password)
                    .await?;
                ws_proxy_port = Some(ticket.proxy_port);
            }
            if spice_port.is_some() {
                let sp_pw = SecretString::random_hex(16)?;
                qmp.set_spice_password(&sp_pw).await?;
                spice_password = Some(sp_pw);
            }
            Ok(())
        }
        .await;
        if let Err(e) = display_init_res {
            let _ = child.kill().await;
            let _ = child.wait().await;
            self.display_proxies.stop_proxy(&vm.id).await;
            self.share_servers.stop_for_vm(&vm.id).await;
            if let Some(sw) = &swtpm_child_handle {
                let mut s = sw.lock().await;
                let _ = s.kill().await;
                let _ = s.wait().await;
            }
            return Err(e);
        }

        // Attach background loopback serial console bridge (ttyS0) with startup retry
        let mut serial_tx = None;
        if let Some(sp) = serial_port {
            self.serial_output
                .lock()
                .await
                .insert(vm.id.clone(), String::new());
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
            serial_tx = Some(tx);
            let serial_buf = Arc::clone(&self.serial_output);
            let vid = vm.id.clone();
            tokio::spawn(async move {
                let mut connected = None;
                for _ in 0..15 {
                    if rx.is_closed() {
                        return;
                    }
                    match TcpStream::connect(("127.0.0.1", sp)).await {
                        Ok(s) => {
                            connected = Some(s);
                            break;
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(80)).await,
                    }
                }
                if let Some(stream) = connected {
                    let _ = stream.set_nodelay(true);
                    let (mut r, mut w) = stream.into_split();
                    let write_task = tokio::spawn(async move {
                        while let Some(bytes) = rx.recv().await {
                            if w.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                    });
                    let mut tmp = [0u8; 2048];
                    while let Ok(n) = r.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        let chunk = String::from_utf8_lossy(&tmp[..n]);
                        let mut map = serial_buf.lock().await;
                        let buf = map.entry(vid.clone()).or_default();
                        buf.push_str(&chunk);
                        if buf.len() > MAX_SERIAL_CHARS_PER_VM {
                            let trim = buf.len() - MAX_SERIAL_CHARS_PER_VM;
                            let safe_trim = buf
                                .char_indices()
                                .find(|(i, _)| *i >= trim)
                                .map(|(i, _)| i)
                                .unwrap_or(0);
                            buf.drain(..safe_trim);
                        }
                    }
                    write_task.abort();
                }
            });
        }

        let started_at = Utc::now();
        let launch_id = self.next_launch_id.fetch_add(1, Ordering::Relaxed);
        let child_arc = Arc::new(Mutex::new(child));
        let running_entry = RunningVm {
            vm_id: vm.id.clone(),
            launch_id,
            child: Arc::clone(&child_arc),
            swtpm_child: swtpm_child_handle.clone(),
            qmp: Some(Arc::clone(&qmp)),
            _job_guard: job_guard,
            state: VmState::Running,
            pid,
            accelerator: accelerator.label().to_string(),
            qmp_port,
            vnc_port,
            spice_port,
            spice_password,
            ws_proxy_port,
            qga_port,
            serial_port,
            share_port,
            serial_tx,
            attached_usb_ids: (0..vm.usb_devices.len())
                .map(|i| format!("usbpass_{i}"))
                .collect(),
            guest_snapshot: GuestAgentSnapshot::default(),
            started_at,
            last_error: None,
        };

        self.running
            .lock()
            .await
            .insert(vm.id.clone(), running_entry);

        // Background exit monitor + periodic QGA guest IP/telemetry refresher (scoped strictly to launch_id)
        let running_map = Arc::clone(&self.running);
        let proxies = Arc::clone(&self.display_proxies);
        let shares = Arc::clone(&self.share_servers);
        let logs = Arc::clone(&self.logs);
        let vid = vm.id.clone();
        tokio::spawn(async move {
            let mut tick_count: u64 = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                tick_count += 1;

                let exited = {
                    let mut c = child_arc.lock().await;
                    match c.try_wait() {
                        Ok(Some(status)) => Some(status),
                        Ok(None) => None,
                        Err(_) => Some(std::process::ExitStatus::default()),
                    }
                };
                if let Some(status) = exited {
                    if let Some(sw) = &swtpm_child_handle {
                        let mut s = sw.lock().await;
                        let _ = s.kill().await;
                    }
                    // Only clean up shared VM slots if this launch_id is still the active entry
                    // (prevents an old exit monitor from tearing down a rapidly restarted VM!).
                    let was_current_launch = {
                        let mut guard = running_map.lock().await;
                        if guard.get(&vid).map(|r| r.launch_id) == Some(launch_id) {
                            let removed = guard.remove(&vid);
                            let _ = removed.map(|r| r.vm_id);
                            true
                        } else {
                            false
                        }
                    };
                    if was_current_launch {
                        proxies.stop_proxy(&vid).await;
                        shares.stop_for_vm(&vid).await;
                    }
                    let mut lmap = logs.lock().await;
                    let q = lmap.entry(vid.clone()).or_default();
                    if q.len() >= MAX_LOG_LINES_PER_VM {
                        q.pop_front();
                    }
                    q.push_back(VmLogEntry {
                        timestamp: Utc::now(),
                        stream: "system".into(),
                        message: format!("QEMU process exited ({status})."),
                    });
                    break;
                }

                // Poll QEMU Guest Agent gently every ~6 seconds only when actively Running (not Paused)
                if tick_count % 12 == 4 {
                    if let Some(qp) = qga_port {
                        let is_actively_running = {
                            let guard = running_map.lock().await;
                            guard
                                .get(&vid)
                                .map(|e| e.launch_id == launch_id && e.state == VmState::Running)
                                .unwrap_or(false)
                        };
                        if is_actively_running {
                            let snap = query_guest_agent(qp).await;
                            let mut guard = running_map.lock().await;
                            if let Some(entry) = guard.get_mut(&vid) {
                                if entry.launch_id == launch_id && entry.state == VmState::Running {
                                    entry.guest_snapshot = snap;
                                }
                            }
                        }
                    }
                }
            }
        });

        info!("Started VM '{}' (id={}, pid={:?})", vm.name, vm.id, pid);
        Ok(self.status_of(vm).await)
    }

    /// Pauses (freezes) guest vCPU execution cleanly in RAM via QMP `stop`.
    pub async fn pause_vm(&self, vm_id: &str) -> Result<(), BackendError> {
        let qmp = {
            let guard = self.running.lock().await;
            let entry = guard
                .get(vm_id)
                .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?;
            entry.qmp.clone()
        };
        if let Some(client) = qmp {
            client.stop().await?;
            if let Some(entry) = self.running.lock().await.get_mut(vm_id) {
                entry.state = VmState::Paused;
            }
            self.append_log(vm_id, "system", "Paused VM execution via QMP stop.")
                .await;
        }
        Ok(())
    }

    /// Resumes a paused VM via QMP `cont`.
    pub async fn resume_vm(&self, vm_id: &str) -> Result<(), BackendError> {
        let qmp = {
            let guard = self.running.lock().await;
            let entry = guard
                .get(vm_id)
                .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?;
            entry.qmp.clone()
        };
        if let Some(client) = qmp {
            client.cont().await?;
            if let Some(entry) = self.running.lock().await.get_mut(vm_id) {
                entry.state = VmState::Running;
            }
            self.append_log(vm_id, "system", "Resumed VM execution via QMP cont.")
                .await;
        }
        Ok(())
    }

    /// Live hot-plugs a host USB device into a running VM via QMP `device_add`.
    pub async fn attach_usb_live(
        &self,
        vm_id: &str,
        vendor_id: &str,
        product_id: &str,
    ) -> Result<String, BackendError> {
        let device_id = format!("usbhot_{vendor_id}_{product_id}");
        let qmp = {
            let guard = self.running.lock().await;
            guard
                .get(vm_id)
                .and_then(|e| e.qmp.clone())
                .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?
        };
        qmp.attach_usb_host(&device_id, vendor_id, product_id)
            .await?;
        if let Some(entry) = self.running.lock().await.get_mut(vm_id) {
            if !entry.attached_usb_ids.contains(&device_id) {
                entry.attached_usb_ids.push(device_id.clone());
            }
        }
        self.append_log(
            vm_id,
            "system",
            format!("Hot-plugged USB device {vendor_id}:{product_id} (id={device_id})."),
        )
        .await;
        Ok(device_id)
    }

    /// Live detaches a hot-plugged USB device via QMP `device_del`.
    pub async fn detach_usb_live(&self, vm_id: &str, device_id: &str) -> Result<(), BackendError> {
        let qmp = {
            let guard = self.running.lock().await;
            guard
                .get(vm_id)
                .and_then(|e| e.qmp.clone())
                .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?
        };
        qmp.detach_usb_host(device_id).await?;
        if let Some(entry) = self.running.lock().await.get_mut(vm_id) {
            entry.attached_usb_ids.retain(|id| id != device_id);
        }
        self.append_log(
            vm_id,
            "system",
            format!("Detached USB device id={device_id}."),
        )
        .await;
        Ok(())
    }

    pub async fn attached_usb_ids(&self, vm_id: &str) -> Vec<String> {
        self.running
            .lock()
            .await
            .get(vm_id)
            .map(|r| r.attached_usb_ids.clone())
            .unwrap_or_default()
    }

    /// Queries QEMU Guest Agent directly on demand (for guest IP/OS refresh).
    pub async fn refresh_guest_agent(&self, vm_id: &str) -> GuestAgentSnapshot {
        let qga_port = self
            .running
            .lock()
            .await
            .get(vm_id)
            .and_then(|r| r.qga_port);
        let Some(port) = qga_port else {
            return GuestAgentSnapshot::default();
        };
        let snap = query_guest_agent(port).await;
        if let Some(entry) = self.running.lock().await.get_mut(vm_id) {
            entry.guest_snapshot = snap.clone();
        }
        snap
    }

    /// Pushes a file directly into the guest via QGA when available.
    pub async fn push_file_via_qga(
        &self,
        vm_id: &str,
        guest_path: &str,
        bytes: &[u8],
    ) -> Result<usize, BackendError> {
        let qga_port = self
            .running
            .lock()
            .await
            .get(vm_id)
            .and_then(|r| r.qga_port)
            .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?;
        push_file_via_guest_agent(qga_port, guest_path, bytes).await
    }

    /// Assists Linux X11/XFCE guests in applying an updated EDID or custom RandR resolution via QGA.
    pub async fn apply_guest_resolution_qga(
        &self,
        vm_id: &str,
        width: u32,
        height: u32,
    ) -> Result<String, BackendError> {
        let qga_port = self
            .running
            .lock()
            .await
            .get(vm_id)
            .and_then(|r| r.qga_port)
            .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?;
        apply_linux_resolution_via_guest_agent(qga_port, width, height).await
    }

    /// Sends ACPI graceful shutdown via QMP (`system_powerdown`).
    pub async fn graceful_shutdown(&self, vm_id: &str) -> Result<(), BackendError> {
        let qmp = {
            let mut guard = self.running.lock().await;
            let entry = guard
                .get_mut(vm_id)
                .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?;
            entry.state = VmState::Stopping;
            entry.qmp.clone()
        };
        if let Some(client) = qmp {
            client.system_powerdown().await?;
            self.append_log(vm_id, "system", "Sent ACPI system_powerdown via QMP.")
                .await;
        }
        Ok(())
    }

    /// Cleanly terminates a running VM (tries QMP `quit` first, then kills the process).
    pub async fn force_stop(&self, vm_id: &str) -> Result<(), BackendError> {
        let removed = self.running.lock().await.remove(vm_id);
        self.display_proxies.stop_proxy(vm_id).await;
        self.share_servers.stop_for_vm(vm_id).await;

        let Some(entry) = removed else {
            return Err(BackendError::NotRunning(vm_id.to_string()));
        };

        if let Some(qmp) = entry.qmp {
            let _ = qmp.quit().await;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let mut child = entry.child.lock().await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        if let Some(sw) = entry.swtpm_child {
            let mut s = sw.lock().await;
            let _ = s.kill().await;
            let _ = s.wait().await;
        }
        self.append_log(vm_id, "system", "VM powered off.").await;
        Ok(())
    }

    pub async fn restart_vm(&self, vm_id: &str) -> Result<(), BackendError> {
        let qmp = {
            let guard = self.running.lock().await;
            let entry = guard
                .get(vm_id)
                .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?;
            entry.qmp.clone()
        };
        if let Some(client) = qmp {
            client.system_reset().await?;
            self.append_log(vm_id, "system", "Sent system_reset via QMP.")
                .await;
        }
        Ok(())
    }

    pub async fn change_iso_live(
        &self,
        vm_id: &str,
        iso_path: Option<&Path>,
    ) -> Result<(), BackendError> {
        let qmp = {
            let guard = self.running.lock().await;
            guard.get(vm_id).and_then(|e| e.qmp.clone())
        };
        let Some(client) = qmp else {
            return Ok(());
        };
        match iso_path {
            Some(path) => {
                client.change_cdrom_iso("cdrom0_dev", path).await?;
                self.append_log(
                    vm_id,
                    "system",
                    format!("Mounted ISO live via QMP: {}", path.display()),
                )
                .await;
            }
            None => {
                client.eject_cdrom("cdrom0_dev").await?;
                self.append_log(vm_id, "system", "Ejected CD-ROM ISO live via QMP.")
                    .await;
            }
        }
        Ok(())
    }

    pub async fn send_key_combo(&self, vm_id: &str, keys: &[&str]) -> Result<(), BackendError> {
        let qmp = {
            let guard = self.running.lock().await;
            guard
                .get(vm_id)
                .and_then(|e| e.qmp.clone())
                .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?
        };
        qmp.send_key_combo(keys).await
    }

    pub async fn capture_screenshot(
        &self,
        vm_id: &str,
        output_path: &Path,
    ) -> Result<PathBuf, BackendError> {
        let qmp = {
            let guard = self.running.lock().await;
            guard
                .get(vm_id)
                .and_then(|e| e.qmp.clone())
                .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?
        };
        qmp.screendump(output_path).await?;
        Ok(output_path.to_path_buf())
    }

    pub async fn run_live_hmp_snapshot_cmd(
        &self,
        vm_id: &str,
        cmd: &str,
    ) -> Result<String, BackendError> {
        let qmp = {
            let guard = self.running.lock().await;
            guard
                .get(vm_id)
                .and_then(|e| e.qmp.clone())
                .ok_or_else(|| BackendError::NotRunning(vm_id.to_string()))?
        };
        qmp.human_monitor_command(cmd).await
    }

    pub async fn display_ticket(&self, vm_id: &str) -> Option<DisplaySessionTicket> {
        self.display_proxies.get_ticket(vm_id).await
    }

    pub async fn spice_port_of(&self, vm_id: &str) -> Option<u16> {
        let guard = self.running.lock().await;
        guard.get(vm_id).and_then(|r| r.spice_port)
    }

    pub async fn spice_session_of(&self, vm_id: &str) -> Option<(u16, String)> {
        let guard = self.running.lock().await;
        guard.get(vm_id).and_then(|r| {
            Some((
                r.spice_port?,
                r.spice_password.as_ref()?.expose().to_string(),
            ))
        })
    }

    pub async fn share_port_of(&self, vm_id: &str) -> Option<u16> {
        self.share_servers.port_of(vm_id).await
    }

    pub async fn share_ticket(&self, vm_id: &str) -> Option<ShareSessionTicket> {
        self.share_servers.get_ticket(vm_id).await
    }

    pub async fn status_of(&self, vm: &VmConfig) -> VmRuntimeStatus {
        let disk_bytes = calculate_disks_actual_bytes(&vm.disks);
        let snap = {
            let guard = self.running.lock().await;
            guard.get(&vm.id).map(|r| {
                (
                    r.state,
                    r.pid,
                    r.accelerator.clone(),
                    r.qmp_port,
                    r.vnc_port,
                    r.spice_port,
                    r.ws_proxy_port,
                    r.qga_port,
                    r.serial_port,
                    r.share_port,
                    r.started_at,
                    r.last_error.clone(),
                    r.guest_snapshot.clone(),
                )
            })
        };

        let Some((
            state,
            pid,
            accelerator,
            qmp_port,
            vnc_port,
            spice_port,
            ws_proxy_port,
            qga_port,
            serial_port,
            share_port,
            started_at,
            last_error,
            guest_snapshot,
        )) = snap
        else {
            let mut status = VmRuntimeStatus::stopped(vm.id.clone(), disk_bytes);
            if self.starting.lock().await.contains(&vm.id) {
                status.state = VmState::Starting;
            }
            return status;
        };

        // Query real live QEMU process CPU % and RAM working set from OS
        let (host_cpu_percent, host_ram_mb) = if let Some(p) = pid {
            let mut sys = self.sys.lock().await;
            let spid = Pid::from_u32(p);
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[spid]),
                true,
                ProcessRefreshKind::new().with_cpu().with_memory(),
            );
            sys.process(spid)
                .map(|proc| {
                    let cpus = (sys.cpus().len().max(1)) as f32;
                    let cpu_pct = (proc.cpu_usage() / cpus).clamp(0.0, 100.0);
                    let ram_mb = proc.memory() / (1024 * 1024);
                    (cpu_pct, ram_mb)
                })
                .unwrap_or((0.0, 0))
        } else {
            (0.0, 0)
        };

        // Also enrich guest IPs with any DHCP leases observed on IronBox's isolated lab switch!
        let mut guest_ips = guest_snapshot.ip_addresses;
        if guest_ips.is_empty() {
            let metrics = self.switches.metrics_all().await;
            for nic in &vm.nics {
                let mac_lower = nic.mac_address.to_ascii_lowercase();
                for sw in &metrics {
                    for lease in &sw.dhcp_leases {
                        if lease.mac_address.eq_ignore_ascii_case(&mac_lower)
                            && !guest_ips.contains(&lease.ip_address)
                        {
                            guest_ips.push(lease.ip_address.clone());
                        }
                    }
                }
            }
        }

        let uptime = (Utc::now() - started_at).num_seconds().max(0) as u64;
        VmRuntimeStatus {
            vm_id: vm.id.clone(),
            state,
            pid,
            accelerator_active: Some(accelerator),
            qmp_port: Some(qmp_port),
            vnc_port,
            spice_port,
            ws_proxy_port,
            qga_port,
            serial_port,
            share_port,
            host_cpu_percent,
            host_ram_mb,
            guest_ips,
            guest_agent_connected: guest_snapshot.connected,
            started_at: Some(started_at),
            uptime_seconds: uptime,
            last_error,
            actual_disk_bytes: disk_bytes,
        }
    }

    pub async fn shutdown_all(&self) {
        let ids: Vec<String> = self.running.lock().await.keys().cloned().collect();
        for id in ids {
            let _ = self.force_stop(&id).await;
        }
        self.display_proxies.stop_all().await;
        self.share_servers.stop_all().await;
    }
}

fn allocate_unique_loopback_port(
    min_port: u16,
    used: &mut std::collections::HashSet<u16>,
) -> Result<u16, BackendError> {
    let mut held = Vec::new();
    for _ in 0..48 {
        let listener = StdTcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        if port >= min_port && !used.contains(&port) {
            used.insert(port);
            drop(listener);
            drop(held);
            return Ok(port);
        }
        held.push(listener);
    }
    Err(BackendError::Process(format!(
        "Unable to allocate unique loopback TCP port >= {min_port}"
    )))
}
