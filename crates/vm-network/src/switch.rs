use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, RwLock};
use tracing::{debug, warn};
use vm_security::ensure_loopback_ip;

use crate::dhcp::{DhcpLeaseRecord, EmbeddedLabDhcpServer};
use crate::error::NetworkError;
use crate::pcap::{PcapCaptureStatus, PcapCaptureWriter};

const MIN_ETHERNET_FRAME_BYTES: usize = 14;
const MAX_ETHERNET_FRAME_BYTES: usize = 16_384;
const PORT_CHANNEL_CAPACITY: usize = 256;
const MAX_SWITCH_PORTS: usize = 128;
const MAX_MACS_PER_PORT: usize = 64;
const MAX_TOTAL_MACS: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchMetrics {
    pub network_id: String,
    pub listen_port: u16,
    pub cidr: String,
    pub dhcp_enabled: bool,
    pub connected_ports: usize,
    pub learned_macs: usize,
    pub frames_forwarded: u64,
    pub bytes_forwarded: u64,
    pub frames_dropped: u64,
    pub dhcp_leases: Vec<DhcpLeaseRecord>,
    pub pcap: PcapCaptureStatus,
}

struct SwitchState {
    network_id: String,
    listen_port: u16,
    cidr: String,
    dhcp: Option<Mutex<EmbeddedLabDhcpServer>>,
    pcap: Mutex<Option<PcapCaptureWriter>>,
    next_port_id: AtomicU64,
    ports: RwLock<HashMap<u64, mpsc::Sender<Vec<u8>>>>,
    mac_table: RwLock<HashMap<[u8; 6], u64>>,
    port_mac_order: Mutex<HashMap<u64, VecDeque<[u8; 6]>>>,
    frames_forwarded: AtomicU64,
    bytes_forwarded: AtomicU64,
    frames_dropped: AtomicU64,
}

impl SwitchState {
    async fn metrics(&self) -> SwitchMetrics {
        let ports = self.ports.read().await;
        let macs = self.mac_table.read().await;
        let dhcp_leases = match &self.dhcp {
            Some(srv) => srv.lock().await.active_leases(),
            None => Vec::new(),
        };
        let pcap = match self.pcap.lock().await.as_ref() {
            Some(w) => w.status(),
            None => PcapCaptureStatus {
                active: false,
                path: None,
                packets: 0,
                bytes: 0,
            },
        };
        SwitchMetrics {
            network_id: self.network_id.clone(),
            listen_port: self.listen_port,
            cidr: self.cidr.clone(),
            dhcp_enabled: self.dhcp.is_some(),
            connected_ports: ports.len(),
            learned_macs: macs.len(),
            frames_forwarded: self.frames_forwarded.load(Ordering::Relaxed),
            bytes_forwarded: self.bytes_forwarded.load(Ordering::Relaxed),
            frames_dropped: self.frames_dropped.load(Ordering::Relaxed),
            dhcp_leases,
            pcap,
        }
    }

    async fn forward_frame(&self, src_port: u64, frame: Vec<u8>) {
        if frame.len() < MIN_ETHERNET_FRAME_BYTES || frame.len() > MAX_ETHERNET_FRAME_BYTES {
            self.frames_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }

        // Mirror raw Ethernet frame to active PCAP capture if enabled
        if let Some(ref mut writer) = *self.pcap.lock().await {
            let _ = writer.write_frame(&frame);
        }

        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        dst_mac.copy_from_slice(&frame[0..6]);
        src_mac.copy_from_slice(&frame[6..12]);

        // Learn source MAC if unicast, enforcing a strict per-port quota so a MAC-flooding
        // attacker on one port can never evict victim VMs' MAC entries on other ports.
        if (src_mac[0] & 0x01) == 0 && src_mac != [0u8; 6] {
            let mut order_map = self.port_mac_order.lock().await;
            let mut mac_table = self.mac_table.write().await;
            let prev_port = mac_table.get(&src_mac).copied();
            if prev_port != Some(src_port) {
                if let Some(old_port) = prev_port {
                    if let Some(old_q) = order_map.get_mut(&old_port) {
                        old_q.retain(|m| *m != src_mac);
                    }
                }
                let port_q = order_map.entry(src_port).or_default();
                while port_q.len() >= MAX_MACS_PER_PORT {
                    if let Some(evicted) = port_q.pop_front() {
                        if mac_table.get(&evicted) == Some(&src_port) {
                            mac_table.remove(&evicted);
                        }
                    }
                }
                if mac_table.len() < MAX_TOTAL_MACS || mac_table.contains_key(&src_mac) {
                    mac_table.insert(src_mac, src_port);
                    port_q.push_back(src_mac);
                }
            }
        }

        let is_broadcast_or_multicast = (dst_mac[0] & 0x01) != 0;
        let target_port = if is_broadcast_or_multicast {
            None
        } else {
            self.mac_table.read().await.get(&dst_mac).copied()
        };

        // If this isolated network has the built-in pure-Rust DHCPv4/ARP responder enabled,
        // inspect the frame and reply directly to the requesting VM port when applicable.
        if let Some(ref dhcp_srv) = self.dhcp {
            let reply_opt = {
                let mut srv = dhcp_srv.lock().await;
                srv.handle_ethernet_frame(&frame)
            };
            if let Some(reply_frame) = reply_opt {
                if let Some(ref mut writer) = *self.pcap.lock().await {
                    let _ = writer.write_frame(&reply_frame);
                }
                let reply_len = reply_frame.len() as u64;
                let ports = self.ports.read().await;
                if let Some(src_tx) = ports.get(&src_port) {
                    if src_tx.try_send(reply_frame).is_ok() {
                        self.frames_forwarded.fetch_add(1, Ordering::Relaxed);
                        self.bytes_forwarded.fetch_add(reply_len, Ordering::Relaxed);
                    }
                }
            }
        }

        let frame_len = frame.len() as u64;
        let ports = self.ports.read().await;
        if let Some(dst_id) = target_port {
            if dst_id != src_port {
                if let Some(tx) = ports.get(&dst_id) {
                    if tx.try_send(frame).is_ok() {
                        self.frames_forwarded.fetch_add(1, Ordering::Relaxed);
                        self.bytes_forwarded.fetch_add(frame_len, Ordering::Relaxed);
                    } else {
                        self.frames_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        } else {
            // Flood to all ports except ingress port.
            for (&port_id, tx) in ports.iter() {
                if port_id == src_port {
                    continue;
                }
                if tx.try_send(frame.clone()).is_ok() {
                    self.frames_forwarded.fetch_add(1, Ordering::Relaxed);
                    self.bytes_forwarded.fetch_add(frame_len, Ordering::Relaxed);
                } else {
                    self.frames_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    async fn remove_port(&self, port_id: u64) {
        self.ports.write().await.remove(&port_id);
        self.port_mac_order.lock().await.remove(&port_id);
        self.mac_table
            .write()
            .await
            .retain(|_, mapped_port| *mapped_port != port_id);
    }
}

struct SwitchInstance {
    state: Arc<SwitchState>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

/// Manages one or more air-gapped Layer-2 Ethernet virtual switches over `127.0.0.1`.
///
/// QEMU VMs attach with `-netdev socket,id=...,connect=127.0.0.1:<port>`, exchanging
/// 4-byte big-endian length-prefixed raw Ethernet frames. Traffic never leaves localhost
/// and requires zero administrator privileges or host network changes.
#[derive(Default)]
pub struct IsolatedSwitchManager {
    switches: Mutex<HashMap<String, SwitchInstance>>,
}

impl IsolatedSwitchManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ensures an isolated L2 switch exists for `network_id` (with default CIDR / DHCP off).
    pub async fn ensure_switch(&self, network_id: &str) -> Result<u16, NetworkError> {
        self.ensure_switch_configured(network_id, "10.66.0.0/24", false)
            .await
    }

    /// Ensures an isolated L2 switch exists for `network_id` with optional built-in pure-Rust
    /// DHCPv4/ARP service bound strictly to `127.0.0.1` (zero host admin privileges required).
    pub async fn ensure_switch_configured(
        &self,
        network_id: &str,
        cidr: &str,
        dhcp_enabled: bool,
    ) -> Result<u16, NetworkError> {
        let mut guard = self.switches.lock().await;
        if let Some(existing) = guard.get(network_id) {
            return Ok(existing.state.listen_port);
        }

        let bind_ip = ensure_loopback_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))?;
        let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).await?;
        let listen_port = listener.local_addr()?.port();

        let dhcp = dhcp_enabled.then(|| Mutex::new(EmbeddedLabDhcpServer::from_cidr(cidr)));

        let state = Arc::new(SwitchState {
            network_id: network_id.to_string(),
            listen_port,
            cidr: cidr.to_string(),
            dhcp,
            pcap: Mutex::new(None),
            next_port_id: AtomicU64::new(1),
            ports: RwLock::new(HashMap::new()),
            mac_table: RwLock::new(HashMap::new()),
            port_mac_order: Mutex::new(HashMap::new()),
            frames_forwarded: AtomicU64::new(0),
            bytes_forwarded: AtomicU64::new(0),
            frames_dropped: AtomicU64::new(0),
        });

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let accept_state = Arc::clone(&state);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                if !peer.ip().is_loopback() {
                                    warn!("Rejected non-loopback isolated switch peer: {peer}");
                                    continue;
                                }
                                let port_state = Arc::clone(&accept_state);
                                let port_shutdown = shutdown_rx.clone();
                                tokio::spawn(handle_switch_port(stream, port_state, port_shutdown));
                            }
                            Err(e) => {
                                warn!("Isolated switch accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        debug!(
            "Started isolated L2 switch for network '{}' on 127.0.0.1:{}",
            network_id, listen_port
        );
        guard.insert(
            network_id.to_string(),
            SwitchInstance { state, shutdown_tx },
        );
        Ok(listen_port)
    }

    pub async fn metrics_all(&self) -> Vec<SwitchMetrics> {
        let instances: Vec<Arc<SwitchState>> = {
            let guard = self.switches.lock().await;
            guard.values().map(|i| Arc::clone(&i.state)).collect()
        };
        let mut out = Vec::with_capacity(instances.len());
        for st in instances {
            out.push(st.metrics().await);
        }
        out
    }

    pub async fn start_pcap_capture(
        &self,
        network_id: &str,
        output_path: &std::path::Path,
    ) -> Result<PcapCaptureStatus, NetworkError> {
        let state = {
            let guard = self.switches.lock().await;
            guard
                .get(network_id)
                .map(|i| Arc::clone(&i.state))
                .ok_or_else(|| {
                    NetworkError::InvalidConfig(format!(
                        "Isolated switch '{network_id}' is not active yet. Start at least one VM attached to this network first."
                    ))
                })?
        };
        let writer = PcapCaptureWriter::create(output_path)?;
        let status = writer.status();
        *state.pcap.lock().await = Some(writer);
        Ok(status)
    }

    pub async fn stop_pcap_capture(
        &self,
        network_id: &str,
    ) -> Result<PcapCaptureStatus, NetworkError> {
        let state = {
            let guard = self.switches.lock().await;
            guard
                .get(network_id)
                .map(|i| Arc::clone(&i.state))
                .ok_or_else(|| {
                    NetworkError::InvalidConfig(format!(
                        "Isolated switch '{network_id}' is not running."
                    ))
                })?
        };
        let mut pcap_guard = state.pcap.lock().await;
        let prev = pcap_guard.take();
        Ok(match prev {
            Some(w) => {
                let mut st = w.status();
                st.active = false;
                st
            }
            None => PcapCaptureStatus {
                active: false,
                path: None,
                packets: 0,
                bytes: 0,
            },
        })
    }

    pub async fn shutdown_switch(&self, network_id: &str) {
        let removed = self.switches.lock().await.remove(network_id);
        if let Some(inst) = removed {
            let _ = inst.shutdown_tx.send(true);
            inst.state.ports.write().await.clear();
            inst.state.mac_table.write().await.clear();
            inst.state.port_mac_order.lock().await.clear();
            // Flush & close any active PCAP writer deterministically
            let _ = inst.state.pcap.lock().await.take();
        }
    }

    pub async fn shutdown_all(&self) {
        let ids: Vec<String> = self.switches.lock().await.keys().cloned().collect();
        for id in ids {
            self.shutdown_switch(&id).await;
        }
    }
}

async fn handle_switch_port(
    stream: TcpStream,
    state: Arc<SwitchState>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let port_id = state.next_port_id.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(PORT_CHANNEL_CAPACITY);
    {
        let mut ports = state.ports.write().await;
        if ports.len() >= MAX_SWITCH_PORTS {
            warn!(
                "Isolated switch '{}' reached max port cap ({MAX_SWITCH_PORTS}); rejecting connection.",
                state.network_id
            );
            return;
        }
        ports.insert(port_id, tx);
    }

    let (mut reader, mut writer) = stream.into_split();

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            let len = match u32::try_from(frame.len()) {
                Ok(n) => n,
                Err(_) => continue,
            };
            if writer.write_all(&len.to_be_bytes()).await.is_err() {
                break;
            }
            if writer.write_all(&frame).await.is_err() {
                break;
            }
        }
    });

    let mut len_buf = [0u8; 4];
    loop {
        let read_len_res = tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            r = reader.read_exact(&mut len_buf) => r,
        };
        if read_len_res.is_err() {
            break;
        }
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if !(MIN_ETHERNET_FRAME_BYTES..=MAX_ETHERNET_FRAME_BYTES).contains(&frame_len) {
            state.frames_dropped.fetch_add(1, Ordering::Relaxed);
            break;
        }
        let mut frame = vec![0u8; frame_len];
        let read_body_res = tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            r = reader.read_exact(&mut frame) => r,
        };
        if read_body_res.is_err() {
            break;
        }
        state.forward_frame(port_id, frame).await;
    }

    writer_task.abort();
    state.remove_port(port_id).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    async fn send_frame(stream: &mut TcpStream, frame: &[u8]) {
        let len = (frame.len() as u32).to_be_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(frame).await.unwrap();
    }

    async fn recv_frame(stream: &mut TcpStream) -> Vec<u8> {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.unwrap();
        buf
    }

    #[tokio::test]
    async fn isolated_l2_switch_learns_macs_and_forwards_frames() {
        let mgr = IsolatedSwitchManager::new();
        let port = mgr.ensure_switch("lab-airgap").await.unwrap();

        let mut vm_a = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut vm_b = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

        // Give accept loop a brief moment to register both ports
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;

        let mac_a = [0x52, 0x54, 0x00, 0x00, 0x00, 0x0a];
        let mac_b = [0x52, 0x54, 0x00, 0x00, 0x00, 0x0b];
        let bcast = [0xff; 6];

        // VM A sends broadcast ARP frame -> VM B must receive it
        let mut arp_req = Vec::new();
        arp_req.extend_from_slice(&bcast);
        arp_req.extend_from_slice(&mac_a);
        arp_req.extend_from_slice(&[0x08, 0x06, 0xaa, 0xbb]);
        send_frame(&mut vm_a, &arp_req).await;

        let got_b = tokio::time::timeout(std::time::Duration::from_secs(2), recv_frame(&mut vm_b))
            .await
            .unwrap();
        assert_eq!(got_b, arp_req);

        // VM B replies unicast to MAC A -> VM A receives it
        let mut arp_rep = Vec::new();
        arp_rep.extend_from_slice(&mac_a);
        arp_rep.extend_from_slice(&mac_b);
        arp_rep.extend_from_slice(&[0x08, 0x06, 0xcc, 0xdd]);
        send_frame(&mut vm_b, &arp_rep).await;

        let got_a = tokio::time::timeout(std::time::Duration::from_secs(2), recv_frame(&mut vm_a))
            .await
            .unwrap();
        assert_eq!(got_a, arp_rep);

        let metrics = mgr.metrics_all().await;
        assert_eq!(metrics.len(), 1);
        assert!(metrics[0].frames_forwarded >= 2);
        assert_eq!(metrics[0].learned_macs, 2);

        mgr.shutdown_switch("lab-airgap").await;
    }
}
