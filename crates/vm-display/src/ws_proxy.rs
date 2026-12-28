use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};
use vm_security::{constant_time_eq, ensure_loopback_ip, SecretString};

use crate::error::DisplayError;

const MAX_PROXY_CONNS: usize = 16;
const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Connection ticket returned over trusted local Tauri IPC to connect the embedded RFB viewer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplaySessionTicket {
    pub vm_id: String,
    pub ws_url: String,
    pub vnc_port: u16,
    pub proxy_port: u16,
    /// Per-session 8-char VNC password set in QEMU via QMP `set_password` (never on CLI).
    pub vnc_password: String,
    pub protocol: String,
}

struct ActiveProxy {
    proxy_port: u16,
    vnc_port: u16,
    ws_token: SecretString,
    vnc_password: SecretString,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

/// Manages local-only authenticated WebSocket-to-RFB TCP proxies for embedded VM displays.
///
/// Security model:
/// - Listens strictly on `127.0.0.1:<ephemeral_port>`
/// - Rejects any peer whose IP is not loopback
/// - Requires a 32-byte CSPRNG session `?token=` validated in constant time during WS upgrade
/// - Bridges directly to QEMU's local-only VNC server on `127.0.0.1:<vnc_port>`
#[derive(Default)]
pub struct DisplayProxyManager {
    proxies: Mutex<HashMap<String, ActiveProxy>>,
}

impl DisplayProxyManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn start_proxy(
        &self,
        vm_id: &str,
        vnc_port: u16,
        vnc_password: SecretString,
    ) -> Result<DisplaySessionTicket, DisplayError> {
        // Stop any stale proxy for the same VM first.
        self.stop_proxy(vm_id).await;

        let bind_ip = ensure_loopback_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))?;
        let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).await?;
        let proxy_port = listener.local_addr()?.port();
        let ws_token = SecretString::random_hex(32)?;

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let expected_token = Arc::new(ws_token.clone());
        let conn_sem = Arc::new(Semaphore::new(MAX_PROXY_CONNS));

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
                                    warn!("Rejected non-loopback display WS peer: {peer}");
                                    continue;
                                }
                                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                    warn!("Display WS proxy reached max concurrent connections ({MAX_PROXY_CONNS}); shedding load.");
                                    continue;
                                };
                                let tok = Arc::clone(&expected_token);
                                let client_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_ws_client(stream, proxy_port, vnc_port, tok, client_shutdown).await {
                                        debug!("Display WS proxy session ended: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("Display WS proxy accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        let ticket = DisplaySessionTicket {
            vm_id: vm_id.to_string(),
            ws_url: format!(
                "ws://127.0.0.1:{proxy_port}/rfb?token={}",
                ws_token.expose()
            ),
            vnc_port,
            proxy_port,
            vnc_password: vnc_password.expose().to_string(),
            protocol: "rfb-3.8-ws".into(),
        };

        if let Some(prev) = self.proxies.lock().await.insert(
            vm_id.to_string(),
            ActiveProxy {
                proxy_port,
                vnc_port,
                ws_token,
                vnc_password,
                shutdown_tx,
            },
        ) {
            let _ = prev.shutdown_tx.send(true);
        }
        Ok(ticket)
    }

    pub async fn get_ticket(&self, vm_id: &str) -> Option<DisplaySessionTicket> {
        let guard = self.proxies.lock().await;
        guard.get(vm_id).map(|p| DisplaySessionTicket {
            vm_id: vm_id.to_string(),
            ws_url: format!(
                "ws://127.0.0.1:{}/rfb?token={}",
                p.proxy_port,
                p.ws_token.expose()
            ),
            vnc_port: p.vnc_port,
            proxy_port: p.proxy_port,
            vnc_password: p.vnc_password.expose().to_string(),
            protocol: "rfb-3.8-ws".into(),
        })
    }

    pub async fn stop_proxy(&self, vm_id: &str) {
        if let Some(active) = self.proxies.lock().await.remove(vm_id) {
            let _ = active.shutdown_tx.send(true);
        }
    }

    pub async fn stop_all(&self) {
        let drained: Vec<ActiveProxy> = self.proxies.lock().await.drain().map(|(_, v)| v).collect();
        for active in drained {
            let _ = active.shutdown_tx.send(true);
        }
    }
}

fn extract_unique_query_token(uri: &str) -> Option<&str> {
    let query = uri.split_once('?')?.1;
    let mut found: Option<&str> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" {
                if found.is_some() {
                    return None; // Reject duplicate token query parameter smuggling
                }
                found = Some(v);
            }
        }
    }
    found
}

fn is_allowed_ws_host(host: &str, proxy_port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{proxy_port}")
        || lower == format!("localhost:{proxy_port}")
        || lower == format!("[::1]:{proxy_port}")
}

fn is_allowed_ws_origin(origin: &str, proxy_port: u16) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower == "http://tauri.localhost"
        || lower == "https://tauri.localhost"
        || lower == "tauri://localhost"
        || lower == "http://localhost:1420"
        || lower == "http://127.0.0.1:1420"
        || lower == format!("http://127.0.0.1:{proxy_port}")
}

async fn handle_ws_client(
    stream: TcpStream,
    proxy_port: u16,
    vnc_port: u16,
    expected_token: Arc<SecretString>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), DisplayError> {
    let _ = stream.set_nodelay(true);

    let ws_cfg = WebSocketConfig {
        max_message_size: Some(MAX_WS_FRAME_BYTES),
        max_frame_size: Some(MAX_WS_FRAME_BYTES),
        ..WebSocketConfig::default()
    };

    let ws_stream = tokio::time::timeout(
        WS_HANDSHAKE_TIMEOUT,
        tokio_tungstenite::accept_hdr_async_with_config(
            stream,
            move |req: &Request, response: Response| -> Result<Response, ErrorResponse> {
                if req.uri().path() != "/rfb" {
                    let mut err_resp = ErrorResponse::new(Some("Invalid display endpoint".into()));
                    *err_resp.status_mut() = StatusCode::NOT_FOUND;
                    return Err(err_resp);
                }

                // Enforce strict loopback Host header against DNS rebinding
                let host_ok = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .map(|h| is_allowed_ws_host(h, proxy_port))
                    .unwrap_or(false);
                if !host_ok {
                    let mut err_resp = ErrorResponse::new(Some("Disallowed Host header".into()));
                    *err_resp.status_mut() = StatusCode::FORBIDDEN;
                    return Err(err_resp);
                }

                // Enforce strict Origin allowlist against Cross-Site WebSocket Hijacking (CSWSH)
                if let Some(origin_hdr) = req.headers().get("origin") {
                    let ok = origin_hdr
                        .to_str()
                        .map(|o| is_allowed_ws_origin(o, proxy_port))
                        .unwrap_or(false);
                    if !ok {
                        let mut err_resp =
                            ErrorResponse::new(Some("Cross-origin WebSocket rejected".into()));
                        *err_resp.status_mut() = StatusCode::FORBIDDEN;
                        return Err(err_resp);
                    }
                }

                let uri = req.uri().to_string();
                let provided = extract_unique_query_token(&uri).unwrap_or("");
                if !constant_time_eq(provided.as_bytes(), expected_token.expose().as_bytes()) {
                    let mut err_resp =
                        ErrorResponse::new(Some("Unauthorized display token".into()));
                    *err_resp.status_mut() = StatusCode::UNAUTHORIZED;
                    return Err(err_resp);
                }
                Ok(response)
            },
            Some(ws_cfg),
        ),
    )
    .await
    .map_err(|_| DisplayError::Proxy("WebSocket handshake timed out".into()))?
    .map_err(|e| DisplayError::Proxy(format!("WebSocket handshake rejected: {e}")))?;

    let vnc_stream = TcpStream::connect(("127.0.0.1", vnc_port))
        .await
        .map_err(|e| {
            DisplayError::Proxy(format!(
                "Failed to connect to local VNC 127.0.0.1:{vnc_port}: {e}"
            ))
        })?;
    let _ = vnc_stream.set_nodelay(true);

    let (mut ws_sink, mut ws_source) = ws_stream.split();
    let (mut tcp_read, mut tcp_write) = vnc_stream.into_split();

    let mut tcp_to_ws = tokio::spawn(async move {
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = ws_sink.send(Message::Close(None)).await;
                    break;
                }
                Ok(n) => {
                    if ws_sink
                        .send(Message::Binary(buf[..n].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut ws_to_tcp = tokio::spawn(async move {
        while let Some(msg) = ws_source.next().await {
            match msg {
                Ok(Message::Binary(data)) => {
                    if tcp_write.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Close(_)) => break,
                Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });

    tokio::select! {
        _ = &mut tcp_to_ws => {
            ws_to_tcp.abort();
        }
        _ = &mut ws_to_tcp => {
            tcp_to_ws.abort();
        }
        res = shutdown_rx.changed() => {
            if res.is_err() || *shutdown_rx.borrow() {
                tcp_to_ws.abort();
                ws_to_tcp.abort();
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn proxy_rejects_bad_token_and_relays_valid_rfb_bytes() {
        // Spin up a tiny mock RFB server on loopback
        let mock_vnc = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let vnc_port = mock_vnc.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = mock_vnc.accept().await {
                s.write_all(b"RFB 003.008\n").await.unwrap();
                let mut client_ver = [0u8; 12];
                if s.read_exact(&mut client_ver).await.is_ok() {
                    s.write_all(&[1u8, 1u8]).await.unwrap(); // 1 security type: None
                }
            }
        });

        let mgr = DisplayProxyManager::new();
        let ticket = mgr
            .start_proxy("vm-test", vnc_port, SecretString::new("pass1234"))
            .await
            .unwrap();

        // Wrong token must be rejected
        let bad_url = format!("ws://127.0.0.1:{}/rfb?token=wrong", ticket.proxy_port);
        assert!(tokio_tungstenite::connect_async(&bad_url).await.is_err());

        // Valid token receives mock RFB greeting and relays client handshake
        let (mut ws, _) = tokio_tungstenite::connect_async(&ticket.ws_url)
            .await
            .unwrap();
        let greeting = ws.next().await.unwrap().unwrap();
        assert_eq!(greeting.into_data(), b"RFB 003.008\n");

        ws.send(Message::Binary(b"RFB 003.008\n".to_vec()))
            .await
            .unwrap();
        let sec = ws.next().await.unwrap().unwrap();
        assert_eq!(sec.into_data(), vec![1u8, 1u8]);

        mgr.stop_proxy("vm-test").await;
    }
}
