use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};
use vm_security::{constant_time_eq, ensure_loopback_ip, SecretString};

use crate::error::DisplayError;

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

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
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
                                let tok = Arc::clone(&expected_token);
                                tokio::spawn(async move {
                                    if let Err(e) = handle_ws_client(stream, vnc_port, tok).await {
                                        debug!("Display WS proxy session ended: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("Display WS proxy accept error: {e}");
                                break;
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

        self.proxies.lock().await.insert(
            vm_id.to_string(),
            ActiveProxy {
                proxy_port,
                vnc_port,
                ws_token,
                vnc_password,
                shutdown_tx,
            },
        );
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
}

fn extract_query_token(uri: &str) -> Option<&str> {
    let query = uri.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" {
                return Some(v);
            }
        }
    }
    None
}

async fn handle_ws_client(
    stream: TcpStream,
    vnc_port: u16,
    expected_token: Arc<SecretString>,
) -> Result<(), DisplayError> {
    let _ = stream.set_nodelay(true);

    let ws_stream = tokio_tungstenite::accept_hdr_async(
        stream,
        move |req: &Request, response: Response| -> Result<Response, ErrorResponse> {
            let uri = req.uri().to_string();
            let provided = extract_query_token(&uri).unwrap_or("");
            if !constant_time_eq(provided.as_bytes(), expected_token.expose().as_bytes()) {
                let mut err_resp = ErrorResponse::new(Some("Unauthorized display token".into()));
                *err_resp.status_mut() = StatusCode::UNAUTHORIZED;
                return Err(err_resp);
            }
            Ok(response)
        },
    )
    .await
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
