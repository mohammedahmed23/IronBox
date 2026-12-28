use std::time::Duration;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::error::BackendError;

/// Maximum single QGA JSON response line accepted from an untrusted guest (1 MiB).
const MAX_QGA_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuestAgentSnapshot {
    pub connected: bool,
    pub hostname: Option<String>,
    pub os_pretty_name: Option<String>,
    pub ip_addresses: Vec<String>,
}

/// Reads a single `\n`-terminated line from an untrusted async buffered stream, enforcing a
/// strict upper byte limit to prevent guest-triggered memory exhaustion (OOM DoS).
async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, BackendError> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| BackendError::Qmp(format!("QGA read failed: {e}")))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Err(BackendError::Qmp("QGA closed".into()));
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                return Err(BackendError::Qmp(format!(
                    "QGA response exceeded {max_bytes}-byte safety limit"
                )));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len() + len > max_bytes {
            return Err(BackendError::Qmp(format!(
                "QGA response exceeded {max_bytes}-byte safety limit"
            )));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

async fn qga_call(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    command: &str,
    arguments: Option<Value>,
    timeout: Duration,
) -> Result<Value, BackendError> {
    let payload = match arguments {
        Some(args) => json!({ "execute": command, "arguments": args }),
        None => json!({ "execute": command }),
    };
    let mut wire = serde_json::to_string(&payload)
        .map_err(|e| BackendError::Qmp(format!("QGA serialize failed: {e}")))?;
    wire.push('\n');
    writer
        .write_all(wire.as_bytes())
        .await
        .map_err(|e| BackendError::Qmp(format!("QGA write failed: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| BackendError::Qmp(format!("QGA flush failed: {e}")))?;

    let line = tokio::time::timeout(timeout, read_bounded_line(reader, MAX_QGA_LINE_BYTES))
        .await
        .map_err(|_| BackendError::Qmp("QGA timeout".into()))??;
    let clean = line.trim_start_matches('\u{00ff}').trim();
    let val: Value = serde_json::from_str(clean)
        .map_err(|e| BackendError::Qmp(format!("QGA invalid JSON: {e}")))?;
    if let Some(err) = val.get("error") {
        return Err(BackendError::Qmp(format!("QGA error: {err}")));
    }
    Ok(val.get("return").cloned().unwrap_or(Value::Null))
}

/// Queries live guest OS metadata and IP addresses from `qemu-guest-agent` over `127.0.0.1`.
/// Returns `connected: false` cleanly if the guest does not have `qemu-guest-agent` running.
pub async fn query_guest_agent(qga_port: u16) -> GuestAgentSnapshot {
    let Ok(Ok(stream)) = tokio::time::timeout(
        Duration::from_millis(350),
        TcpStream::connect(("127.0.0.1", qga_port)),
    )
    .await
    else {
        return GuestAgentSnapshot::default();
    };
    let _ = stream.set_nodelay(true);
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let poll_timeout = Duration::from_millis(650);

    // Sync & ping
    let sync_id: u32 = 12345;
    if qga_call(
        &mut reader,
        &mut w,
        "guest-sync",
        Some(json!({ "id": sync_id })),
        poll_timeout,
    )
    .await
    .is_err()
    {
        return GuestAgentSnapshot::default();
    }

    let mut snap = GuestAgentSnapshot {
        connected: true,
        hostname: None,
        os_pretty_name: None,
        ip_addresses: Vec::new(),
    };

    if let Ok(h) = qga_call(
        &mut reader,
        &mut w,
        "guest-get-host-name",
        None,
        poll_timeout,
    )
    .await
    {
        snap.hostname = h
            .get("host-name")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
    }

    if let Ok(os) = qga_call(&mut reader, &mut w, "guest-get-osinfo", None, poll_timeout).await {
        snap.os_pretty_name = os
            .get("pretty-name")
            .or_else(|| os.get("name"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
    }

    if let Ok(ifaces) = qga_call(
        &mut reader,
        &mut w,
        "guest-network-get-interfaces",
        None,
        poll_timeout,
    )
    .await
    {
        if let Some(arr) = ifaces.as_array() {
            for iface in arr {
                let name = iface.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if name == "lo" || name.starts_with("Loopback") {
                    continue;
                }
                if let Some(addrs) = iface.get("ip-addresses").and_then(|v| v.as_array()) {
                    for addr in addrs {
                        let ip_type = addr
                            .get("ip-address-type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if ip_type == "ipv4" {
                            if let Some(ip) = addr.get("ip-address").and_then(|v| v.as_str()) {
                                if !ip.starts_with("127.") {
                                    snap.ip_addresses.push(ip.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    snap
}

/// Pushes a file directly into the guest filesystem via `qemu-guest-agent` (`guest-file-open` /
/// `guest-file-write` / `guest-file-close`).
pub async fn push_file_via_guest_agent(
    qga_port: u16,
    guest_path: &str,
    data: &[u8],
) -> Result<usize, BackendError> {
    if guest_path.is_empty() || guest_path.contains('\0') {
        return Err(BackendError::Qmp("Invalid guest destination path".into()));
    }
    let stream = tokio::time::timeout(
        Duration::from_millis(600),
        TcpStream::connect(("127.0.0.1", qga_port)),
    )
    .await
    .map_err(|_| BackendError::Qmp("Timed out connecting to QEMU Guest Agent.".into()))?
    .map_err(|e| BackendError::Qmp(format!("QEMU Guest Agent unavailable: {e}")))?;

    let _ = stream.set_nodelay(true);
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let io_timeout = Duration::from_secs(3);

    let _ = qga_call(
        &mut reader,
        &mut w,
        "guest-sync",
        Some(json!({ "id": 777 })),
        io_timeout,
    )
    .await?;
    let handle = qga_call(
        &mut reader,
        &mut w,
        "guest-file-open",
        Some(json!({ "path": guest_path, "mode": "wb" })),
        io_timeout,
    )
    .await?
    .as_i64()
    .ok_or_else(|| BackendError::Qmp("QGA guest-file-open did not return a file handle".into()))?;

    let mut written = 0usize;
    let b64 = base64::engine::general_purpose::STANDARD;
    for chunk in data.chunks(48 * 1024) {
        let encoded = b64.encode(chunk);
        let res = qga_call(
            &mut reader,
            &mut w,
            "guest-file-write",
            Some(json!({ "handle": handle, "buf-b64": encoded })),
            io_timeout,
        )
        .await;
        if let Err(e) = res {
            let _ = qga_call(
                &mut reader,
                &mut w,
                "guest-file-close",
                Some(json!({ "handle": handle })),
                io_timeout,
            )
            .await;
            return Err(e);
        }
        written += chunk.len();
    }

    let _ = qga_call(
        &mut reader,
        &mut w,
        "guest-file-close",
        Some(json!({ "handle": handle })),
        io_timeout,
    )
    .await?;
    Ok(written)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn bounded_line_reader_rejects_oversized_guest_payload() {
        let huge = vec![b'A'; 4096];
        let mut reader = BufReader::new(Cursor::new(huge));
        let err = read_bounded_line(&mut reader, 1024).await.unwrap_err();
        assert!(err.to_string().contains("safety limit"));
    }

    #[tokio::test]
    async fn bounded_line_reader_accepts_normal_json_line() {
        let payload = b"{\"return\":12345}\n{\"return\":{}}\n".to_vec();
        let mut reader = BufReader::new(Cursor::new(payload));
        let first = read_bounded_line(&mut reader, 1024).await.unwrap();
        assert_eq!(first.trim(), "{\"return\":12345}");
        let second = read_bounded_line(&mut reader, 1024).await.unwrap();
        assert_eq!(second.trim(), "{\"return\":{}}");
    }
}
