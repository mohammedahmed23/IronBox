use std::time::Duration;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::error::BackendError;

/// Maximum single QGA JSON response line accepted from an untrusted guest (1 MiB).
const MAX_QGA_LINE_BYTES: usize = 1024 * 1024;
const MAX_QGA_TELEMETRY_STR_LEN: usize = 255;
const MAX_QGA_IP_ADDRS: usize = 16;

fn random_sync_id() -> u32 {
    if let Ok(tok) = vm_security::SecretString::random_hex(4) {
        if let Ok(v) = u32::from_str_radix(tok.expose(), 16) {
            let masked = v & 0x7fff_ffff;
            if masked > 0 {
                return masked;
            }
        }
    }
    12345
}

async fn qga_sync(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    timeout: Duration,
) -> Result<(), BackendError> {
    let sync_id = random_sync_id();
    let payload = json!({ "execute": "guest-sync", "arguments": { "id": sync_id } });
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

    // Drain up to 8 stale buffered frames until the exact matching sync_id returns.
    for _ in 0..8 {
        let line = tokio::time::timeout(timeout, read_bounded_line(reader, MAX_QGA_LINE_BYTES))
            .await
            .map_err(|_| BackendError::Qmp("QGA sync timeout".into()))??;
        let clean = line.trim_start_matches('\u{00ff}').trim();
        if let Ok(val) = serde_json::from_str::<Value>(clean) {
            if val.get("return").and_then(|v| v.as_u64()) == Some(u64::from(sync_id)) {
                return Ok(());
            }
        }
    }
    Err(BackendError::Qmp(
        "QGA guest-sync did not echo expected synchronization token".into(),
    ))
}

fn sanitize_telemetry_str(raw: &str) -> Option<String> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_QGA_TELEMETRY_STR_LEN)
        .collect();
    let trimmed = clean.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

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

    // Sync & verify exact echo token so stale buffered guest frames cannot desync replies
    if qga_sync(&mut reader, &mut w, poll_timeout).await.is_err() {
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
            .and_then(sanitize_telemetry_str);
    }

    if let Ok(os) = qga_call(&mut reader, &mut w, "guest-get-osinfo", None, poll_timeout).await {
        snap.os_pretty_name = os
            .get("pretty-name")
            .or_else(|| os.get("name"))
            .and_then(|v| v.as_str())
            .and_then(sanitize_telemetry_str);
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
            'outer: for iface in arr {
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
                            if let Some(ip_str) = addr.get("ip-address").and_then(|v| v.as_str()) {
                                if let Ok(parsed) = ip_str.parse::<std::net::Ipv4Addr>() {
                                    if !parsed.is_loopback() {
                                        let normalized = parsed.to_string();
                                        if !snap.ip_addresses.contains(&normalized) {
                                            snap.ip_addresses.push(normalized);
                                            if snap.ip_addresses.len() >= MAX_QGA_IP_ADDRS {
                                                break 'outer;
                                            }
                                        }
                                    }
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
    if guest_path.is_empty() || guest_path.chars().any(|c| c.is_control()) {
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

    qga_sync(&mut reader, &mut w, io_timeout).await?;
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
        match res {
            Ok(ret) => {
                let count = ret.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if count != chunk.len() {
                    let _ = qga_call(
                        &mut reader,
                        &mut w,
                        "guest-file-close",
                        Some(json!({ "handle": handle })),
                        io_timeout,
                    )
                    .await;
                    return Err(BackendError::Qmp(format!(
                        "QGA short write ({count}/{} bytes)",
                        chunk.len()
                    )));
                }
                written += count;
            }
            Err(e) => {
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
        }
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

/// Triggers an X11 RandR resolution apply inside a Linux guest (such as Kali XFCE, Parrot,
/// Debian XFCE, or Arch X11) via `qemu-guest-agent` `guest-exec`.
///
/// Security: `width` and `height` are strictly typed integers clamped to `[640..=5120]` ×
/// `[480..=2880]`, aligned to 8px/2px EDID boundaries, and passed strictly as positional
/// argv parameters to a constant script (zero user string interpolation).
pub async fn apply_linux_resolution_via_guest_agent(
    qga_port: u16,
    width: u32,
    height: u32,
) -> Result<String, BackendError> {
    let w = ((width / 8) * 8).clamp(640, 5120);
    let h = ((height / 2) * 2).clamp(480, 2880);

    let stream = tokio::time::timeout(
        Duration::from_millis(600),
        TcpStream::connect(("127.0.0.1", qga_port)),
    )
    .await
    .map_err(|_| BackendError::Qmp("Timed out connecting to QEMU Guest Agent.".into()))?
    .map_err(|e| BackendError::Qmp(format!("QEMU Guest Agent unavailable: {e}")))?;

    let _ = stream.set_nodelay(true);
    let (r, mut w_half) = stream.into_split();
    let mut reader = BufReader::new(r);
    let io_timeout = Duration::from_secs(3);

    qga_sync(&mut reader, &mut w_half, io_timeout).await?;

    // Constant POSIX sh helper: locates active X11 displays, applies virtio-gpu's newly updated
    // EDID preferred mode (or adds a CVT custom mode if needed) via xrandr without touching Wayland.
    const LINUX_XRANDR_SCRIPT: &str = r#"
W="$1"
H="$2"
command -v xrandr >/dev/null 2>&1 || exit 0
APPLIED=0
for sock in /tmp/.X11-unix/X*; do
  [ -S "$sock" ] || continue
  DISP=":${sock##*X}"
  XAUTH=""
  for proc_env in /proc/[0-9]*/environ; do
    [ -r "$proc_env" ] || continue
    if tr '\0' '\n' < "$proc_env" 2>/dev/null | grep -qx "DISPLAY=$DISP"; then
      CAND=$(tr '\0' '\n' < "$proc_env" 2>/dev/null | sed -n 's/^XAUTHORITY=//p' | head -n1)
      if [ -n "$CAND" ] && [ -r "$CAND" ]; then
        XAUTH="$CAND"
        break
      fi
    fi
  done
  if [ -z "$XAUTH" ]; then
    for f in /home/*/.Xauthority /root/.Xauthority /run/user/*/gdm/Xauthority /var/run/lightdm/root/"$DISP"; do
      [ -r "$f" ] && XAUTH="$f" && break
    done
  fi
  export DISPLAY="$DISP"
  [ -n "$XAUTH" ] && export XAUTHORITY="$XAUTH"
  Q=$(xrandr --query 2>/dev/null) || continue
  OUT=$(printf '%s\n' "$Q" | awk '/ connected/{print $1; exit}')
  [ -n "$OUT" ] || continue
  # Refresh connector EDID modes first (`--auto` adopts QEMU virtio-vga's new preferred EDID mode)
  xrandr --output "$OUT" --auto >/dev/null 2>&1 || true
  Q=$(xrandr --query 2>/dev/null) || continue
  TARGET="${W}x${H}"
  if printf '%s\n' "$Q" | grep -q " ${TARGET} "; then
    xrandr --output "$OUT" --mode "$TARGET" >/dev/null 2>&1 && APPLIED=1
  elif command -v cvt >/dev/null 2>&1; then
    LINE=$(cvt "$W" "$H" 60 2>/dev/null | awk '/Modeline/{sub(/^.*Modeline /,""); print; exit}')
    if [ -n "$LINE" ]; then
      MNAME="IB_${W}x${H}"
      TIMINGS=$(printf '%s\n' "$LINE" | sed 's/^"[^"]*"[[:space:]]*//')
      xrandr --newmode "$MNAME" $TIMINGS >/dev/null 2>&1 || true
      xrandr --addmode "$OUT" "$MNAME" >/dev/null 2>&1 || true
      xrandr --output "$OUT" --mode "$MNAME" >/dev/null 2>&1 && APPLIED=1
    fi
  fi
done
printf 'applied=%s target=%sx%s\n' "$APPLIED" "$W" "$H"
"#;

    let exec_ret = qga_call(
        &mut reader,
        &mut w_half,
        "guest-exec",
        Some(json!({
            "path": "/bin/sh",
            "arg": ["-c", LINUX_XRANDR_SCRIPT, "ironbox-resize", w.to_string(), h.to_string()],
            "capture-output": true
        })),
        io_timeout,
    )
    .await?;

    let pid = exec_ret
        .get("pid")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| BackendError::Qmp("QGA guest-exec did not return a PID".into()))?;

    // Wait briefly (up to 2s) for xrandr helper to finish cleanly
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Ok(st) = qga_call(
            &mut reader,
            &mut w_half,
            "guest-exec-status",
            Some(json!({ "pid": pid })),
            io_timeout,
        )
        .await
        {
            if st.get("exited").and_then(|v| v.as_bool()).unwrap_or(false) {
                let out_str = st
                    .get("out-data")
                    .and_then(|v| v.as_str())
                    .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
                    .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
                    .unwrap_or_default();
                return Ok(if out_str.is_empty() {
                    format!("Requested {w}x{h} via QGA X11 helper")
                } else {
                    out_str
                });
            }
        }
    }

    Ok(format!("Triggered QGA X11 resolution sync for {w}x{h}"))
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
