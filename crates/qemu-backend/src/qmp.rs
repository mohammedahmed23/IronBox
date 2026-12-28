use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use vm_security::SecretString;

use crate::error::BackendError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QmpStatus {
    pub running: bool,
    pub status: String,
    pub singlestep: bool,
}

struct QmpConn {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

/// Async QEMU Machine Protocol (QMP 1.0) JSON-RPC client bound strictly to `127.0.0.1`.
pub struct QmpClient {
    port: u16,
    conn: Mutex<QmpConn>,
}

impl QmpClient {
    /// Connects to QEMU's local QMP TCP socket with bounded retries during VM startup,
    /// consumes the QMP greeting banner, and completes `qmp_capabilities` negotiation.
    pub async fn connect_loopback(port: u16, timeout: Duration) -> Result<Self, BackendError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let stream = loop {
            match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(s) => break s,
                Err(e) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(BackendError::Qmp(format!(
                            "Timed out connecting to QMP on 127.0.0.1:{port}: {e}"
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let (r, w) = stream.into_split();
        let mut conn = QmpConn {
            reader: BufReader::new(r),
            writer: w,
        };

        // 1. Read QMP greeting banner: `{"QMP": {"version": ..., "capabilities": [...]}}`
        let greeting = Self::read_json_line(&mut conn, Duration::from_secs(5)).await?;
        if greeting.get("QMP").is_none() {
            return Err(BackendError::Qmp(format!(
                "Unexpected QMP greeting payload: {greeting}"
            )));
        }

        let client = Self {
            port,
            conn: Mutex::new(conn),
        };

        // 2. Negotiate capabilities to leave negotiation mode and enter command mode.
        let _ = client.execute("qmp_capabilities", None).await?;
        Ok(client)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    async fn read_json_line(conn: &mut QmpConn, timeout: Duration) -> Result<Value, BackendError> {
        const MAX_QMP_LINE_BYTES: usize = 4 * 1024 * 1024;
        let line = tokio::time::timeout(timeout, async {
            let mut buf = Vec::with_capacity(512);
            loop {
                let available = conn
                    .reader
                    .fill_buf()
                    .await
                    .map_err(|e| BackendError::Qmp(format!("QMP read failed: {e}")))?;
                if available.is_empty() {
                    if buf.is_empty() {
                        return Err(BackendError::Qmp("QMP connection closed by QEMU".into()));
                    }
                    break;
                }
                if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                    let take = pos + 1;
                    if buf.len() + take > MAX_QMP_LINE_BYTES {
                        return Err(BackendError::Qmp(
                            "QMP message exceeded 4 MiB safety limit".into(),
                        ));
                    }
                    buf.extend_from_slice(&available[..take]);
                    conn.reader.consume(take);
                    break;
                }
                let len = available.len();
                if buf.len() + len > MAX_QMP_LINE_BYTES {
                    return Err(BackendError::Qmp(
                        "QMP message exceeded 4 MiB safety limit".into(),
                    ));
                }
                buf.extend_from_slice(available);
                conn.reader.consume(len);
            }
            Ok::<String, BackendError>(String::from_utf8_lossy(&buf).into_owned())
        })
        .await
        .map_err(|_| BackendError::Qmp("Timed out waiting for QMP response".into()))??;

        serde_json::from_str(line.trim())
            .map_err(|e| BackendError::Qmp(format!("Invalid QMP JSON '{}': {e}", line.trim())))
    }

    /// Sends a single QMP command and waits for its matching `return` or `error` frame,
    /// transparently skipping asynchronous QEMU `event` notifications.
    pub async fn execute(
        &self,
        command: &str,
        arguments: Option<Value>,
    ) -> Result<Value, BackendError> {
        let mut conn = self.conn.lock().await;
        let payload = match arguments {
            Some(args) => json!({ "execute": command, "arguments": args }),
            None => json!({ "execute": command }),
        };
        let mut wire = serde_json::to_string(&payload)
            .map_err(|e| BackendError::Qmp(format!("Serialize QMP command failed: {e}")))?;
        wire.push('\n');

        conn.writer
            .write_all(wire.as_bytes())
            .await
            .map_err(|e| BackendError::Qmp(format!("Write QMP command failed: {e}")))?;
        conn.writer
            .flush()
            .await
            .map_err(|e| BackendError::Qmp(format!("Flush QMP command failed: {e}")))?;

        for _ in 0..64 {
            let msg = Self::read_json_line(&mut conn, Duration::from_secs(10)).await?;
            if msg.get("event").is_some() {
                continue;
            }
            if let Some(err) = msg.get("error") {
                let desc = err
                    .get("desc")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown QMP error");
                let class = err
                    .get("class")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GenericError");
                return Err(BackendError::Qmp(format!("{command} -> {class}: {desc}")));
            }
            if let Some(ret) = msg.get("return") {
                return Ok(ret.clone());
            }
        }
        Err(BackendError::Qmp(format!(
            "Exceeded event skip limit awaiting response for '{command}'"
        )))
    }

    pub async fn query_status(&self) -> Result<QmpStatus, BackendError> {
        let ret = self.execute("query-status", None).await?;
        Ok(QmpStatus {
            running: ret
                .get("running")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            status: ret
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string(),
            singlestep: ret
                .get("singlestep")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        })
    }

    /// Sets the per-session VNC password dynamically via QMP so it is never exposed on argv.
    pub async fn set_vnc_password(&self, password: &SecretString) -> Result<(), BackendError> {
        let _ = self
            .execute(
                "set_password",
                Some(json!({
                    "protocol": "vnc",
                    "password": password.expose(),
                })),
            )
            .await?;
        Ok(())
    }

    /// Sets the per-session SPICE ticket password dynamically via QMP so SPICE never runs unauthenticated.
    pub async fn set_spice_password(&self, password: &SecretString) -> Result<(), BackendError> {
        let _ = self
            .execute(
                "set_password",
                Some(json!({
                    "protocol": "spice",
                    "password": password.expose(),
                })),
            )
            .await?;
        Ok(())
    }

    /// Sends an ACPI power button signal for graceful guest OS shutdown.
    pub async fn system_powerdown(&self) -> Result<(), BackendError> {
        let _ = self.execute("system_powerdown", None).await?;
        Ok(())
    }

    /// Resets the VM cleanly.
    pub async fn system_reset(&self) -> Result<(), BackendError> {
        let _ = self.execute("system_reset", None).await?;
        Ok(())
    }

    /// Pauses (freezes) vCPU execution in RAM without powering off the VM.
    pub async fn stop(&self) -> Result<(), BackendError> {
        let _ = self.execute("stop", None).await?;
        Ok(())
    }

    /// Resumes a paused VM cleanly.
    pub async fn cont(&self) -> Result<(), BackendError> {
        let _ = self.execute("cont", None).await?;
        Ok(())
    }

    /// Live hot-plugs a host USB device onto the guest's XHCI controller (`xhci.0`).
    pub async fn attach_usb_host(
        &self,
        device_id: &str,
        vendor_id_hex: &str,
        product_id_hex: &str,
    ) -> Result<(), BackendError> {
        let vid = u16::from_str_radix(vendor_id_hex, 16)
            .map_err(|e| BackendError::Qmp(format!("Invalid USB vendor ID: {e}")))?;
        let pid = u16::from_str_radix(product_id_hex, 16)
            .map_err(|e| BackendError::Qmp(format!("Invalid USB product ID: {e}")))?;
        let _ = self
            .execute(
                "device_add",
                Some(json!({
                    "driver": "usb-host",
                    "bus": "xhci.0",
                    "id": device_id,
                    "vendorid": vid,
                    "productid": pid,
                })),
            )
            .await?;
        Ok(())
    }

    /// Live detaches a previously hot-plugged host USB device.
    pub async fn detach_usb_host(&self, device_id: &str) -> Result<(), BackendError> {
        let _ = self
            .execute("device_del", Some(json!({ "id": device_id })))
            .await?;
        Ok(())
    }

    /// Instructs QEMU to exit cleanly.
    pub async fn quit(&self) -> Result<(), BackendError> {
        let _ = self.execute("quit", None).await?;
        Ok(())
    }

    /// Ejects the media currently inserted into the optical drive (`cdrom0_dev`).
    pub async fn eject_cdrom(&self, qom_device_id: &str) -> Result<(), BackendError> {
        let res = self
            .execute(
                "blockdev-open-tray",
                Some(json!({ "id": qom_device_id, "force": true })),
            )
            .await;
        if res.is_ok() {
            let _ = self
                .execute(
                    "blockdev-remove-medium",
                    Some(json!({ "id": qom_device_id })),
                )
                .await;
            return Ok(());
        }
        // Fallback to legacy `eject` for older QEMU versions
        let _ = self
            .execute("eject", Some(json!({ "id": qom_device_id, "force": true })))
            .await?;
        Ok(())
    }

    /// Replaces the ISO image inside the live CD-ROM drive without rebooting the guest.
    pub async fn change_cdrom_iso(
        &self,
        qom_device_id: &str,
        iso_path: &Path,
    ) -> Result<(), BackendError> {
        let _ = self
            .execute(
                "blockdev-change-medium",
                Some(json!({
                    "id": qom_device_id,
                    "filename": iso_path.to_string_lossy(),
                    "format": "raw",
                    "read-only-mode": "retain"
                })),
            )
            .await?;
        Ok(())
    }

    /// Sends a simultaneous keyboard chord (e.g. `["ctrl", "alt", "delete"]`) to the guest.
    pub async fn send_key_combo(&self, qcodes: &[&str]) -> Result<(), BackendError> {
        let keys: Vec<Value> = qcodes
            .iter()
            .map(|k| json!({ "type": "qcode", "data": k }))
            .collect();
        let _ = self
            .execute("send-key", Some(json!({ "keys": keys, "hold-time": 50 })))
            .await?;
        Ok(())
    }

    /// Captures a framebuffer screenshot via QEMU `screendump`.
    pub async fn screendump(&self, output_path: &Path) -> Result<(), BackendError> {
        let _ = self
            .execute(
                "screendump",
                Some(json!({
                    "filename": output_path.to_string_lossy(),
                    "format": "png"
                })),
            )
            .await?;
        Ok(())
    }

    /// Executes an HMP command via QMP (used exclusively for validated `savevm`/`loadvm`/`delvm`).
    pub async fn human_monitor_command(&self, command_line: &str) -> Result<String, BackendError> {
        let ret = self
            .execute(
                "human-monitor-command",
                Some(json!({ "command-line": command_line })),
            )
            .await?;
        Ok(ret.as_str().unwrap_or("").to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn qmp_client_handshakes_skips_events_and_queries_status() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);

            w.write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":9,\"minor\":2,\"micro\":0}},\"capabilities\":[]}}\r\n")
                .await
                .unwrap();

            let mut line = String::new();
            // qmp_capabilities
            reader.read_line(&mut line).await.unwrap();
            w.write_all(b"{\"return\":{}}\r\n").await.unwrap();
            line.clear();

            // query-status -> emit an async event first, then return payload
            reader.read_line(&mut line).await.unwrap();
            w.write_all(
                b"{\"event\":\"RESUME\",\"timestamp\":{\"seconds\":1,\"microseconds\":0}}\r\n",
            )
            .await
            .unwrap();
            w.write_all(
                b"{\"return\":{\"running\":true,\"singlestep\":false,\"status\":\"running\"}}\r\n",
            )
            .await
            .unwrap();
        });

        let client = QmpClient::connect_loopback(port, Duration::from_secs(2))
            .await
            .unwrap();
        let status = client.query_status().await.unwrap();
        assert!(status.running);
        assert_eq!(status.status, "running");
    }
}
