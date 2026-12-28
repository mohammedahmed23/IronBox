use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, warn};
use vm_core::SharedFolderConfig;
use vm_security::{constant_time_eq, ensure_loopback_ip, validate_path_within_root, SecretString};

use crate::error::NetworkError;

const MAX_UPLOAD_BYTES: usize = 256 * 1024 * 1024; // 256 MiB per single HTTP PUT/POST
const MAX_CONCURRENT_CONNS: usize = 64;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);
const UPLOAD_TOTAL_TIMEOUT: Duration = Duration::from_secs(120);
const AUTH_FAILURE_DELAY: Duration = Duration::from_millis(50);
const SHARE_USERNAME: &str = "ironbox";

const COMMON_SECURITY_HEADERS: &str = "\
X-Content-Type-Options: nosniff\r\n\
X-Frame-Options: DENY\r\n\
Cross-Origin-Resource-Policy: same-origin\r\n\
Referrer-Policy: no-referrer\r\n\
Cache-Control: no-store\r\n";

/// Authenticated per-VM shared folder session ticket returned over trusted local Tauri IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareSessionTicket {
    pub vm_id: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub http_url: String,
    pub webdav_url: String,
    pub windows_mount_cmd: String,
}

struct ShareAuthContext {
    port: u16,
    username: String,
    password: SecretString,
    folders: Vec<SharedFolderConfig>,
}

struct ActiveShareServer {
    port: u16,
    username: String,
    password: SecretString,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

/// Embedded pure-Rust loopback HTTP + WebDAV (RFC 4918) Host <-> Guest Shared Folder server.
///
/// Security model:
/// - Listens strictly on `127.0.0.1:<ephemeral_port>` (reachable from QEMU NAT guests at `http://10.0.2.2:<port>/`)
/// - Enforces mandatory per-VM 128-bit CSPRNG session authentication (`Authorization: Basic` or `Bearer`)
///   validated in constant time across ALL HTTP methods so other local processes or guests cannot access shares
/// - Enforces strict `Host` header validation against DNS rebinding and strict `Origin` + `Sec-Fetch-Site`
///   validation against cross-origin browser CSRF / drive-by localhost attacks
/// - Applies strict `CSP` sandboxing and `Content-Disposition: attachment` on active web file downloads
/// - Jails every requested path strictly inside the configured host share root via canonical validation
/// - Enforces `read_only` shares strictly (`403 Forbidden` on PUT/POST/MKCOL/DELETE)
#[derive(Default)]
pub struct SharedFolderServerManager {
    servers: Mutex<HashMap<String, ActiveShareServer>>,
}

impl SharedFolderServerManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn start_for_vm(
        &self,
        vm_id: &str,
        folders: Vec<SharedFolderConfig>,
    ) -> Result<ShareSessionTicket, NetworkError> {
        self.stop_for_vm(vm_id).await;

        let bind_ip = ensure_loopback_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))?;
        let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).await?;
        let port = listener.local_addr()?.port();
        let username = SHARE_USERNAME.to_string();
        let password = SecretString::random_hex(16)?;

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let ctx = Arc::new(ShareAuthContext {
            port,
            username: username.clone(),
            password: password.clone(),
            folders,
        });
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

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
                                    warn!("Rejected non-loopback shared folder peer: {peer}");
                                    continue;
                                }
                                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                    warn!("Shared folder server reached max concurrent connections ({MAX_CONCURRENT_CONNS}); shedding load.");
                                    continue;
                                };
                                let c = Arc::clone(&ctx);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_http_connection(stream, c).await {
                                        debug!("Shared folder HTTP connection closed: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("Shared folder accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        let ticket = build_share_ticket(vm_id, port, &username, &password);
        if let Some(prev) = self.servers.lock().await.insert(
            vm_id.to_string(),
            ActiveShareServer {
                port,
                username,
                password,
                shutdown_tx,
            },
        ) {
            let _ = prev.shutdown_tx.send(true);
        }
        Ok(ticket)
    }

    pub async fn port_of(&self, vm_id: &str) -> Option<u16> {
        self.servers.lock().await.get(vm_id).map(|s| s.port)
    }

    pub async fn get_ticket(&self, vm_id: &str) -> Option<ShareSessionTicket> {
        let guard = self.servers.lock().await;
        guard
            .get(vm_id)
            .map(|s| build_share_ticket(vm_id, s.port, &s.username, &s.password))
    }

    pub async fn stop_for_vm(&self, vm_id: &str) {
        if let Some(srv) = self.servers.lock().await.remove(vm_id) {
            let _ = srv.shutdown_tx.send(true);
        }
    }

    pub async fn stop_all(&self) {
        let drained: Vec<ActiveShareServer> =
            self.servers.lock().await.drain().map(|(_, s)| s).collect();
        for srv in drained {
            let _ = srv.shutdown_tx.send(true);
        }
    }
}

fn build_share_ticket(
    vm_id: &str,
    port: u16,
    username: &str,
    password: &SecretString,
) -> ShareSessionTicket {
    let pw = password.expose();
    ShareSessionTicket {
        vm_id: vm_id.to_string(),
        port,
        username: username.to_string(),
        password: pw.to_string(),
        http_url: format!("http://10.0.2.2:{port}/"),
        webdav_url: format!("dav://{username}@10.0.2.2:{port}/dropzone"),
        windows_mount_cmd: format!(
            "net use Z: http://10.0.2.2:{port}\\dropzone /user:{username} {pw}"
        ),
    }
}

/// Validates the HTTP `Host` header strictly against loopback & QEMU SLIRP gateway hosts
/// to prevent DNS-rebinding attacks from external hostnames pointing at `127.0.0.1`.
fn is_allowed_host_header(host: &str, port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{port}")
        || lower == "127.0.0.1"
        || lower == format!("localhost:{port}")
        || lower == "localhost"
        || lower == format!("10.0.2.2:{port}")
        || lower == "10.0.2.2"
        || lower == format!("[::1]:{port}")
        || lower == "[::1]"
}

/// Validates browser `Origin` headers strictly to the exact bound loopback/SLIRP origin
/// so cross-origin web pages (including `Origin: null` and other localhost ports) are blocked.
fn is_allowed_origin_header(origin: &str, port: u16) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower == format!("http://127.0.0.1:{port}")
        || lower == format!("http://localhost:{port}")
        || lower == format!("http://10.0.2.2:{port}")
        || lower == format!("http://[::1]:{port}")
}

/// Validates browser Fetch Metadata `Sec-Fetch-Site` header to reject cross-site & same-site
/// drive-by requests from other origins/ports.
fn is_allowed_sec_fetch_site(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    lower == "same-origin" || lower == "none"
}

/// Verifies per-VM session authentication via RFC 7617 `Authorization: Basic` or
/// `Authorization: Bearer` using constant-time byte comparison.
fn verify_authorization(
    auth_header: Option<&str>,
    expected_user: &str,
    expected_pass: &SecretString,
) -> bool {
    let Some(raw) = auth_header.map(str::trim) else {
        return false;
    };
    let Some((scheme, rest)) = raw.split_once(' ') else {
        return false;
    };
    let cred = rest.trim();
    if cred.is_empty() {
        return false;
    }

    if scheme.eq_ignore_ascii_case("bearer") {
        return constant_time_eq(cred.as_bytes(), expected_pass.expose().as_bytes());
    }

    if scheme.eq_ignore_ascii_case("basic") {
        let Ok(decoded_bytes) = base64::engine::general_purpose::STANDARD.decode(cred) else {
            return false;
        };
        let Ok(decoded) = std::str::from_utf8(&decoded_bytes) else {
            return false;
        };
        let Some((user, pass)) = decoded.split_once(':') else {
            return false;
        };
        let user_ok = constant_time_eq(user.as_bytes(), expected_user.as_bytes());
        let pass_ok = constant_time_eq(pass.as_bytes(), expected_pass.expose().as_bytes());
        return user_ok && pass_ok;
    }

    false
}

async fn handle_http_connection(
    mut stream: TcpStream,
    ctx: Arc<ShareAuthContext>,
) -> Result<(), NetworkError> {
    let _ = stream.set_nodelay(true);
    let port = ctx.port;
    let folders = &ctx.folders;

    // Read HTTP request header (bounded to 64 KiB and 15s total deadline against Slowloris)
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_deadline = tokio::time::Instant::now() + HTTP_IO_TIMEOUT;
    let header_end;
    loop {
        let remaining_time = header_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining_time.is_zero() {
            let _ = write_simple_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain",
                b"Request header timeout",
            )
            .await;
            return Ok(());
        }
        let Ok(read_res) = tokio::time::timeout(remaining_time, stream.read(&mut tmp)).await else {
            let _ = write_simple_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain",
                b"Request header timeout",
            )
            .await;
            return Ok(());
        };
        let n = read_res?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subsequence(&raw, b"\r\n\r\n") {
            if pos + 4 > 64 * 1024 {
                write_simple_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "text/plain",
                    b"Header too large",
                )
                .await?;
                return Ok(());
            }
            header_end = pos + 4;
            break;
        }
        if raw.len() > 64 * 1024 {
            write_simple_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                b"Header too large",
            )
            .await?;
            return Ok(());
        }
    }

    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let raw_target = parts.next().unwrap_or("/");

    let mut content_length: Option<usize> = None;
    let mut transfer_encoding: Option<String> = None;
    let mut depth = "1".to_string();
    let mut host_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut auth_header: Option<String> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "content-length" => {
                    let Ok(parsed) = val.parse::<usize>() else {
                        write_simple_response(
                            &mut stream,
                            "400 Bad Request",
                            "text/plain",
                            b"Invalid Content-Length header",
                        )
                        .await?;
                        return Ok(());
                    };
                    if let Some(prev) = content_length {
                        if prev != parsed {
                            write_simple_response(
                                &mut stream,
                                "400 Bad Request",
                                "text/plain",
                                b"Conflicting duplicate Content-Length headers",
                            )
                            .await?;
                            return Ok(());
                        }
                    }
                    content_length = Some(parsed);
                }
                "transfer-encoding" => {
                    let lower = val.to_ascii_lowercase();
                    transfer_encoding = Some(match transfer_encoding {
                        Some(prev) => format!("{prev},{lower}"),
                        None => lower,
                    });
                }
                "depth" => depth = val.to_string(),
                "host" => {
                    if host_header.is_some() {
                        write_simple_response(
                            &mut stream,
                            "400 Bad Request",
                            "text/plain",
                            b"Duplicate Host header",
                        )
                        .await?;
                        return Ok(());
                    }
                    host_header = Some(val.to_string());
                }
                "origin" => origin_header = Some(val.to_string()),
                "sec-fetch-site" => sec_fetch_site = Some(val.to_string()),
                "authorization" => auth_header = Some(val.to_string()),
                _ => {}
            }
        }
    }

    // RFC 9112 §6.3 anti-smuggling: never accept both Transfer-Encoding and Content-Length.
    if transfer_encoding.is_some() && content_length.is_some() {
        write_simple_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"Conflicting Transfer-Encoding and Content-Length headers",
        )
        .await?;
        return Ok(());
    }

    let is_chunked = match transfer_encoding.as_deref() {
        None => false,
        Some(te) if te.trim() == "chunked" => true,
        Some(_) => {
            write_simple_response(
                &mut stream,
                "501 Not Implemented",
                "text/plain",
                b"Unsupported Transfer-Encoding (only chunked is supported)",
            )
            .await?;
            return Ok(());
        }
    };

    // 1. Anti-DNS-Rebinding: enforce strict loopback / QEMU SLIRP Host header
    let Some(ref host_val) = host_header else {
        write_simple_response(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            b"Missing Host header",
        )
        .await?;
        return Ok(());
    };
    if !is_allowed_host_header(host_val, port) {
        warn!("Rejected shared folder request with disallowed Host header: '{host_val}'");
        write_simple_response(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            b"Disallowed Host header",
        )
        .await?;
        return Ok(());
    }

    // 2. Browser Cross-Origin / CSRF Protection: validate Origin & Sec-Fetch-Site headers
    if let Some(ref origin) = origin_header {
        if !is_allowed_origin_header(origin, port) {
            warn!("Rejected cross-origin shared folder request from Origin: '{origin}'");
            write_simple_response(
                &mut stream,
                "403 Forbidden",
                "text/plain",
                b"Cross-origin request rejected",
            )
            .await?;
            return Ok(());
        }
    }
    if let Some(ref fetch_site) = sec_fetch_site {
        if !is_allowed_sec_fetch_site(fetch_site) {
            warn!("Rejected shared folder request with Sec-Fetch-Site: '{fetch_site}'");
            write_simple_response(
                &mut stream,
                "403 Forbidden",
                "text/plain",
                b"Cross-site browser request rejected",
            )
            .await?;
            return Ok(());
        }
    }

    // 3. Mandatory Per-VM Session Authentication across ALL HTTP verbs (including OPTIONS/PROPFIND)
    if !verify_authorization(auth_header.as_deref(), &ctx.username, &ctx.password) {
        tokio::time::sleep(AUTH_FAILURE_DELAY).await;
        write_unauthorized_response(&mut stream).await?;
        return Ok(());
    }

    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_UPLOAD_BYTES {
        write_simple_response(
            &mut stream,
            "413 Payload Too Large",
            "text/plain",
            b"Upload exceeds 256 MiB limit",
        )
        .await?;
        return Ok(());
    }

    // Reject request bodies on non-upload methods BEFORE reading any bytes (prevents RAM/IO DoS
    // on read-only endpoints and GET/HEAD/DELETE/MKCOL/OPTIONS/PROPFIND).
    if !matches!(method.as_str(), "PUT" | "POST") && (content_length > 0 || is_chunked) {
        if method == "PROPFIND" && content_length <= 64 * 1024 && !is_chunked {
            // Standard WebDAV clients (e.g., davfs2 / Windows WebClient) send a tiny XML propfind body;
            // we ignore the body safely without allocating large buffers.
        } else {
            write_simple_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                b"Unexpected request body for this HTTP method",
            )
            .await?;
            return Ok(());
        }
    }

    let initial_body = &raw[header_end..];
    let path_only = raw_target.split('?').next().unwrap_or("/");
    let decoded = percent_decode(path_only);

    if method == "OPTIONS" {
        let resp = format!(
            "HTTP/1.1 200 OK\r\n\
            DAV: 1, 2\r\n\
            MS-Author-Via: DAV\r\n\
            Allow: OPTIONS, GET, HEAD, PUT, POST, DELETE, PROPFIND, MKCOL\r\n\
            {COMMON_SECURITY_HEADERS}\
            Content-Length: 0\r\n\
            Connection: close\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await?;
        finish_and_drain(&mut stream).await;
        return Ok(());
    }

    let trimmed = decoded.trim_matches('/');
    if trimmed.is_empty() {
        if method == "PROPFIND" {
            let xml = build_root_propfind_xml(folders);
            write_simple_response(
                &mut stream,
                "207 Multi-Status",
                "application/xml; charset=utf-8",
                xml.as_bytes(),
            )
            .await?;
        } else if matches!(method.as_str(), "GET" | "HEAD") {
            let html = build_root_html(folders, port, &ctx.username);
            write_html_response(&mut stream, &html, method == "HEAD").await?;
        } else {
            write_simple_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain",
                b"Method not allowed on share root index",
            )
            .await?;
        }
        return Ok(());
    }

    // Split `<share_name>/<relative_subpath>` and normalize repeated leading slashes (e.g. `//`)
    let (share_name, rel_sub) = match trimmed.split_once('/') {
        Some((s, r)) => (s, r.trim_start_matches('/')),
        None => (trimmed, ""),
    };

    let Some(folder) = folders
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(share_name))
    else {
        write_simple_response(
            &mut stream,
            "404 Not Found",
            "text/plain",
            b"Shared folder not found",
        )
        .await?;
        return Ok(());
    };

    // Reject backslashes, colons, or NUL bytes in HTTP subpath before joining
    if rel_sub.contains('\\') || rel_sub.contains(':') || rel_sub.contains('\0') {
        write_simple_response(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            b"Invalid characters in shared folder path",
        )
        .await?;
        return Ok(());
    }

    // Strict canonical jail validation inside host_path
    let Ok(canonical_root) = vm_security::canonicalize_for_create(&folder.host_path) else {
        write_simple_response(
            &mut stream,
            "404 Not Found",
            "text/plain",
            b"Shared folder root no longer exists",
        )
        .await?;
        return Ok(());
    };
    let candidate = if rel_sub.is_empty() {
        canonical_root.clone()
    } else {
        canonical_root.join(rel_sub)
    };
    let resolved = match validate_path_within_root(&canonical_root, &candidate) {
        Ok(p) => p,
        Err(_) => {
            write_simple_response(
                &mut stream,
                "403 Forbidden",
                "text/plain",
                b"Path outside shared folder jail",
            )
            .await?;
            return Ok(());
        }
    };

    match method.as_str() {
        "GET" | "HEAD" => {
            if resolved.is_dir() {
                let folder_clone = folder.clone();
                let rel_owned = rel_sub.to_string();
                let resolved_clone = resolved.clone();
                let root_clone = canonical_root.clone();
                let html = tokio::task::spawn_blocking(move || {
                    build_dir_html(&folder_clone, &rel_owned, &resolved_clone, &root_clone)
                })
                .await
                .unwrap_or_else(|_| "<html><body>Error reading directory</body></html>".into());
                write_html_response(&mut stream, &html, method == "HEAD").await?;
            } else if resolved.is_file() {
                let meta = tokio::fs::metadata(&resolved).await?;
                let len = meta.len();
                let (ctype, force_download) = safe_file_content_type(&resolved);
                let disp = if force_download {
                    "Content-Disposition: attachment\r\n"
                } else {
                    ""
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\n\
                    Content-Type: {ctype}\r\n\
                    {disp}\
                    Content-Security-Policy: default-src 'none'; sandbox\r\n\
                    {COMMON_SECURITY_HEADERS}\
                    Content-Length: {len}\r\n\
                    Connection: close\r\n\r\n"
                );
                if tokio::time::timeout(HTTP_IO_TIMEOUT, stream.write_all(hdr.as_bytes()))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
                if method == "GET" {
                    let mut f = tokio::fs::File::open(&resolved).await?;
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let n = f.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        match tokio::time::timeout(HTTP_IO_TIMEOUT, stream.write_all(&buf[..n]))
                            .await
                        {
                            Ok(Ok(())) => {}
                            _ => return Ok(()),
                        }
                    }
                }
                let _ = tokio::time::timeout(HTTP_IO_TIMEOUT, stream.flush()).await;
                let _ = stream.shutdown().await;
            } else {
                write_simple_response(&mut stream, "404 Not Found", "text/plain", b"Not found")
                    .await?;
            }
        }
        "PROPFIND" => {
            if !resolved.exists() {
                write_simple_response(&mut stream, "404 Not Found", "text/plain", b"Not found")
                    .await?;
                return Ok(());
            }
            let share_owned = share_name.to_string();
            let rel_owned = rel_sub.to_string();
            let resolved_clone = resolved.clone();
            let root_clone = canonical_root.clone();
            let include_children = depth != "0";
            let xml = tokio::task::spawn_blocking(move || {
                build_path_propfind_xml(
                    &share_owned,
                    &rel_owned,
                    &resolved_clone,
                    &root_clone,
                    include_children,
                )
            })
            .await
            .unwrap_or_default();
            write_simple_response(
                &mut stream,
                "207 Multi-Status",
                "application/xml; charset=utf-8",
                xml.as_bytes(),
            )
            .await?;
        }
        "PUT" | "POST" => {
            if folder.read_only {
                write_simple_response(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"Shared folder is read-only",
                )
                .await?;
                return Ok(());
            }
            if rel_sub.is_empty() || resolved == canonical_root || resolved.is_dir() {
                write_simple_response(
                    &mut stream,
                    "409 Conflict",
                    "text/plain",
                    b"Cannot overwrite a directory with file upload",
                )
                .await?;
                return Ok(());
            }
            // Defense-in-depth: refuse writing through an existing symlink target.
            if let Ok(sym_meta) = tokio::fs::symlink_metadata(&resolved).await {
                if sym_meta.file_type().is_symlink() {
                    write_simple_response(
                        &mut stream,
                        "403 Forbidden",
                        "text/plain",
                        b"Refusing to write through symbolic link",
                    )
                    .await?;
                    return Ok(());
                }
            }
            let Some(parent) = resolved.parent() else {
                write_simple_response(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"Invalid upload target",
                )
                .await?;
                return Ok(());
            };
            tokio::fs::create_dir_all(parent).await?;

            // Stream upload body in bounded 64 KiB chunks into a unique staging file, then
            // atomically rename into place (zero multi-MB heap buffering & no partial overwrites).
            let nonce = SecretString::random_hex(8)
                .map(|s| s.expose().to_string())
                .unwrap_or_else(|_| format!("{}", Utc::now().timestamp_nanos_opt().unwrap_or(0)));
            let tmp_path = parent.join(format!(".ironbox-upload-{nonce}.tmp"));

            let stream_res = if is_chunked {
                stream_chunked_upload_to_file(&mut stream, initial_body, &tmp_path).await
            } else {
                stream_fixed_upload_to_file(&mut stream, initial_body, content_length, &tmp_path)
                    .await
            };

            match stream_res {
                Ok(()) => {
                    if let Err(e) = tokio::fs::rename(&tmp_path, &resolved).await {
                        let _ = tokio::fs::remove_file(&tmp_path).await;
                        return Err(NetworkError::Io(e));
                    }
                    write_simple_response(&mut stream, "201 Created", "text/plain", b"Uploaded")
                        .await?;
                }
                Err(UploadFailure::BadRequest(msg)) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    let _ = write_simple_response(
                        &mut stream,
                        "400 Bad Request",
                        "text/plain",
                        msg.as_bytes(),
                    )
                    .await;
                }
                Err(UploadFailure::TooLarge) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    let _ = write_simple_response(
                        &mut stream,
                        "413 Payload Too Large",
                        "text/plain",
                        b"Upload exceeds 256 MiB limit",
                    )
                    .await;
                }
                Err(UploadFailure::Timeout) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    let _ = write_simple_response(
                        &mut stream,
                        "408 Request Timeout",
                        "text/plain",
                        b"Request body timeout",
                    )
                    .await;
                }
                Err(UploadFailure::Io(e)) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err(NetworkError::Io(e));
                }
            }
        }
        "MKCOL" => {
            if folder.read_only {
                write_simple_response(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"Shared folder is read-only",
                )
                .await?;
                return Ok(());
            }
            if let Ok(sym_meta) = tokio::fs::symlink_metadata(&resolved).await {
                if sym_meta.file_type().is_symlink() {
                    write_simple_response(
                        &mut stream,
                        "403 Forbidden",
                        "text/plain",
                        b"Refusing to create directory through symbolic link",
                    )
                    .await?;
                    return Ok(());
                }
            }
            tokio::fs::create_dir_all(&resolved).await?;
            write_simple_response(
                &mut stream,
                "201 Created",
                "text/plain",
                b"Directory created",
            )
            .await?;
        }
        "DELETE" => {
            if folder.read_only {
                write_simple_response(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"Shared folder is read-only",
                )
                .await?;
                return Ok(());
            }
            if rel_sub.is_empty() || resolved == canonical_root {
                write_simple_response(
                    &mut stream,
                    "403 Forbidden",
                    "text/plain",
                    b"Cannot delete share root",
                )
                .await?;
                return Ok(());
            }
            if let Ok(sym_meta) = tokio::fs::symlink_metadata(&resolved).await {
                if sym_meta.file_type().is_symlink() {
                    write_simple_response(
                        &mut stream,
                        "403 Forbidden",
                        "text/plain",
                        b"Refusing to delete symbolic link",
                    )
                    .await?;
                    return Ok(());
                }
            }
            if resolved.is_dir() {
                tokio::fs::remove_dir_all(&resolved).await?;
            } else if resolved.is_file() {
                tokio::fs::remove_file(&resolved).await?;
            }
            write_simple_response(&mut stream, "204 No Content", "text/plain", b"").await?;
        }
        _ => {
            write_simple_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain",
                b"Method not allowed",
            )
            .await?;
        }
    }

    Ok(())
}

enum UploadFailure {
    BadRequest(&'static str),
    TooLarge,
    Timeout,
    Io(std::io::Error),
}

async fn stream_fixed_upload_to_file(
    stream: &mut TcpStream,
    initial: &[u8],
    content_length: usize,
    tmp_path: &Path,
) -> Result<(), UploadFailure> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .await
        .map_err(UploadFailure::Io)?;

    let total_deadline = tokio::time::Instant::now() + UPLOAD_TOTAL_TIMEOUT;
    let first_take = initial.len().min(content_length);
    if first_take > 0 {
        file.write_all(&initial[..first_take])
            .await
            .map_err(UploadFailure::Io)?;
    }

    let mut received = first_take;
    let mut buf = vec![0u8; 64 * 1024];
    while received < content_length {
        let rem_deadline = total_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem_deadline.is_zero() {
            return Err(UploadFailure::Timeout);
        }
        let step_timeout = HTTP_IO_TIMEOUT.min(rem_deadline);
        let to_read = (content_length - received).min(buf.len());
        let read_res = tokio::time::timeout(step_timeout, stream.read(&mut buf[..to_read]))
            .await
            .map_err(|_| UploadFailure::Timeout)?;
        let n = read_res.map_err(UploadFailure::Io)?;
        if n == 0 {
            return Err(UploadFailure::BadRequest("Incomplete request body"));
        }
        file.write_all(&buf[..n]).await.map_err(UploadFailure::Io)?;
        received += n;
    }
    file.flush().await.map_err(UploadFailure::Io)?;
    Ok(())
}

async fn read_more_chunked(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    net_buf: &mut [u8],
    total_deadline: tokio::time::Instant,
) -> Result<usize, UploadFailure> {
    let rem = total_deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        return Err(UploadFailure::Timeout);
    }
    let step = HTTP_IO_TIMEOUT.min(rem);
    let n = tokio::time::timeout(step, stream.read(net_buf))
        .await
        .map_err(|_| UploadFailure::Timeout)?
        .map_err(UploadFailure::Io)?;
    if n > 0 {
        pending.extend_from_slice(&net_buf[..n]);
    }
    Ok(n)
}

async fn stream_chunked_upload_to_file(
    stream: &mut TcpStream,
    initial: &[u8],
    tmp_path: &Path,
) -> Result<(), UploadFailure> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .await
        .map_err(UploadFailure::Io)?;

    let total_deadline = tokio::time::Instant::now() + UPLOAD_TOTAL_TIMEOUT;
    let mut pending = initial.to_vec();
    let mut total_written: usize = 0;
    let mut net_buf = vec![0u8; 64 * 1024];

    loop {
        // Read chunk-size line terminated by `\r\n`
        let line_end = loop {
            if let Some(pos) = find_subsequence(&pending, b"\r\n") {
                break pos;
            }
            if pending.len() > 4096 {
                return Err(UploadFailure::BadRequest("Invalid chunked size header"));
            }
            let n = read_more_chunked(stream, &mut pending, &mut net_buf, total_deadline).await?;
            if n == 0 {
                return Err(UploadFailure::BadRequest("Unexpected EOF in chunk header"));
            }
        };

        let size_line = String::from_utf8_lossy(&pending[..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| UploadFailure::BadRequest("Invalid hex chunk size"))?;
        pending.drain(..line_end + 2);

        if chunk_size == 0 {
            // Terminal chunk received
            break;
        }
        if total_written.saturating_add(chunk_size) > MAX_UPLOAD_BYTES {
            return Err(UploadFailure::TooLarge);
        }

        let mut remaining_chunk = chunk_size;
        while remaining_chunk > 0 {
            if pending.is_empty() {
                let n =
                    read_more_chunked(stream, &mut pending, &mut net_buf, total_deadline).await?;
                if n == 0 {
                    return Err(UploadFailure::BadRequest(
                        "Unexpected EOF inside chunk data",
                    ));
                }
            }
            let take = pending.len().min(remaining_chunk);
            file.write_all(&pending[..take])
                .await
                .map_err(UploadFailure::Io)?;
            pending.drain(..take);
            remaining_chunk -= take;
            total_written += take;
        }

        // Consume trailing `\r\n` after chunk data
        while pending.len() < 2 {
            let n = read_more_chunked(stream, &mut pending, &mut net_buf, total_deadline).await?;
            if n == 0 {
                return Err(UploadFailure::BadRequest("Missing CRLF after chunk data"));
            }
        }
        if &pending[..2] != b"\r\n" {
            return Err(UploadFailure::BadRequest("Malformed chunk terminator"));
        }
        pending.drain(..2);
    }

    file.flush().await.map_err(UploadFailure::Io)?;
    Ok(())
}

async fn finish_and_drain(stream: &mut TcpStream) {
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    // Drain briefly so Windows TCP sends a clean FIN instead of RST when rejecting early (e.g., 401/403/431/413).
    let mut sink = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_millis(25), async {
        for _ in 0..8 {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
}

async fn write_unauthorized_response(stream: &mut TcpStream) -> Result<(), NetworkError> {
    let body = b"Authentication required";
    let hdr = format!(
        "HTTP/1.1 401 Unauthorized\r\n\
        WWW-Authenticate: Basic realm=\"IronBox Shared Folders\", charset=\"UTF-8\"\r\n\
        Content-Type: text/plain\r\n\
        {COMMON_SECURITY_HEADERS}\
        Content-Length: {}\r\n\
        Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    finish_and_drain(stream).await;
    Ok(())
}

async fn write_html_response(
    stream: &mut TcpStream,
    html: &str,
    head_only: bool,
) -> Result<(), NetworkError> {
    let hdr = format!(
        "HTTP/1.1 200 OK\r\n\
        Content-Type: text/html; charset=utf-8\r\n\
        Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\
        {COMMON_SECURITY_HEADERS}\
        Content-Length: {}\r\n\
        Connection: close\r\n\r\n",
        html.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    if !head_only {
        stream.write_all(html.as_bytes()).await?;
    }
    finish_and_drain(stream).await;
    Ok(())
}

async fn write_simple_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), NetworkError> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\n\
        Content-Type: {content_type}\r\n\
        {COMMON_SECURITY_HEADERS}\
        Content-Length: {}\r\n\
        Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    finish_and_drain(stream).await;
    Ok(())
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_encode_rel_path(rel: &str) -> String {
    rel.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn html_escape(s: &str) -> String {
    xml_escape(s).replace('\'', "&#39;")
}

/// Returns `(Content-Type, force_attachment)` — active web document types (`.html`, `.svg`,
/// `.js`, `.xml`) are always forced to `application/octet-stream` + `Content-Disposition: attachment`
/// alongside `CSP: default-src 'none'; sandbox` to prevent Stored XSS inside the share origin.
fn safe_file_content_type(path: &Path) -> (&'static str, bool) {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("txt") | Some("log") | Some("md") | Some("rs") | Some("py") | Some("sh") => {
            ("text/plain; charset=utf-8", false)
        }
        Some("json") => ("application/json", false),
        Some("png") => ("image/png", false),
        Some("jpg") | Some("jpeg") => ("image/jpeg", false),
        Some("pdf") => ("application/pdf", false),
        Some("html") | Some("htm") | Some("xhtml") | Some("svg") | Some("js") | Some("mjs")
        | Some("xml") => ("application/octet-stream", true),
        _ => ("application/octet-stream", false),
    }
}

fn build_root_html(folders: &[SharedFolderConfig], port: u16, username: &str) -> String {
    let mut rows = String::new();
    let user_esc = html_escape(username);
    for f in folders {
        let badge = if f.read_only {
            "Read-Only"
        } else {
            "Read / Write"
        };
        let name = html_escape(&f.name);
        let enc = percent_encode_segment(&f.name);
        rows.push_str(&format!(
            "<li><a href=\"/{enc}/\">{name}</a> <span class=\"tag\">{badge}</span> — <code>dav://{user_esc}@10.0.2.2:{port}/{enc}</code></li>"
        ));
    }
    if rows.is_empty() {
        rows.push_str("<li>No shared folders configured for this VM yet. Add folders in IronBox → Machine Settings → Shared Folders.</li>");
    }
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>IronBox Shared Folders</title>\
        <style>body{{font-family:system-ui,sans-serif;background:#0f141e;color:#e2e8f0;max-width:780px;margin:40px auto;padding:0 20px}}a{{color:#38bdf8}}.tag{{background:#1e293b;padding:2px 8px;border-radius:999px;font-size:12px}}code{{background:#1e293b;padding:2px 6px;border-radius:4px}}</style></head>\
        <body><h1>IronBox Host Shared Folders</h1>\
        <p>Authenticated session active. Mount via WebDAV (Linux Files: <code>dav://{user_esc}@10.0.2.2:{port}/&lt;share&gt;</code> · Windows: <code>net use Z: http://10.0.2.2:{port}\\&lt;share&gt; /user:{user_esc} &lt;password&gt;</code>) or browse below:</p>\
        <ul>{rows}</ul></body></html>"
    )
}

fn is_safe_share_entry(entry_path: &Path, canonical_root: &Path) -> Option<std::fs::Metadata> {
    let sym = std::fs::symlink_metadata(entry_path).ok()?;
    if sym.file_type().is_symlink() {
        // Only reveal a symlink if its target actually resolves strictly inside the share jail.
        let target = entry_path.canonicalize().ok()?;
        if !target.starts_with(canonical_root) {
            return None;
        }
        return std::fs::metadata(&target).ok();
    }
    Some(sym)
}

fn build_dir_html(
    folder: &SharedFolderConfig,
    rel_sub: &str,
    dir_path: &Path,
    canonical_root: &Path,
) -> String {
    let share_display = html_escape(&folder.name);
    let share_url = percent_encode_segment(&folder.name);
    let display_prefix = if rel_sub.is_empty() {
        format!("/{share_display}")
    } else {
        format!(
            "/{share_display}/{}",
            html_escape(rel_sub.trim_matches('/'))
        )
    };
    let url_prefix = if rel_sub.is_empty() {
        format!("/{share_url}")
    } else {
        format!("/{share_url}/{}", percent_encode_rel_path(rel_sub))
    };
    let js_prefix = serde_json::to_string(&url_prefix)
        .unwrap_or_else(|_| "\"/\"".to_string())
        .replace('<', "\\u003c");
    let mut items = String::new();
    if let Ok(entries) = std::fs::read_dir(dir_path) {
        let mut names: Vec<(String, bool, u64)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                if name.starts_with(".ironbox-upload-") && name.ends_with(".tmp") {
                    return None;
                }
                let meta = is_safe_share_entry(&e.path(), canonical_root)?;
                Some((name, meta.is_dir(), meta.len()))
            })
            .collect();
        names.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (name, is_dir, size) in names {
            let esc = html_escape(&name);
            let enc = percent_encode_segment(&name);
            let slash = if is_dir { "/" } else { "" };
            let meta_label = if is_dir {
                "Folder".to_string()
            } else {
                format!("{size} bytes")
            };
            items.push_str(&format!(
                "<li><a href=\"{url_prefix}/{enc}{slash}\">{esc}{slash}</a> <small>({meta_label})</small></li>"
            ));
        }
    }
    let upload_box = if folder.read_only {
        "<p><em>Read-only share</em></p>".to_string()
    } else {
        format!(
            "<div style=\"margin:16px 0;padding:12px;background:#1e293b;border-radius:8px\">\
            <strong>Upload file to host:</strong> \
            <input type=\"file\" id=\"f\"> <button onclick=\"u()\">Upload</button> <span id=\"st\"></span>\
            <script>async function u(){{const inp=document.getElementById('f');if(!inp.files[0])return;\
            const file=inp.files[0];document.getElementById('st').textContent='Uploading...';\
            const base={js_prefix};\
            const r=await fetch(base+'/'+encodeURIComponent(file.name),{{method:'PUT',credentials:'same-origin',body:file}});\
            document.getElementById('st').textContent=r.ok?'Done! Reloading...':'Failed ('+r.status+')';\
            if(r.ok)location.reload();}}</script></div>"
        )
    };
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{display_prefix} — IronBox Share</title>\
        <style>body{{font-family:system-ui,sans-serif;background:#0f141e;color:#e2e8f0;max-width:780px;margin:32px auto;padding:0 20px}}a{{color:#38bdf8}}small{{color:#94a3b8}}</style></head>\
        <body><p><a href=\"/\">← All Shares</a></p><h2>{display_prefix}</h2>{upload_box}<ul>{items}</ul></body></html>"
    )
}

fn build_root_propfind_xml(folders: &[SharedFolderConfig]) -> String {
    let mut resp = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">\
         <D:response><D:href>/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
    );
    for f in folders {
        let name = xml_escape(&f.name);
        let enc = percent_encode_segment(&f.name);
        resp.push_str(&format!(
            "<D:response><D:href>/{enc}/</D:href><D:propstat><D:prop><D:displayname>{name}</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        ));
    }
    resp.push_str("</D:multistatus>");
    resp
}

fn build_path_propfind_xml(
    share_name: &str,
    rel_sub: &str,
    resolved: &Path,
    canonical_root: &Path,
    include_children: bool,
) -> String {
    let enc_share = percent_encode_segment(share_name);
    let base_href = if rel_sub.is_empty() {
        format!("/{enc_share}/")
    } else if resolved.is_dir() {
        format!("/{enc_share}/{}/", percent_encode_rel_path(rel_sub))
    } else {
        format!("/{enc_share}/{}", percent_encode_rel_path(rel_sub))
    };

    let mut xml =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">");
    if let Some(meta) = is_safe_share_entry(resolved, canonical_root) {
        append_propfind_entry(&mut xml, &base_href, &meta);
    }

    if include_children && resolved.is_dir() {
        if let Ok(entries) = std::fs::read_dir(resolved) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with(".ironbox-upload-") && name.ends_with(".tmp") {
                        continue;
                    }
                    let child_path: PathBuf = entry.path();
                    let Some(meta) = is_safe_share_entry(&child_path, canonical_root) else {
                        continue;
                    };
                    let child_enc = percent_encode_segment(name);
                    let child_href = if meta.is_dir() {
                        format!("{base_href}{child_enc}/")
                    } else {
                        format!("{base_href}{child_enc}")
                    };
                    append_propfind_entry(&mut xml, &child_href, &meta);
                }
            }
        }
    }
    xml.push_str("</D:multistatus>");
    xml
}

fn append_propfind_entry(xml: &mut String, href: &str, meta: &std::fs::Metadata) {
    let is_dir = meta.is_dir();
    let len = if is_dir { 0 } else { meta.len() };
    let mtime: DateTime<Utc> = meta
        .modified()
        .ok()
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(Utc::now);
    let rfc_date = mtime.format("%a, %d %b %Y %H:%M:%S GMT");
    let rtype = if is_dir { "<D:collection/>" } else { "" };
    xml.push_str(&format!(
        "<D:response><D:href>{href}</D:href><D:propstat><D:prop>\
         <D:resourcetype>{rtype}</D:resourcetype>\
         <D:getcontentlength>{len}</D:getcontentlength>\
         <D:getlastmodified>{rfc_date}</D:getlastmodified>\
         </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
    ));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    async fn http_req(port: u16, req: &[u8]) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let _ = s.write_all(req).await;
        let _ = s.shutdown().await;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    fn basic_auth_header(user: &str, pass: &str) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        format!("Authorization: Basic {encoded}")
    }

    #[tokio::test]
    async fn webdav_share_server_enforces_auth_origin_jail_and_readonly_roundtrip() {
        let rw_dir = tempdir().unwrap();
        let ro_dir = tempdir().unwrap();
        std::fs::write(ro_dir.path().join("note.txt"), b"hello-ro").unwrap();

        let mgr = SharedFolderServerManager::new();
        let ticket = mgr
            .start_for_vm(
                "vm-share-test",
                vec![
                    SharedFolderConfig {
                        id: "s1".into(),
                        name: "exchange".into(),
                        host_path: rw_dir.path().to_path_buf(),
                        read_only: false,
                        auto_mount: true,
                    },
                    SharedFolderConfig {
                        id: "s2".into(),
                        name: "readonly".into(),
                        host_path: ro_dir.path().to_path_buf(),
                        read_only: true,
                        auto_mount: true,
                    },
                ],
            )
            .await
            .unwrap();
        let port = ticket.port;
        let auth = basic_auth_header(&ticket.username, &ticket.password);
        let host = format!("Host: 127.0.0.1:{port}");

        // 0. Unauthenticated requests MUST be rejected with 401 across all verbs
        let unauth = http_req(
            port,
            format!("GET /readonly/note.txt HTTP/1.1\r\n{host}\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401"));
        assert!(unauth.contains("WWW-Authenticate: Basic"));
        assert!(!unauth.contains("hello-ro"));

        // Cross-origin browser request rejected with 403 even WITH valid auth
        let xorigin = http_req(
            port,
            format!("GET /readonly/note.txt HTTP/1.1\r\n{host}\r\nOrigin: https://evil.com\r\n{auth}\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(xorigin.starts_with("HTTP/1.1 403"));

        // DNS rebinding Host rejected with 403 even WITH valid auth
        let rebind = http_req(
            port,
            format!("GET /readonly/note.txt HTTP/1.1\r\nHost: evil.attacker.com:{port}\r\n{auth}\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(rebind.starts_with("HTTP/1.1 403"));

        // 1. Authenticated PUT into writable share succeeds and writes on host
        let put_resp = http_req(
            port,
            format!("PUT /exchange/hello.txt HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 5\r\n\r\nworld").as_bytes(),
        )
        .await;
        assert!(put_resp.starts_with("HTTP/1.1 201"));
        assert_eq!(
            std::fs::read_to_string(rw_dir.path().join("hello.txt")).unwrap(),
            "world"
        );

        // 2. Bearer auth works on GET from read-only share; PUT into read-only share is 403
        let get_ro = http_req(
            port,
            format!(
                "GET /readonly/note.txt HTTP/1.1\r\n{host}\r\nAuthorization: Bearer {}\r\n\r\n",
                ticket.password
            )
            .as_bytes(),
        )
        .await;
        assert!(get_ro.ends_with("hello-ro"));
        assert!(get_ro.contains("X-Content-Type-Options: nosniff"));
        assert!(get_ro.contains("Cross-Origin-Resource-Policy: same-origin"));

        let put_ro = http_req(
            port,
            format!("PUT /readonly/evil.txt HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 4\r\n\r\nhack").as_bytes(),
        )
        .await;
        assert!(put_ro.starts_with("HTTP/1.1 403"));

        // 3. Traversal attempt is strictly blocked
        let trav = http_req(
            port,
            format!("GET /readonly/../secret.txt HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(trav.starts_with("HTTP/1.1 403"));

        // 4. DELETE on share root is strictly blocked (regression test for Windows \\?\ prefix)
        let del_root = http_req(
            port,
            format!("DELETE /exchange/ HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(del_root.starts_with("HTTP/1.1 403"));
        assert!(rw_dir.path().exists());

        // 5. PUT onto a directory returns 409 Conflict
        let put_dir = http_req(
            port,
            format!("PUT /exchange/ HTTP/1.1\r\n{host}\r\n{auth}\r\nContent-Length: 3\r\n\r\nabc")
                .as_bytes(),
        )
        .await;
        assert!(put_dir.starts_with("HTTP/1.1 409"));

        // 6. WebDAV PROPFIND returns 207 Multi-Status with percent-encoded hrefs
        std::fs::write(ro_dir.path().join("my report #1.txt"), b"spaced-ok").unwrap();
        let dav = http_req(
            port,
            format!("PROPFIND /readonly/ HTTP/1.1\r\n{host}\r\n{auth}\r\nDepth: 1\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert!(dav.starts_with("HTTP/1.1 207"));
        assert!(dav.contains("note.txt"));
        assert!(dav.contains("my%20report%20%231.txt"));

        let get_spaced = http_req(
            port,
            format!("GET /readonly/my%20report%20%231.txt HTTP/1.1\r\n{host}\r\n{auth}\r\n\r\n")
                .as_bytes(),
        )
        .await;
        assert!(get_spaced.ends_with("spaced-ok"));

        mgr.stop_for_vm("vm-share-test").await;
    }
}
