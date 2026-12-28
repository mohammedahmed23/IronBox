use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, warn};
use vm_core::SharedFolderConfig;
use vm_security::{ensure_loopback_ip, validate_path_within_root};

use crate::error::NetworkError;

const MAX_UPLOAD_BYTES: usize = 256 * 1024 * 1024; // 256 MiB per single HTTP PUT/POST
const MAX_CONCURRENT_CONNS: usize = 64;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);

struct ActiveShareServer {
    port: u16,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

/// Embedded pure-Rust loopback HTTP + WebDAV (RFC 4918) Host <-> Guest Shared Folder server.
///
/// Security model:
/// - Listens strictly on `127.0.0.1:<ephemeral_port>` (reachable from QEMU NAT guests at `http://10.0.2.2:<port>/`)
/// - Requires zero administrator privileges and zero host firewall modifications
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
    ) -> Result<u16, NetworkError> {
        self.stop_for_vm(vm_id).await;

        let bind_ip = ensure_loopback_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))?;
        let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).await?;
        let port = listener.local_addr()?.port();

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let shared = Arc::new(folders);
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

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
                                    warn!("Rejected non-loopback shared folder peer: {peer}");
                                    continue;
                                }
                                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                    warn!("Shared folder server reached max concurrent connections ({MAX_CONCURRENT_CONNS}); shedding load.");
                                    continue;
                                };
                                let f = Arc::clone(&shared);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_http_connection(stream, f, port).await {
                                        debug!("Shared folder HTTP connection closed: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("Shared folder accept error: {e}");
                                break;
                            }
                        }
                    }
                }
            }
        });

        self.servers
            .lock()
            .await
            .insert(vm_id.to_string(), ActiveShareServer { port, shutdown_tx });
        Ok(port)
    }

    pub async fn port_of(&self, vm_id: &str) -> Option<u16> {
        self.servers.lock().await.get(vm_id).map(|s| s.port)
    }

    pub async fn stop_for_vm(&self, vm_id: &str) {
        if let Some(srv) = self.servers.lock().await.remove(vm_id) {
            let _ = srv.shutdown_tx.send(true);
        }
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    folders: Arc<Vec<SharedFolderConfig>>,
    port: u16,
) -> Result<(), NetworkError> {
    let _ = stream.set_nodelay(true);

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
    let mut depth = "1".to_string();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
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
            } else if key == "depth" {
                depth = val.to_string();
            }
        }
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

    // Read remaining request body if present (per-chunk timeout against stalled uploads)
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        let to_read = (content_length - body.len()).min(64 * 1024);
        let mut chunk = vec![0u8; to_read];
        let Ok(read_res) = tokio::time::timeout(HTTP_IO_TIMEOUT, stream.read(&mut chunk)).await
        else {
            let _ = write_simple_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain",
                b"Request body timeout",
            )
            .await;
            return Ok(());
        };
        let n = read_res?;
        if n == 0 {
            let _ = write_simple_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                b"Incomplete request body",
            )
            .await;
            return Ok(());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    let path_only = raw_target.split('?').next().unwrap_or("/");
    let decoded = percent_decode(path_only);

    if method == "OPTIONS" {
        let resp = "HTTP/1.1 200 OK\r\n\
            DAV: 1, 2\r\n\
            MS-Author-Via: DAV\r\n\
            Allow: OPTIONS, GET, HEAD, PUT, POST, DELETE, PROPFIND, MKCOL\r\n\
            Content-Length: 0\r\n\
            Connection: close\r\n\r\n";
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    let trimmed = decoded.trim_matches('/');
    if trimmed.is_empty() {
        if method == "PROPFIND" {
            let xml = build_root_propfind_xml(&folders);
            write_simple_response(
                &mut stream,
                "207 Multi-Status",
                "application/xml; charset=utf-8",
                xml.as_bytes(),
            )
            .await?;
        } else {
            let html = build_root_html(&folders, port);
            write_simple_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            )
            .await?;
        }
        return Ok(());
    }

    // Split `<share_name>/<relative_subpath>`
    let (share_name, rel_sub) = match trimmed.split_once('/') {
        Some((s, r)) => (s, r),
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
                let html = build_dir_html(folder, rel_sub, &resolved);
                if method == "HEAD" {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        html.len()
                    );
                    stream.write_all(hdr.as_bytes()).await?;
                } else {
                    write_simple_response(
                        &mut stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        html.as_bytes(),
                    )
                    .await?;
                }
            } else if resolved.is_file() {
                let meta = tokio::fs::metadata(&resolved).await?;
                let len = meta.len();
                let ctype = guess_content_type(&resolved);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(hdr.as_bytes()).await?;
                if method == "GET" {
                    let mut f = tokio::fs::File::open(&resolved).await?;
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let n = f.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        stream.write_all(&buf[..n]).await?;
                    }
                }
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
            let xml = build_path_propfind_xml(share_name, rel_sub, &resolved, depth != "0");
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
            if let Some(parent) = resolved.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::write(&resolved, &body).await?;
            write_simple_response(&mut stream, "201 Created", "text/plain", b"Uploaded").await?;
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

async fn write_simple_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), NetworkError> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    // Drain briefly so Windows TCP sends a clean FIN instead of RST when rejecting early (e.g., 431/413).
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

fn guess_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("txt") | Some("log") | Some("md") | Some("rs") | Some("py") | Some("sh") => {
            "text/plain; charset=utf-8"
        }
        Some("json") => "application/json",
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

fn build_root_html(folders: &[SharedFolderConfig], port: u16) -> String {
    let mut rows = String::new();
    for f in folders {
        let badge = if f.read_only {
            "Read-Only"
        } else {
            "Read / Write"
        };
        let name = html_escape(&f.name);
        rows.push_str(&format!(
            "<li><a href=\"/{name}/\">{name}</a> <span class=\"tag\">{badge}</span> — <code>dav://10.0.2.2:{port}/{name}</code></li>"
        ));
    }
    if rows.is_empty() {
        rows.push_str("<li>No shared folders configured for this VM yet. Add folders in IronBox → Machine Settings → Shared Folders.</li>");
    }
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>IronBox Shared Folders</title>\
        <style>body{{font-family:system-ui,sans-serif;background:#0f141e;color:#e2e8f0;max-width:780px;margin:40px auto;padding:0 20px}}a{{color:#38bdf8}}.tag{{background:#1e293b;padding:2px 8px;border-radius:999px;font-size:12px}}code{{background:#1e293b;padding:2px 6px;border-radius:4px}}</style></head>\
        <body><h1>IronBox Host Shared Folders</h1>\
        <p>Mount natively via WebDAV (Ubuntu Files: <code>dav://10.0.2.2:{port}/&lt;share&gt;</code> · Windows: <code>net use Z: http://10.0.2.2:{port}\\&lt;share&gt;</code>) or browse below:</p>\
        <ul>{rows}</ul></body></html>"
    )
}

fn build_dir_html(folder: &SharedFolderConfig, rel_sub: &str, dir_path: &Path) -> String {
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
                let meta = e.metadata().ok()?;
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
            const r=await fetch(base+'/'+encodeURIComponent(file.name),{{method:'PUT',body:file}});\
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
        resp.push_str(&format!(
            "<D:response><D:href>/{name}/</D:href><D:propstat><D:prop><D:displayname>{name}</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        ));
    }
    resp.push_str("</D:multistatus>");
    resp
}

fn build_path_propfind_xml(
    share_name: &str,
    rel_sub: &str,
    resolved: &Path,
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
    append_propfind_entry(&mut xml, &base_href, resolved);

    if include_children && resolved.is_dir() {
        if let Ok(entries) = std::fs::read_dir(resolved) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    let child_path: PathBuf = entry.path();
                    let child_enc = percent_encode_segment(name);
                    let child_href = if child_path.is_dir() {
                        format!("{base_href}{child_enc}/")
                    } else {
                        format!("{base_href}{child_enc}")
                    };
                    append_propfind_entry(&mut xml, &child_href, &child_path);
                }
            }
        }
    }
    xml.push_str("</D:multistatus>");
    xml
}

fn append_propfind_entry(xml: &mut String, href: &str, path: &Path) {
    let meta = std::fs::metadata(path).ok();
    let is_dir = path.is_dir();
    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let mtime: DateTime<Utc> = meta
        .and_then(|m| m.modified().ok())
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
        s.write_all(req).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn webdav_share_server_enforces_jail_readonly_and_put_get_roundtrip() {
        let rw_dir = tempdir().unwrap();
        let ro_dir = tempdir().unwrap();
        std::fs::write(ro_dir.path().join("note.txt"), b"hello-ro").unwrap();

        let mgr = SharedFolderServerManager::new();
        let port = mgr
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

        // 1. PUT into writable share succeeds and writes on host
        let put_resp = http_req(
            port,
            b"PUT /exchange/hello.txt HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nworld",
        )
        .await;
        assert!(put_resp.starts_with("HTTP/1.1 201"));
        assert_eq!(
            std::fs::read_to_string(rw_dir.path().join("hello.txt")).unwrap(),
            "world"
        );

        // 2. GET from read-only share succeeds; PUT into read-only share is 403 Forbidden
        let get_ro = http_req(
            port,
            b"GET /readonly/note.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(get_ro.ends_with("hello-ro"));

        let put_ro = http_req(
            port,
            b"PUT /readonly/evil.txt HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nhack",
        )
        .await;
        assert!(put_ro.starts_with("HTTP/1.1 403"));

        // 3. Traversal attempt is strictly blocked
        let trav = http_req(
            port,
            b"GET /readonly/../secret.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(trav.starts_with("HTTP/1.1 403"));

        // 4. DELETE on share root is strictly blocked (regression test for Windows \\?\ prefix)
        let del_root = http_req(
            port,
            b"DELETE /exchange/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(del_root.starts_with("HTTP/1.1 403"));
        assert!(rw_dir.path().exists());

        // 5. PUT onto a directory returns 409 Conflict instead of dropping connection
        let put_dir = http_req(
            port,
            b"PUT /exchange/ HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc",
        )
        .await;
        assert!(put_dir.starts_with("HTTP/1.1 409"));

        // 6. WebDAV PROPFIND returns 207 Multi-Status with percent-encoded hrefs
        std::fs::write(ro_dir.path().join("my report #1.txt"), b"spaced-ok").unwrap();
        let dav = http_req(
            port,
            b"PROPFIND /readonly/ HTTP/1.1\r\nHost: localhost\r\nDepth: 1\r\n\r\n",
        )
        .await;
        assert!(dav.starts_with("HTTP/1.1 207"));
        assert!(dav.contains("note.txt"));
        assert!(dav.contains("my%20report%20%231.txt"));

        let get_spaced = http_req(
            port,
            b"GET /readonly/my%20report%20%231.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(get_spaced.ends_with("spaced-ok"));

        mgr.stop_for_vm("vm-share-test").await;
    }
}
