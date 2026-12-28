use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostNetworkAdapter {
    pub name: String,
    pub description: String,
    pub is_tap_windows: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgedGuidance {
    pub supported_on_platform: bool,
    pub requires_admin_setup: bool,
    pub modifies_firewall_automatically: bool,
    pub tap_driver_detected: bool,
    pub summary: String,
    pub steps: Vec<String>,
    pub wifi_caveat: String,
}

/// Discovers host TAP-Windows / virtual bridge interfaces in a strictly read-only manner.
/// Never alters host networking, routing tables, or Windows Firewall rules.
pub fn discover_host_tap_adapters() -> Vec<HostNetworkAdapter> {
    #[cfg(windows)]
    {
        discover_windows_adapters()
    }
    #[cfg(not(windows))]
    {
        discover_unix_tap_adapters()
    }
}

#[cfg(windows)]
fn discover_windows_adapters() -> Vec<HostNetworkAdapter> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // Read-only WMI/PowerShell query for installed network adapters (specifically detecting TAP-Windows).
    let ps_exe = std::env::var_os("SystemRoot")
        .map(|root| {
            std::path::PathBuf::from(root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        })
        .filter(|p| p.is_file())
        .unwrap_or_else(|| std::path::PathBuf::from("powershell.exe"));
    let output = std::process::Command::new(ps_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.NetConnectionID } | Select-Object NetConnectionID, Description, NetConnectionStatus | ConvertTo-Json -Compress",
        ])
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let Ok(out) = output else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text.trim()) else {
        return Vec::new();
    };

    let items = match json {
        serde_json::Value::Array(arr) => arr,
        serde_json::Value::Object(_) => vec![json],
        _ => return Vec::new(),
    };

    items
        .into_iter()
        .filter_map(|item| {
            let name = item.get("NetConnectionID")?.as_str()?.to_string();
            let description = item
                .get("Description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let status_code = item
                .get("NetConnectionStatus")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let status = match status_code {
                2 => "Connected".into(),
                7 => "Media Disconnected".into(),
                0 => "Disconnected".into(),
                _ => format!("Status({status_code})"),
            };
            let desc_lower = description.to_ascii_lowercase();
            let is_tap_windows =
                desc_lower.contains("tap-windows") || desc_lower.contains("openvpn tap");
            Some(HostNetworkAdapter {
                name,
                description,
                is_tap_windows,
                status,
            })
        })
        .collect()
}

#[cfg(not(windows))]
fn discover_unix_tap_adapters() -> Vec<HostNetworkAdapter> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_tap =
                name.starts_with("tap") || name.starts_with("virbr") || name.starts_with("br");
            out.push(HostNetworkAdapter {
                name,
                description: if is_tap {
                    "Linux TAP/Bridge interface".into()
                } else {
                    "Host network interface".into()
                },
                is_tap_windows: is_tap,
                status: "Present".into(),
            });
        }
    }
    out
}

pub fn bridged_networking_guidance(adapters: &[HostNetworkAdapter]) -> BridgedGuidance {
    let tap_detected = adapters.iter().any(|a| a.is_tap_windows);
    BridgedGuidance {
        supported_on_platform: true,
        requires_admin_setup: true,
        modifies_firewall_automatically: false,
        tap_driver_detected: tap_detected,
        summary: if tap_detected {
            "TAP-Windows adapter detected. Select it per-VM to bridge traffic via QEMU `-netdev tap`."
                .into()
        } else {
            "Bridged networking on Windows requires the OpenVPN TAP-Windows NDIS6 driver and manual bridge setup in Windows Network Connections. IronBox never silently modifies your firewall or host adapters."
                .into()
        },
        steps: vec![
            "1. Install the signed OpenVPN TAP-Windows6 driver (requires Windows Administrator approval).".into(),
            "2. Open 'ncpa.cpl' (Network Connections), select your Ethernet adapter and the TAP-Windows adapter, and choose 'Bridge Connections'.".into(),
            "3. Rename the TAP adapter to a simple name (e.g., 'IronBoxTap0') and enter that exact interface name in the VM's Bridged NIC settings.".into(),
            "4. For cybersecurity labs that must never touch your LAN, prefer IronBox's built-in Isolated Lab Networks (zero admin rights required).".into(),
        ],
        wifi_caveat: "Windows 802.11 Wi-Fi drivers frequently drop bridged Ethernet frames with foreign guest MAC addresses. Wired Ethernet is recommended for Bridged mode; use NAT for Wi-Fi internet access."
            .into(),
    }
}
