use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostUsbDevice {
    pub vendor_id: String,
    pub product_id: String,
    pub name: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsbPassthroughGuidance {
    pub summary: String,
    pub steps: Vec<String>,
}

/// Discovers present host USB devices strictly read-only (zero admin rights required to list).
pub fn discover_host_usb_devices() -> Vec<HostUsbDevice> {
    #[cfg(windows)]
    {
        discover_windows_usb_devices()
    }
    #[cfg(target_os = "linux")]
    {
        discover_linux_usb_devices()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

pub fn usb_passthrough_guidance() -> UsbPassthroughGuidance {
    UsbPassthroughGuidance {
        summary: "QEMU passes USB devices directly to guests over XHCI (`usb-host`). On Windows, libusb requires either UsbDk or a WinUSB driver (via Zadig) for the specific USB device you want to pass through."
            .into(),
        steps: vec![
            "1. Install UsbDk (recommended for dynamic hot-plug without permanently replacing Windows drivers) OR assign WinUSB to your target dongle (e.g., Alfa Wi-Fi adapter) using Zadig."
                .into(),
            "2. Select the device in VM Console → USB Devices (live hot-plug) or save it under Machine Settings → USB & Hardware to auto-attach at boot."
                .into(),
            "3. Never pass through your primary host mouse/keyboard USB controller unless you have a secondary input device."
                .into(),
        ],
    }
}

#[cfg(windows)]
fn discover_windows_usb_devices() -> Vec<HostUsbDevice> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let ps = "Get-PnpDevice -Class USB -PresentOnly -ErrorAction SilentlyContinue | \
              Where-Object { $_.InstanceId -match 'VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}' } | \
              Select-Object FriendlyName, InstanceId, Status | ConvertTo-Json -Compress";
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
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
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
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let parsed: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let items: Vec<&serde_json::Value> = match parsed.as_array() {
        Some(arr) => arr.iter().collect(),
        None => vec![&parsed],
    };

    let mut seen = std::collections::HashSet::new();
    let mut devices = Vec::new();
    for item in items {
        let inst = item
            .get("InstanceId")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if let Some((vid, pid)) = extract_vid_pid(inst) {
            let key = format!("{vid}:{pid}");
            if !seen.insert(key) {
                continue;
            }
            let name = item
                .get("FriendlyName")
                .and_then(|v| v.as_str())
                .unwrap_or("USB Device")
                .trim()
                .to_string();
            let status = item
                .get("Status")
                .and_then(|v| v.as_str())
                .unwrap_or("OK")
                .to_string();
            devices.push(HostUsbDevice {
                vendor_id: vid,
                product_id: pid,
                name,
                status,
            });
        }
    }
    devices
}

#[cfg(target_os = "linux")]
fn discover_linux_usb_devices() -> Vec<HostUsbDevice> {
    let mut devices = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return devices;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(vid) = std::fs::read_to_string(p.join("idVendor")) else {
            continue;
        };
        let Ok(pid) = std::fs::read_to_string(p.join("idProduct")) else {
            continue;
        };
        let product = std::fs::read_to_string(p.join("product"))
            .unwrap_or_else(|_| "USB Device".into())
            .trim()
            .to_string();
        devices.push(HostUsbDevice {
            vendor_id: vid.trim().to_ascii_lowercase(),
            product_id: pid.trim().to_ascii_lowercase(),
            name: product,
            status: "OK".into(),
        });
    }
    devices
}

pub fn extract_vid_pid(instance_id: &str) -> Option<(String, String)> {
    let upper = instance_id.to_ascii_uppercase();
    let vid_pos = upper.find("VID_")?;
    let pid_pos = upper.find("PID_")?;
    let vid = upper.get(vid_pos + 4..vid_pos + 8)?;
    let pid = upper.get(pid_pos + 4..pid_pos + 8)?;
    if vid.chars().all(|c| c.is_ascii_hexdigit()) && pid.chars().all(|c| c.is_ascii_hexdigit()) {
        Some((vid.to_ascii_lowercase(), pid.to_ascii_lowercase()))
    } else {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_usb_instance_vid_pid() {
        let (vid, pid) = extract_vid_pid(r"USB\VID_0BDA&PID_8812\00E04C0001").unwrap();
        assert_eq!(vid, "0bda");
        assert_eq!(pid, "8812");
    }
}
