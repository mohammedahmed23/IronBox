use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vm_core::{DiskBus, FirmwareMode, NetworkMode, NicModel, OsGuestProfileId};
use vm_security::{validate_import_disk_path, validate_path_within_root, validate_vbox_file_path};

use crate::error::StorageError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VboxAdapterSummary {
    pub slot: u32,
    pub mode: NetworkMode,
    pub nic_model: NicModel,
    pub original_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VboxMachineImportSpec {
    pub vbox_path: PathBuf,
    pub name: String,
    pub vbox_os_type: String,
    pub os_profile: OsGuestProfileId,
    pub vcpus: u32,
    pub ram_mb: u64,
    pub original_ram_mb: u64,
    pub firmware: FirmwareMode,
    pub tpm_enabled: bool,
    pub disk_bus: DiskBus,
    pub rtc_localtime: bool,
    pub primary_disk_path: Option<PathBuf>,
    pub has_snapshots: bool,
    pub guest_additions_detected: bool,
    pub adapters: Vec<VboxAdapterSummary>,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

/// Rounds an arbitrary VirtualBox RAM allocation (in MiB) to the nearest valid IronBox
/// multiple of 64 MiB within `[256, 262_144]`.
pub fn align_ram_mb(ram_mb: u64) -> u64 {
    let clamped = ram_mb.clamp(256, 262_144);
    let rounded = ((clamped + 32) / 64) * 64;
    rounded.clamp(256, 262_144)
}

/// Parses a VirtualBox `.vbox` XML definition file strictly as read-only data
/// (no external entity resolution, no network access, 4 MiB file-size cap).
pub fn parse_vbox_file(vbox_path: &Path) -> Result<VboxMachineImportSpec, StorageError> {
    let canonical = validate_vbox_file_path(vbox_path)?;
    let xml = std::fs::read_to_string(&canonical)?;
    let base_dir = canonical.parent().unwrap_or_else(|| Path::new("."));
    parse_vbox_xml(&canonical, base_dir, &xml)
}

pub fn parse_vbox_xml(
    vbox_path: &Path,
    base_dir: &Path,
    xml: &str,
) -> Result<VboxMachineImportSpec, StorageError> {
    let mut warnings = Vec::new();
    let mut notes = Vec::new();

    let machine_tag = find_opening_tag(xml, "Machine").ok_or_else(|| {
        StorageError::ParseError("Invalid .vbox file: missing <Machine ...> element.".into())
    })?;

    let raw_name = get_attr(machine_tag, "name")
        .unwrap_or_else(|| {
            vbox_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Imported VM")
                .to_string()
        })
        .trim()
        .to_string();
    let name = if raw_name.is_empty() {
        "Imported VM".to_string()
    } else {
        raw_name.chars().take(80).collect()
    };

    let vbox_os_type = get_attr(machine_tag, "OSType").unwrap_or_default();
    let os_profile = map_vbox_os_type(&vbox_os_type);

    // Memory
    let original_ram_mb = find_opening_tag(xml, "Memory")
        .and_then(|t| get_attr(t, "RAMSize"))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(4096);
    let ram_mb = align_ram_mb(original_ram_mb);
    if ram_mb != original_ram_mb {
        notes.push(format!(
            "RAM rounded from {original_ram_mb} MiB to {ram_mb} MiB (64 MiB alignment required by QEMU/WHPX)."
        ));
    }

    // CPU
    let raw_vcpus = find_opening_tag(xml, "CPU")
        .and_then(|t| get_attr(t, "count"))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(2);
    let vcpus = raw_vcpus.clamp(1, 64);

    // Firmware: `<Firmware type="EFI"/>` or `<Firmware type="EFI64"/>` vs empty `<Firmware/>` (BIOS)
    let firmware = match find_opening_tag(xml, "Firmware")
        .and_then(|t| get_attr(t, "type"))
        .map(|s| s.to_ascii_uppercase())
        .as_deref()
    {
        Some("EFI") | Some("EFI64") | Some("EFI32") | Some("EFIDUAL") => FirmwareMode::Uefi,
        _ => FirmwareMode::Bios,
    };
    if firmware == FirmwareMode::Bios {
        notes.push(
            "Detected Legacy BIOS firmware in VirtualBox — keeping BIOS mode so the installed MBR/GRUB or Windows bootloader boots cleanly."
                .into(),
        );
    }

    // TPM
    let tpm_enabled = find_opening_tag(xml, "TPM")
        .and_then(|t| get_attr(t, "type"))
        .map(|t| !t.eq_ignore_ascii_case("none"))
        .unwrap_or(false);

    // RTC
    let rtc_localtime = find_opening_tag(xml, "RTC")
        .and_then(|t| get_attr(t, "localOrUTC"))
        .map(|v| v.eq_ignore_ascii_case("local"))
        .unwrap_or_else(|| os_profile.is_windows());

    // HardDisks & snapshot chain detection
    let hard_disk_tags = find_all_opening_tags(xml, "HardDisk");
    let has_snapshots = xml.contains("<Snapshot ") || hard_disk_tags.len() > 1;
    if has_snapshots {
        warnings.push(
            "VirtualBox snapshots or multiple HardDisk entries were detected. If this VM uses differencing snapshot disks, merge snapshots in VirtualBox first or choose the latest leaf disk so recent changes are included."
                .into(),
        );
    }

    // Prefer the HardDisk UUID attached to a StorageController, falling back to the first HardDisk
    let attached_uuid = extract_attached_harddisk_uuid(xml);
    let selected_disk_tag = attached_uuid
        .as_deref()
        .and_then(|uuid| {
            hard_disk_tags
                .iter()
                .copied()
                .find(|tag| get_attr(tag, "uuid").as_deref() == Some(uuid))
        })
        .or_else(|| hard_disk_tags.first().copied());

    let mut primary_disk_path = None;
    if let Some(loc) = selected_disk_tag.and_then(|tag| get_attr(tag, "location")) {
        let raw_loc = PathBuf::from(&loc);
        // Reject UNC network paths, absolute external paths, and parent traversals in untrusted
        // `.vbox` XML to prevent automatic outbound SMB / Net-NTLMv2 leaks or cross-directory reads.
        if raw_loc.is_absolute()
            || loc.starts_with(r"\\")
            || loc.starts_with("//")
            || loc.contains("..")
        {
            warnings.push(format!(
                "Ignored external or absolute HardDisk path '{loc}' in .vbox XML for security. Browse and select the local .vdi/.vmdk file directly if intentional."
            ));
        } else {
            let joined = base_dir.join(&raw_loc);
            match validate_path_within_root(base_dir, &joined)
                .and_then(|jailed| validate_import_disk_path(&jailed))
            {
                Ok(validated) => primary_disk_path = Some(validated),
                Err(_) => {
                    warnings.push(format!(
                        "Referenced disk '{loc}' was not found as a valid local disk inside the .vbox directory. Browse and select the disk file directly instead."
                    ));
                }
            }
        }
    }

    if primary_disk_path.is_none() && warnings.is_empty() {
        warnings.push(
            "Could not automatically locate a HardDisk entry inside this .vbox file. Select the .vdi/.vmdk file directly instead."
                .into(),
        );
    }

    // Storage controller bus for the attached hard disk
    let disk_bus = detect_harddisk_bus(xml);

    // Network adapters
    let mut adapters = Vec::new();
    for block in extract_element_blocks(xml, "Adapter") {
        let enabled = get_attr(block.opening_tag, "enabled")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if !enabled {
            continue;
        }
        let slot = get_attr(block.opening_tag, "slot")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(adapters.len() as u32);
        let nic_model = match get_attr(block.opening_tag, "type")
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("virtio") => NicModel::VirtioNet,
            Some("am79c970a") | Some("am79c973") => NicModel::Rtl8139,
            _ => NicModel::E1000e,
        };

        // Strip `<DisabledModes>...</DisabledModes>` before inspecting active attachment mode
        let active_body = strip_element_block(block.inner, "DisabledModes");
        let (mode, original_mode) = if active_body.contains("<NAT") {
            (NetworkMode::Nat, "NAT".to_string())
        } else if active_body.contains("<HostOnlyInterface") {
            notes.push(format!(
                "Adapter {slot} (VirtualBox Host-Only) mapped to IronBox's built-in Isolated Lab switch (DHCP 10.66.0.0/24)."
            ));
            (NetworkMode::Isolated, "Host-Only".to_string())
        } else if active_body.contains("<InternalNetwork") {
            (NetworkMode::Isolated, "Internal Network".to_string())
        } else if active_body.contains("<BridgedInterface") {
            notes.push(format!(
                "Adapter {slot} (VirtualBox Bridged) safely defaulted to NAT so host networking is not modified automatically."
            ));
            (NetworkMode::Nat, "Bridged".to_string())
        } else {
            (NetworkMode::Nat, "Other".to_string())
        };

        adapters.push(VboxAdapterSummary {
            slot,
            mode,
            nic_model,
            original_mode,
        });
    }
    if adapters.is_empty() {
        adapters.push(VboxAdapterSummary {
            slot: 0,
            mode: NetworkMode::Nat,
            nic_model: NicModel::E1000e,
            original_mode: "Default NAT".to_string(),
        });
    }

    // Detect VirtualBox Guest Additions
    let guest_additions_detected = xml.contains("/VirtualBox/GuestAdd/Version");
    if guest_additions_detected {
        notes.push(
            "VirtualBox Guest Additions were detected in guest metadata. The copied VM boots normally under QEMU/WHPX; for clipboard sharing inside IronBox you can optionally install 'spice-vdagent' inside the guest."
                .into(),
        );
    }

    Ok(VboxMachineImportSpec {
        vbox_path: vbox_path.to_path_buf(),
        name,
        vbox_os_type,
        os_profile,
        vcpus,
        ram_mb,
        original_ram_mb,
        firmware,
        tpm_enabled,
        disk_bus,
        rtc_localtime,
        primary_disk_path,
        has_snapshots,
        guest_additions_detected,
        adapters,
        warnings,
        notes,
    })
}

fn map_vbox_os_type(os_type: &str) -> OsGuestProfileId {
    let lower = os_type.to_ascii_lowercase();
    if lower.contains("ubuntu") {
        OsGuestProfileId::Ubuntu
    } else if lower.contains("kali") {
        OsGuestProfileId::KaliLinux
    } else if lower.contains("parrot") {
        OsGuestProfileId::ParrotOs
    } else if lower.contains("debian") {
        OsGuestProfileId::Debian
    } else if lower.contains("fedora") {
        OsGuestProfileId::Fedora
    } else if lower.contains("arch") {
        OsGuestProfileId::ArchLinux
    } else if lower.contains("windows11") || lower.contains("win11") {
        OsGuestProfileId::Windows11
    } else if lower.contains("windows10") || lower.contains("win10") {
        OsGuestProfileId::Windows10
    } else if lower.contains("windows20") || lower.contains("winserver") {
        OsGuestProfileId::WindowsServer
    } else if lower.contains("linux") {
        OsGuestProfileId::CustomLinux
    } else {
        OsGuestProfileId::CustomOther
    }
}

fn detect_harddisk_bus(xml: &str) -> DiskBus {
    for block in extract_element_blocks(xml, "StorageController") {
        if !block.inner.contains("type=\"HardDisk\"") {
            continue;
        }
        let ctrl_type = get_attr(block.opening_tag, "type")
            .unwrap_or_default()
            .to_ascii_uppercase();
        return match ctrl_type.as_str() {
            "AHCI" | "INTELAHCI" => DiskBus::Sata,
            "VIRTIO" | "VIRTIOSCSI" => DiskBus::VirtioScsi,
            "LSILOGIC" | "LSILOGICSAS" | "BUSLOGIC" => DiskBus::VirtioScsi,
            "PIIX4" | "PIIX3" | "ICH6" => DiskBus::Ide,
            _ => DiskBus::Sata,
        };
    }
    DiskBus::Sata
}

fn extract_attached_harddisk_uuid(xml: &str) -> Option<String> {
    for block in extract_element_blocks(xml, "AttachedDevice") {
        if get_attr(block.opening_tag, "type").as_deref() == Some("HardDisk") {
            if let Some(img_tag) = find_opening_tag(block.inner, "Image") {
                if let Some(uuid) = get_attr(img_tag, "uuid") {
                    return Some(uuid);
                }
            }
        }
    }
    None
}

struct ElementBlock<'a> {
    opening_tag: &'a str,
    inner: &'a str,
}

fn find_opening_tag<'a>(xml: &'a str, tag_name: &str) -> Option<&'a str> {
    find_all_opening_tags(xml, tag_name).into_iter().next()
}

fn find_all_opening_tags<'a>(xml: &'a str, tag_name: &str) -> Vec<&'a str> {
    let mut results = Vec::new();
    let needle = format!("<{tag_name}");
    let mut search_from = 0;
    while let Some(rel_idx) = xml[search_from..].find(&needle) {
        let start = search_from + rel_idx;
        let after_name = start + needle.len();
        let next_char = xml[after_name..].chars().next();
        if matches!(next_char, Some(' ' | '\t' | '\r' | '\n' | '>' | '/')) {
            if let Some(end_rel) = xml[start..].find('>') {
                let end = start + end_rel + 1;
                results.push(&xml[start..end]);
                search_from = end;
                continue;
            }
        }
        search_from = after_name;
    }
    results
}

fn extract_element_blocks<'a>(xml: &'a str, tag_name: &str) -> Vec<ElementBlock<'a>> {
    let mut blocks = Vec::new();
    let open_needle = format!("<{tag_name}");
    let close_needle = format!("</{tag_name}>");
    let mut cursor = 0;
    while let Some(rel_idx) = xml[cursor..].find(&open_needle) {
        let start = cursor + rel_idx;
        let after_name = start + open_needle.len();
        let next_char = xml[after_name..].chars().next();
        if !matches!(next_char, Some(' ' | '\t' | '\r' | '\n' | '>' | '/')) {
            cursor = after_name;
            continue;
        }
        let Some(tag_end_rel) = xml[start..].find('>') else {
            break;
        };
        let tag_end = start + tag_end_rel + 1;
        let opening_tag = &xml[start..tag_end];
        if opening_tag.ends_with("/>") {
            blocks.push(ElementBlock {
                opening_tag,
                inner: "",
            });
            cursor = tag_end;
        } else if let Some(close_rel) = xml[tag_end..].find(&close_needle) {
            let inner_end = tag_end + close_rel;
            blocks.push(ElementBlock {
                opening_tag,
                inner: &xml[tag_end..inner_end],
            });
            cursor = inner_end + close_needle.len();
        } else {
            cursor = tag_end;
        }
    }
    blocks
}

fn strip_element_block(xml: &str, tag_name: &str) -> String {
    let open_needle = format!("<{tag_name}");
    let close_needle = format!("</{tag_name}>");
    let mut out = String::with_capacity(xml.len());
    let mut cursor = 0;
    while let Some(rel_start) = xml[cursor..].find(&open_needle) {
        let start = cursor + rel_start;
        out.push_str(&xml[cursor..start]);
        if let Some(close_rel) = xml[start..].find(&close_needle) {
            cursor = start + close_rel + close_needle.len();
        } else {
            out.push_str(&xml[start..]);
            return out;
        }
    }
    out.push_str(&xml[cursor..]);
    out
}

fn get_attr(tag: &str, attr_name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let pattern = format!("{attr_name}={quote}");
        let mut search = 0;
        while let Some(rel) = tag[search..].find(&pattern) {
            let pos = search + rel;
            // Ensure attribute name starts on whitespace boundary (not a suffix of another attr)
            let boundary_ok = pos == 0
                || tag[..pos]
                    .chars()
                    .last()
                    .map(|c| c.is_whitespace())
                    .unwrap_or(false);
            if boundary_ok {
                let val_start = pos + pattern.len();
                if let Some(val_end_rel) = tag[val_start..].find(quote) {
                    return Some(unescape_xml_entities(
                        &tag[val_start..val_start + val_end_rel],
                    ));
                }
            }
            search = pos + pattern.len();
        }
    }
    None
}

fn unescape_xml_entities(input: &str) -> String {
    input
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_real_virtualbox_7_ubuntu_bios_schema() {
        let dir = tempdir().unwrap();
        let vdi = dir.path().join("ubuntu-lab.vdi");
        std::fs::write(&vdi, b"fake vdi").unwrap();
        let vbox = dir.path().join("ubuntu-lab.vbox");

        let xml = r#"<?xml version="1.0"?>
<VirtualBox xmlns="http://www.virtualbox.org/" version="1.19-windows">
  <Machine uuid="{11111111-2222-3333-4444-555555555555}" name="ubuntu-lab" OSType="Ubuntu25_64">
    <MediaRegistry>
      <HardDisks>
        <HardDisk uuid="{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}" location="ubuntu-lab.vdi" format="VDI" type="Normal"/>
      </HardDisks>
    </MediaRegistry>
    <Hardware>
      <Memory RAMSize="8715"/>
      <Firmware/>
      <BIOS><IOAPIC enabled="true"/></BIOS>
      <Network>
        <Adapter slot="0" enabled="true" MACAddress="080027000001" type="82540EM">
          <NAT localhost-reachable="true"/>
        </Adapter>
        <Adapter slot="1" enabled="true" MACAddress="080027000002" type="82540EM">
          <DisabledModes><NAT localhost-reachable="true"/></DisabledModes>
          <HostOnlyInterface name="VirtualBox Host-Only Ethernet Adapter"/>
        </Adapter>
      </Network>
      <GuestProperties>
        <GuestProperty name="/VirtualBox/GuestAdd/Version" value="7.2.6"/>
      </GuestProperties>
      <StorageControllers>
        <StorageController name="SATA" type="AHCI" PortCount="1">
          <AttachedDevice type="HardDisk" port="0" device="0">
            <Image uuid="{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"/>
          </AttachedDevice>
        </StorageController>
      </StorageControllers>
      <RTC localOrUTC="UTC"/>
      <CPU count="9"/>
    </Hardware>
  </Machine>
</VirtualBox>"#;

        let spec = parse_vbox_xml(&vbox, dir.path(), xml).unwrap();
        assert_eq!(spec.name, "ubuntu-lab");
        assert_eq!(spec.os_profile, OsGuestProfileId::Ubuntu);
        assert_eq!(spec.vcpus, 9);
        assert_eq!(spec.original_ram_mb, 8715);
        assert_eq!(spec.ram_mb, 8704);
        assert_eq!(spec.firmware, FirmwareMode::Bios);
        assert_eq!(spec.disk_bus, DiskBus::Sata);
        assert!(!spec.rtc_localtime);
        assert!(!spec.has_snapshots);
        assert!(spec.guest_additions_detected);
        assert_eq!(spec.adapters.len(), 2);
        assert_eq!(spec.adapters[0].mode, NetworkMode::Nat);
        assert_eq!(spec.adapters[1].mode, NetworkMode::Isolated);
        assert!(spec.primary_disk_path.unwrap().ends_with("ubuntu-lab.vdi"));
    }

    #[test]
    fn parses_uefi_windows11_vbox_schema() {
        let dir = tempdir().unwrap();
        let vbox = dir.path().join("win11.vbox");
        let xml = r#"<VirtualBox><Machine name="Win11 Lab" OSType="Windows11_64">
          <MediaRegistry><HardDisks>
            <HardDisk uuid="{111}" location="win11.vdi" format="VDI" type="Normal"/>
          </HardDisks></MediaRegistry>
          <Hardware>
            <Memory RAMSize="8192"/>
            <Firmware type="EFI"/>
            <TPM type="v2_0"/>
            <CPU count="4"/>
            <RTC localOrUTC="local"/>
          </Hardware>
        </Machine></VirtualBox>"#;
        let spec = parse_vbox_xml(&vbox, dir.path(), xml).unwrap();
        assert_eq!(spec.os_profile, OsGuestProfileId::Windows11);
        assert_eq!(spec.firmware, FirmwareMode::Uefi);
        assert!(spec.tpm_enabled);
        assert!(spec.rtc_localtime);
        assert_eq!(spec.ram_mb, 8192);
    }
}
