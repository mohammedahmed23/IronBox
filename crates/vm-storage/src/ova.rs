use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vm_core::{DiskBus, FirmwareMode, OsGuestProfileId};
use vm_security::{canonicalize_for_create, validate_ova_or_ovf_path, validate_path_within_root};

use crate::disk::{import_disk_to_qcow2, inspect_disk, run_qemu_img, DiskInfo};
use crate::error::StorageError;
use crate::vbox_import::align_ram_mb;

const MAX_OVF_BYTES: u64 = 4 * 1024 * 1024;
const TAR_BLOCK: usize = 512;
const MAX_TAR_ENTRIES: usize = 4096;

const WINDOWS_RESERVED_SLUGS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

struct TempPathGuard {
    path: PathBuf,
    is_dir: bool,
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.is_dir {
            let _ = std::fs::remove_dir_all(&self.path);
        } else {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OvaImportSpec {
    pub source_path: PathBuf,
    pub is_ova_archive: bool,
    pub name: String,
    pub os_profile: OsGuestProfileId,
    pub vcpus: u32,
    pub ram_mb: u64,
    pub firmware: FirmwareMode,
    pub disk_bus: DiskBus,
    pub disk_entry_name: Option<String>,
    pub disk_size_bytes: Option<u64>,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OvaExportResult {
    pub ova_path: PathBuf,
    pub size_bytes: u64,
    pub sha256_manifest_included: bool,
}

/// Inspects an `.ova` TAR archive or `.ovf` XML descriptor strictly read-only.
pub fn inspect_ova_or_ovf(path: &Path) -> Result<OvaImportSpec, StorageError> {
    let canonical = validate_ova_or_ovf_path(path)?;
    let ext = canonical
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());

    if ext.as_deref() == Some("ovf") {
        let meta = std::fs::metadata(&canonical)?;
        if meta.len() > MAX_OVF_BYTES {
            return Err(StorageError::ConstraintViolation(
                "OVF XML descriptor exceeds the 4 MiB safety limit.".into(),
            ));
        }
        let xml = std::fs::read_to_string(&canonical)?;
        let mut spec = parse_ovf_xml(&canonical, false, &xml);
        if let Some(ref disk_name) = spec.disk_entry_name {
            let safe_disk = validate_tar_member_name(disk_name)?;
            let ovf_dir = canonical.parent().unwrap_or_else(|| Path::new("."));
            let sibling = validate_path_within_root(ovf_dir, &ovf_dir.join(&safe_disk))?;
            if let Ok(m) = std::fs::metadata(&sibling) {
                spec.disk_size_bytes = Some(m.len());
            } else {
                spec.warnings.push(format!(
                    "Referenced disk file '{safe_disk}' was not found next to this .ovf file."
                ));
            }
        }
        return Ok(spec);
    }

    // `.ova` is a POSIX TAR archive containing `.ovf` + `.vmdk` (+ optional `.mf`)
    let mut file = File::open(&canonical)?;
    let entries = scan_tar_entries(&mut file)?;

    let ovf_entry = entries
        .iter()
        .find(|e| e.name.to_ascii_lowercase().ends_with(".ovf"))
        .ok_or_else(|| {
            StorageError::ParseError("Invalid .ova archive: no .ovf descriptor found.".into())
        })?;

    if ovf_entry.size > MAX_OVF_BYTES {
        return Err(StorageError::ConstraintViolation(
            "OVF descriptor inside .ova exceeds 4 MiB limit.".into(),
        ));
    }

    file.seek(SeekFrom::Start(ovf_entry.data_offset))?;
    let mut ovf_buf = vec![0u8; ovf_entry.size as usize];
    file.read_exact(&mut ovf_buf)?;
    let xml = String::from_utf8_lossy(&ovf_buf).into_owned();

    let mut spec = parse_ovf_xml(&canonical, true, &xml);

    // Match referenced disk filename or first .vmdk/.vdi/.qcow2 entry inside the TAR
    let disk_entry = spec
        .disk_entry_name
        .as_deref()
        .and_then(|wanted| {
            entries.iter().find(|e| {
                e.name.eq_ignore_ascii_case(wanted)
                    || Path::new(&e.name)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|f| f.eq_ignore_ascii_case(wanted))
                        .unwrap_or(false)
            })
        })
        .or_else(|| {
            entries.iter().find(|e| {
                let lower = e.name.to_ascii_lowercase();
                lower.ends_with(".vmdk") || lower.ends_with(".vdi") || lower.ends_with(".qcow2")
            })
        });

    if let Some(de) = disk_entry {
        spec.disk_entry_name = Some(de.name.clone());
        spec.disk_size_bytes = Some(de.size);
    } else {
        spec.warnings.push(
            "No virtual disk (.vmdk/.vdi/.qcow2) entry was found inside this .ova archive.".into(),
        );
    }
    Ok(spec)
}

/// Safely extracts the primary disk from an `.ova` (or sibling disk from an `.ovf`) and converts
/// it into a standalone QCOW2 v3 image inside `storage_root`. Cleans up any staging files.
pub async fn extract_ova_disk_to_qcow2(
    qemu_img: &Path,
    storage_root: &Path,
    ova_or_ovf_path: &Path,
    dest_qcow2_path: &Path,
) -> Result<DiskInfo, StorageError> {
    let spec = inspect_ova_or_ovf(ova_or_ovf_path)?;
    let disk_name = spec.disk_entry_name.ok_or_else(|| {
        StorageError::ConstraintViolation("No virtual disk found in OVA/OVF appliance.".into())
    })?;

    if !spec.is_ova_archive {
        let safe_disk = validate_tar_member_name(&disk_name)?;
        let ovf_dir = spec.source_path.parent().unwrap_or_else(|| Path::new("."));
        let sibling = validate_path_within_root(ovf_dir, &ovf_dir.join(&safe_disk))?;
        return import_disk_to_qcow2(qemu_img, storage_root, &sibling, dest_qcow2_path).await;
    }

    std::fs::create_dir_all(storage_root)?;
    let canonical_dst = validate_path_within_root(storage_root, dest_qcow2_path)?;
    let parent = canonical_dst
        .parent()
        .ok_or_else(|| StorageError::ConstraintViolation("Invalid destination disk path".into()))?;
    std::fs::create_dir_all(parent)?;

    let ext = Path::new(&disk_name)
        .extension()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && s.len() <= 10 && s.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or("vmdk");
    let staging = parent.join(format!("_ova_staging_{}.{ext}", uuid_stub()));
    let _staging_guard = TempPathGuard {
        path: staging.clone(),
        is_dir: false,
    };

    // Extract single target disk entry safely in blocking thread
    let src_ova = spec.source_path.clone();
    let staging_clone = staging.clone();
    let wanted = disk_name.clone();
    tokio::task::spawn_blocking(move || {
        extract_single_tar_entry(&src_ova, &wanted, &staging_clone)
    })
    .await
    .map_err(|e| StorageError::ConstraintViolation(format!("OVA extract task failed: {e}")))??;

    import_disk_to_qcow2(qemu_img, storage_root, &staging, &canonical_dst).await
}

/// Exports a stopped IronBox virtual machine into a portable OVF 1.0 `.ova` archive
/// (`<slug>.ovf` + `<slug>.mf` SHA-256 manifest + streamOptimized `.vmdk`) compatible with
/// VirtualBox, VMware Workstation, and IronBox.
#[allow(clippy::too_many_arguments)]
pub async fn export_vm_to_ova(
    qemu_img: &Path,
    storage_root: &Path,
    vm_name: &str,
    primary_disk_path: &Path,
    vcpus: u32,
    ram_mb: u64,
    os_profile: OsGuestProfileId,
    dest_ova_path: &Path,
) -> Result<OvaExportResult, StorageError> {
    let canonical_disk = validate_path_within_root(storage_root, primary_disk_path)?;
    let disk_info = inspect_disk(qemu_img, storage_root, &canonical_disk).await?;
    let canonical_out = canonicalize_for_create(dest_ova_path)?;
    if let Some(parent) = canonical_out.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let raw_slug: String = vm_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    let slug = if raw_slug.is_empty() {
        "ironbox-export".to_string()
    } else if WINDOWS_RESERVED_SLUGS.contains(&raw_slug.to_ascii_uppercase().as_str()) {
        format!("vm-{raw_slug}")
    } else {
        raw_slug
    };

    let stage_dir = storage_root.join(format!("_ova_export_{}", uuid_stub()));
    std::fs::create_dir_all(&stage_dir)?;
    let _stage_guard = TempPathGuard {
        path: stage_dir.clone(),
        is_dir: true,
    };

    let vmdk_name = format!("{slug}-disk0.vmdk");
    let ovf_name = format!("{slug}.ovf");
    let mf_name = format!("{slug}.mf");
    let vmdk_path = stage_dir.join(&vmdk_name);
    let ovf_path = stage_dir.join(&ovf_name);
    let mf_path = stage_dir.join(&mf_name);

    let args = vec![
        "convert".to_string(),
        "-O".to_string(),
        "vmdk".to_string(),
        "-o".to_string(),
        "subformat=streamOptimized".to_string(),
        canonical_disk.to_string_lossy().into_owned(),
        vmdk_path.to_string_lossy().into_owned(),
    ];
    run_qemu_img(qemu_img, &args).await?;

    let vmdk_file_size = std::fs::metadata(&vmdk_path)?.len();
    let ovf_xml = build_ovf_1_0_xml(
        vm_name,
        &vmdk_name,
        vmdk_file_size,
        disk_info.virtual_size_bytes,
        vcpus,
        ram_mb,
        os_profile,
    );
    std::fs::write(&ovf_path, ovf_xml.as_bytes())?;

    let out_clone = canonical_out.clone();
    let size_bytes = tokio::task::spawn_blocking(move || -> Result<u64, StorageError> {
        let ovf_hash = sha256_file(&ovf_path)?;
        let vmdk_hash = sha256_file(&vmdk_path)?;
        let manifest =
            format!("SHA256({ovf_name})= {ovf_hash}\nSHA256({vmdk_name})= {vmdk_hash}\n");
        std::fs::write(&mf_path, manifest.as_bytes())?;

        write_tar_archive(
            &out_clone,
            &[
                (&ovf_name, &ovf_path),
                (&mf_name, &mf_path),
                (&vmdk_name, &vmdk_path),
            ],
        )?;
        Ok(std::fs::metadata(&out_clone)?.len())
    })
    .await
    .map_err(|e| StorageError::ConstraintViolation(format!("OVA packing task failed: {e}")))??;

    Ok(OvaExportResult {
        ova_path: canonical_out,
        size_bytes,
        sha256_manifest_included: true,
    })
}

fn uuid_stub() -> String {
    let now = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    format!("{:x}", now)
}

fn build_ovf_1_0_xml(
    vm_name: &str,
    vmdk_filename: &str,
    vmdk_compressed_size: u64,
    virtual_capacity_bytes: u64,
    vcpus: u32,
    ram_mb: u64,
    os_profile: OsGuestProfileId,
) -> String {
    let escaped_name = vm_name
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let (ovf_os_id, ovf_os_desc) = match os_profile {
        OsGuestProfileId::Ubuntu => (94, "Ubuntu (64-bit)"),
        OsGuestProfileId::Debian | OsGuestProfileId::KaliLinux | OsGuestProfileId::ParrotOs => {
            (96, "Debian GNU/Linux (64-bit)")
        }
        OsGuestProfileId::Fedora => (101, "Linux 2.6/3.x/4.x/6.x (64-bit)"),
        OsGuestProfileId::Windows10 | OsGuestProfileId::Windows11 => {
            (105, "Windows 10/11 (64-bit)")
        }
        OsGuestProfileId::WindowsServer => (116, "Windows Server (64-bit)"),
        _ => (101, "Other Linux (64-bit)"),
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Envelope ovf:version="1.0" xml:lang="en-US"
  xmlns="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
  xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData">
  <References>
    <File ovf:id="file1" ovf:href="{vmdk_filename}" ovf:size="{vmdk_compressed_size}"/>
  </References>
  <DiskSection>
    <Info>Virtual disk information</Info>
    <Disk ovf:capacity="{virtual_capacity_bytes}" ovf:capacityAllocationUnits="byte" ovf:diskId="vmdisk1" ovf:fileRef="file1" ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>
  </DiskSection>
  <VirtualSystem ovf:id="{escaped_name}">
    <Info>Exported from IronBox</Info>
    <Name>{escaped_name}</Name>
    <OperatingSystemSection ovf:id="{ovf_os_id}">
      <Info>Guest Operating System</Info>
      <Description>{ovf_os_desc}</Description>
    </OperatingSystemSection>
    <VirtualHardwareSection>
      <Info>Virtual hardware requirements</Info>
      <System>
        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>
        <vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>{escaped_name}</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>vmx-14</vssd:VirtualSystemType>
      </System>
      <Item>
        <rasd:ElementName>{vcpus} virtual CPU(s)</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID>
        <rasd:ResourceType>3</rasd:ResourceType>
        <rasd:VirtualQuantity>{vcpus}</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:AllocationUnits>MegaBytes</rasd:AllocationUnits>
        <rasd:ElementName>{ram_mb} MB of memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID>
        <rasd:ResourceType>4</rasd:ResourceType>
        <rasd:VirtualQuantity>{ram_mb}</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:Address>0</rasd:Address>
        <rasd:ElementName>SATA Controller 0</rasd:ElementName>
        <rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>AHCI</rasd:ResourceSubType>
        <rasd:ResourceType>20</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AddressOnParent>0</rasd:AddressOnParent>
        <rasd:ElementName>Hard Disk 1</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/vmdisk1</rasd:HostResource>
        <rasd:InstanceID>4</rasd:InstanceID>
        <rasd:Parent>3</rasd:Parent>
        <rasd:ResourceType>17</rasd:ResourceType>
      </Item>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>
"#
    )
}

fn parse_ovf_xml(source_path: &Path, is_ova_archive: bool, xml: &str) -> OvaImportSpec {
    let mut warnings = Vec::new();
    let mut notes = vec![
        "OVA/OVF appliance will be safely extracted and converted to a standalone QCOW2 copy."
            .to_string(),
    ];

    let name = extract_tag_text(xml, "Name")
        .or_else(|| extract_tag_text(xml, "vssd:VirtualSystemIdentifier"))
        .unwrap_or_else(|| {
            source_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Imported Appliance")
                .to_string()
        })
        .trim()
        .chars()
        .take(80)
        .collect::<String>();

    let os_hint = format!(
        "{} {}",
        extract_tag_text(xml, "Description").unwrap_or_default(),
        name
    )
    .to_ascii_lowercase();
    let os_profile = if os_hint.contains("kali") {
        OsGuestProfileId::KaliLinux
    } else if os_hint.contains("ubuntu") {
        OsGuestProfileId::Ubuntu
    } else if os_hint.contains("debian") {
        OsGuestProfileId::Debian
    } else if os_hint.contains("fedora") {
        OsGuestProfileId::Fedora
    } else if os_hint.contains("arch") {
        OsGuestProfileId::ArchLinux
    } else if os_hint.contains("parrot") {
        OsGuestProfileId::ParrotOs
    } else if os_hint.contains("windows 11") || os_hint.contains("win11") {
        OsGuestProfileId::Windows11
    } else if os_hint.contains("windows server") {
        OsGuestProfileId::WindowsServer
    } else if os_hint.contains("windows") {
        OsGuestProfileId::Windows10
    } else {
        OsGuestProfileId::CustomLinux
    };

    let mut vcpus: u32 = 2;
    let mut ram_mb: u64 = 4096;
    for item in split_items(xml) {
        let rtype = extract_tag_text(item, "rasd:ResourceType")
            .or_else(|| extract_tag_text(item, "ResourceType"));
        let qty = extract_tag_text(item, "rasd:VirtualQuantity")
            .or_else(|| extract_tag_text(item, "VirtualQuantity"))
            .and_then(|v| v.trim().parse::<u64>().ok());
        match (rtype.as_deref().map(str::trim), qty) {
            (Some("3"), Some(c)) => vcpus = (c as u32).clamp(1, 64),
            (Some("4"), Some(m)) => {
                // Handle byte/KB/MB units if specified
                let units = extract_tag_text(item, "rasd:AllocationUnits")
                    .or_else(|| extract_tag_text(item, "AllocationUnits"))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let mb = if units.contains("giga") || units.contains("2^30") {
                    m.saturating_mul(1024)
                } else if units.contains("mega") || units.contains("2^20") {
                    m
                } else if units.contains("kilo") || units.contains("2^10") {
                    m / 1024
                } else if units.trim() == "byte" || units.trim() == "bytes" {
                    m / (1024 * 1024)
                } else {
                    m
                };
                ram_mb = align_ram_mb(mb);
            }
            _ => {}
        }
    }

    let xml_lower = xml.to_ascii_lowercase();
    let firmware = if xml_lower.contains("ovf:key=\"firmware\" ovf:value=\"efi\"")
        || xml_lower.contains("ovf:key='firmware' ovf:value='efi'")
        || xml_lower.contains("key=\"firmware\" value=\"efi\"")
        || xml_lower.contains("<firmware type=\"efi")
        || xml_lower.contains("<firmware type='efi")
        || xml_lower.contains("uefi")
    {
        FirmwareMode::Uefi
    } else {
        FirmwareMode::Bios
    };

    let disk_entry_name = extract_ovf_href(xml);
    if disk_entry_name.is_none() {
        warnings.push("Could not find an <File ovf:href=...> disk reference in OVF XML.".into());
    }
    if firmware == FirmwareMode::Bios {
        notes.push(
            "Defaulting to Legacy BIOS + SATA AHCI for maximum compatibility with VirtualBox/VMware appliances."
                .into(),
        );
    }

    OvaImportSpec {
        source_path: source_path.to_path_buf(),
        is_ova_archive,
        name,
        os_profile,
        vcpus,
        ram_mb,
        firmware,
        disk_bus: DiskBus::Sata,
        disk_entry_name,
        disk_size_bytes: None,
        warnings,
        notes,
    }
}

fn extract_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut search = 0;
    while let Some(rel) = xml[search..].find(&open) {
        let start_idx = search + rel;
        let after = start_idx + open.len();
        let next_ch = xml[after..].chars().next();
        if matches!(next_ch, Some('>' | ' ' | '\t' | '\r' | '\n')) {
            let gt_rel = xml[start_idx..].find('>')?;
            let val_start = start_idx + gt_rel + 1;
            let end_rel = xml[val_start..].find(&close)?;
            return Some(xml[val_start..val_start + end_rel].trim().to_string());
        }
        search = after;
    }
    None
}

fn split_items(xml: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut cursor = 0;
    while let Some(start_rel) = xml[cursor..].find("<Item") {
        let start = cursor + start_rel;
        if let Some(end_rel) = xml[start..].find("</Item>") {
            let end = start + end_rel + 7;
            items.push(&xml[start..end]);
            cursor = end;
        } else {
            break;
        }
    }
    items
}

fn extract_ovf_href(xml: &str) -> Option<String> {
    for (attr, quote) in [
        ("ovf:href=\"", '"'),
        ("ovf:href='", '\''),
        ("href=\"", '"'),
        ("href='", '\''),
    ] {
        let mut cursor = 0;
        while let Some(rel) = xml[cursor..].find(attr) {
            let val_start = cursor + rel + attr.len();
            if let Some(end_rel) = xml[val_start..].find(quote) {
                let candidate = &xml[val_start..val_start + end_rel];
                let lower = candidate.to_ascii_lowercase();
                if lower.ends_with(".vmdk")
                    || lower.ends_with(".vdi")
                    || lower.ends_with(".qcow2")
                    || lower.ends_with(".vhd")
                {
                    return Some(candidate.to_string());
                }
                cursor = val_start + end_rel + 1;
            } else {
                break;
            }
        }
    }
    None
}

// ---- Minimal Security-Hardened POSIX USTAR TAR Reader & Writer ----

struct TarEntryMeta {
    name: String,
    size: u64,
    data_offset: u64,
}

fn validate_tar_member_name(name: &str) -> Result<String, StorageError> {
    let clean = name.trim_start_matches("./");
    if clean.is_empty()
        || clean.starts_with('/')
        || clean.starts_with('\\')
        || clean.contains("..")
        || clean.contains(':')
        || clean.contains('\0')
    {
        return Err(StorageError::ConstraintViolation(format!(
            "Rejected unsafe TAR archive member path '{name}'"
        )));
    }
    Ok(clean.to_string())
}

fn checked_tar_padded_size(size: u64) -> Result<u64, StorageError> {
    let block = TAR_BLOCK as u64;
    let rem = size % block;
    if rem == 0 {
        Ok(size)
    } else {
        size.checked_add(block - rem).ok_or_else(|| {
            StorageError::ParseError("TAR member size overflow inside .ova archive.".into())
        })
    }
}

fn scan_tar_entries(file: &mut File) -> Result<Vec<TarEntryMeta>, StorageError> {
    let file_len = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    let mut entries = Vec::new();
    let mut hdr = [0u8; TAR_BLOCK];
    let mut pax_override_name: Option<String> = None;
    let mut pax_override_size: Option<u64> = None;
    let mut total_headers: usize = 0;

    loop {
        if total_headers >= MAX_TAR_ENTRIES {
            return Err(StorageError::ConstraintViolation(
                "OVA archive exceeds maximum safe TAR header count (4096).".into(),
            ));
        }
        let n = file.read(&mut hdr)?;
        if n == 0 || hdr.iter().all(|&b| b == 0) {
            break;
        }
        total_headers += 1;
        if n < TAR_BLOCK {
            return Err(StorageError::ParseError(
                "Truncated TAR header inside .ova archive.".into(),
            ));
        }

        let typeflag = hdr[156];
        let raw_name = cstr_from_bytes(&hdr[0..100]);
        let prefix = cstr_from_bytes(&hdr[345..500]);
        let full_name = if !prefix.is_empty() {
            format!("{prefix}/{raw_name}")
        } else {
            raw_name
        };

        let size = parse_tar_size(&hdr[124..136])?;
        let data_offset = file.stream_position()?;
        let padded = checked_tar_padded_size(size)?;
        let next_raw_offset = data_offset.checked_add(padded).ok_or_else(|| {
            StorageError::ParseError("TAR offset overflow inside .ova archive.".into())
        })?;

        // Handle PAX extended header (`x`) for files > 8 GiB or long names
        if typeflag == b'x' {
            if size > 65536 || next_raw_offset > file_len {
                return Err(StorageError::ParseError(
                    "Invalid or oversized PAX extended header inside .ova archive.".into(),
                ));
            }
            let mut pax_buf = vec![0u8; size as usize];
            file.read_exact(&mut pax_buf)?;
            let pax_str = String::from_utf8_lossy(&pax_buf);
            for line in pax_str.lines() {
                if let Some((_, kv)) = line.split_once(' ') {
                    if let Some(p) = kv.strip_prefix("path=") {
                        pax_override_name = Some(p.to_string());
                    } else if let Some(s) = kv.strip_prefix("size=") {
                        let parsed = s.parse::<u64>().map_err(|_| {
                            StorageError::ParseError(
                                "Invalid PAX size value inside .ova archive.".into(),
                            )
                        })?;
                        pax_override_size = Some(parsed);
                    }
                }
            }
            file.seek(SeekFrom::Start(next_raw_offset))?;
            continue;
        }

        // Only regular files (`0` or `\0`) are indexed; symlinks/devices ignored
        if typeflag == 0 || typeflag == b'0' {
            let final_name = pax_override_name.take().unwrap_or(full_name);
            let final_size = pax_override_size.take().unwrap_or(size);
            let final_padded = checked_tar_padded_size(final_size)?;
            let data_end = data_offset.checked_add(final_size).ok_or_else(|| {
                StorageError::ParseError("TAR member end overflow inside .ova archive.".into())
            })?;
            let next_offset = data_offset.checked_add(final_padded).ok_or_else(|| {
                StorageError::ParseError("TAR seek overflow inside .ova archive.".into())
            })?;
            if data_end > file_len || next_offset > file_len {
                return Err(StorageError::ParseError(
                    "TAR member size exceeds .ova archive bounds (truncated or crafted archive)."
                        .into(),
                ));
            }
            let safe_name = validate_tar_member_name(&final_name)?;
            entries.push(TarEntryMeta {
                name: safe_name,
                size: final_size,
                data_offset,
            });
            file.seek(SeekFrom::Start(next_offset))?;
        } else {
            pax_override_name = None;
            pax_override_size = None;
            if next_raw_offset > file_len {
                return Err(StorageError::ParseError(
                    "Non-file TAR entry exceeds .ova archive bounds.".into(),
                ));
            }
            file.seek(SeekFrom::Start(next_raw_offset))?;
        }
    }
    Ok(entries)
}

fn extract_single_tar_entry(
    ova_path: &Path,
    wanted_name: &str,
    dest_path: &Path,
) -> Result<(), StorageError> {
    let mut src = File::open(ova_path)?;
    let entries = scan_tar_entries(&mut src)?;
    let target = entries
        .into_iter()
        .find(|e| e.name.eq_ignore_ascii_case(wanted_name))
        .ok_or_else(|| {
            StorageError::ConstraintViolation(format!(
                "Disk entry '{wanted_name}' not found inside .ova archive."
            ))
        })?;

    src.seek(SeekFrom::Start(target.data_offset))?;
    let mut dst = File::create(dest_path)?;
    let mut remaining = target.size;
    let mut buf = vec![0u8; 256 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = src.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(StorageError::ParseError(
                "Unexpected EOF while extracting disk from .ova archive.".into(),
            ));
        }
        dst.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    dst.flush()?;
    Ok(())
}

fn build_pax_record(key: &str, value: &str) -> String {
    let body = format!(" {key}={value}\n");
    let mut total = body.len() + 1;
    loop {
        let candidate = body.len() + total.to_string().len();
        if candidate == total {
            break;
        }
        total = candidate;
    }
    format!("{total}{body}")
}

fn write_tar_archive(dest_path: &Path, files: &[(&str, &Path)]) -> Result<(), StorageError> {
    let mut out = File::create(dest_path)?;
    let mut copy_buf = vec![0u8; 256 * 1024];

    for &(member_name, src_path) in files {
        let safe_name = validate_tar_member_name(member_name)?;
        let size = std::fs::metadata(src_path)?.len();

        // Emit POSIX PAX extended header when file >= 8 GiB or filename > 100 bytes
        let mut pax_payload = String::new();
        if size >= 0o77777777777 {
            pax_payload.push_str(&build_pax_record("size", &size.to_string()));
        }
        if safe_name.len() > 100 {
            pax_payload.push_str(&build_pax_record("path", &safe_name));
        }
        if !pax_payload.is_empty() {
            let pax_hdr = build_ustar_header("PaxHeader", pax_payload.len() as u64, b'x')?;
            out.write_all(&pax_hdr)?;
            out.write_all(pax_payload.as_bytes())?;
            let rem = pax_payload.len() % TAR_BLOCK;
            if rem != 0 {
                out.write_all(&vec![0u8; TAR_BLOCK - rem])?;
            }
        }

        let ustar_name: String = safe_name.chars().take(100).collect();
        let hdr = build_ustar_header(&ustar_name, size.min(0o77777777777), b'0')?;
        out.write_all(&hdr)?;

        let mut src = File::open(src_path)?;
        let mut written: u64 = 0;
        loop {
            let n = src.read(&mut copy_buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&copy_buf[..n])?;
            written += n as u64;
        }
        let rem = (written % TAR_BLOCK as u64) as usize;
        if rem != 0 {
            out.write_all(&vec![0u8; TAR_BLOCK - rem])?;
        }
    }

    // Two 512-byte zero blocks terminate a POSIX TAR archive
    out.write_all(&[0u8; TAR_BLOCK * 2])?;
    out.flush()?;
    Ok(())
}

fn build_ustar_header(
    name: &str,
    size: u64,
    typeflag: u8,
) -> Result<[u8; TAR_BLOCK], StorageError> {
    if name.len() > 100 {
        return Err(StorageError::ConstraintViolation(format!(
            "TAR member name '{name}' exceeds 100 characters."
        )));
    }
    let mut hdr = [0u8; TAR_BLOCK];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    hdr[100..107].copy_from_slice(b"0000644");
    hdr[108..115].copy_from_slice(b"0000000");
    hdr[116..123].copy_from_slice(b"0000000");
    let size_oct = format!("{size:011o}");
    hdr[124..135].copy_from_slice(size_oct.as_bytes());
    let mtime = chrono::Utc::now().timestamp().max(0) as u64;
    let mtime_oct = format!("{mtime:011o}");
    hdr[136..147].copy_from_slice(mtime_oct.as_bytes());
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    let checksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk_str.as_bytes());
    Ok(hdr)
}

fn cstr_from_bytes(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn parse_tar_size(bytes: &[u8]) -> Result<u64, StorageError> {
    // Support GNU base-256 binary size encoding (`0x80` high bit) as well as ASCII octal.
    // Reject negative base-256 values (`0x40` sign bit) and >64-bit overflows.
    if bytes.len() == 12 && bytes[0] & 0x80 != 0 {
        if (bytes[0] & 0x40) != 0 || (bytes[0] & 0x3f) != 0 || bytes[1..4].iter().any(|&b| b != 0) {
            return Err(StorageError::ParseError(
                "Invalid or overflowing GNU base-256 TAR size header.".into(),
            ));
        }
        let mut val: u64 = 0;
        for &b in &bytes[4..12] {
            val = (val << 8) | u64::from(b);
        }
        return Ok(val);
    }
    let text = cstr_from_bytes(bytes);
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text.trim(), 8)
        .map_err(|e| StorageError::ParseError(format!("Invalid TAR octal size '{text}': {e}")))
}

fn sha256_file(path: &Path) -> Result<String, StorageError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn builds_packs_and_inspects_standard_ova_archive_roundtrip() {
        let dir = tempdir().unwrap();
        let ovf_xml = build_ovf_1_0_xml(
            "Kali Cyber Target",
            "kali-disk0.vmdk",
            1024,
            20 * 1024 * 1024 * 1024,
            4,
            4096,
            OsGuestProfileId::KaliLinux,
        );
        let ovf_file = dir.path().join("kali.ovf");
        let vmdk_file = dir.path().join("kali-disk0.vmdk");
        let ova_file = dir.path().join("kali.ova");

        std::fs::write(&ovf_file, ovf_xml.as_bytes()).unwrap();
        std::fs::write(&vmdk_file, vec![0x4b, 0x44, 0x4d, 0x56, 0x01, 0x02]).unwrap();

        write_tar_archive(
            &ova_file,
            &[("kali.ovf", &ovf_file), ("kali-disk0.vmdk", &vmdk_file)],
        )
        .unwrap();

        let spec = inspect_ova_or_ovf(&ova_file).unwrap();
        assert!(spec.is_ova_archive);
        assert_eq!(spec.name, "Kali Cyber Target");
        assert_eq!(spec.os_profile, OsGuestProfileId::KaliLinux);
        assert_eq!(spec.vcpus, 4);
        assert_eq!(spec.ram_mb, 4096);
        assert_eq!(spec.disk_entry_name.as_deref(), Some("kali-disk0.vmdk"));
        assert_eq!(spec.disk_size_bytes, Some(6));
    }

    #[test]
    fn pax_record_length_is_exact_across_digit_boundaries() {
        let short = build_pax_record("a", "b");
        assert_eq!(short, "6 a=b\n");
        assert_eq!(short.len(), 6);

        let large_size = build_pax_record("size", "10737418240");
        assert_eq!(large_size.len(), 20);
        assert!(large_size.starts_with("20 size=10737418240\n"));

        let long_path = build_pax_record("path", &"x".repeat(120));
        assert_eq!(long_path.len(), 130);
        assert!(long_path.starts_with("130 path="));
    }

    #[test]
    fn tar_member_validator_rejects_traversal() {
        assert!(validate_tar_member_name("../evil.vmdk").is_err());
        assert!(validate_tar_member_name("/etc/passwd").is_err());
        assert!(validate_tar_member_name("disk.vmdk:ads").is_err());
        assert_eq!(
            validate_tar_member_name("./clean.vmdk").unwrap(),
            "clean.vmdk"
        );
    }

    #[test]
    fn malicious_pax_u64_max_size_is_rejected_without_overflow() {
        let dir = tempdir().unwrap();
        let bad_ova = dir.path().join("overflow.ova");
        let mut out = File::create(&bad_ova).unwrap();

        let pax = build_pax_record("size", &u64::MAX.to_string());
        let pax_hdr = build_ustar_header("PaxHeader", pax.len() as u64, b'x').unwrap();
        out.write_all(&pax_hdr).unwrap();
        out.write_all(pax.as_bytes()).unwrap();
        let rem = pax.len() % TAR_BLOCK;
        if rem != 0 {
            out.write_all(&vec![0u8; TAR_BLOCK - rem]).unwrap();
        }
        let file_hdr = build_ustar_header("evil.ovf", 0, b'0').unwrap();
        out.write_all(&file_hdr).unwrap();
        out.write_all(&[0u8; TAR_BLOCK * 2]).unwrap();
        out.flush().unwrap();

        let err = inspect_ova_or_ovf(&bad_ova).unwrap_err();
        assert!(matches!(err, StorageError::ParseError(_)));
    }

    #[test]
    fn malicious_ovf_disk_traversal_is_rejected() {
        let dir = tempdir().unwrap();
        let bad_ovf = dir.path().join("escape.ovf");
        let xml = build_ovf_1_0_xml(
            "Escape Test",
            "../../outside.vmdk",
            1024,
            1024,
            2,
            2048,
            OsGuestProfileId::Ubuntu,
        );
        std::fs::write(&bad_ovf, xml.as_bytes()).unwrap();
        let err = inspect_ova_or_ovf(&bad_ovf).unwrap_err();
        assert!(matches!(err, StorageError::ConstraintViolation(_)));
    }
}
