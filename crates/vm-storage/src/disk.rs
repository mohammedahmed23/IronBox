use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::process::Command;
use vm_core::DiskConfig;
use vm_security::{validate_executable_path, validate_import_disk_path, validate_path_within_root};

use crate::error::StorageError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Qcow2SnapshotEntry {
    pub id: String,
    pub name: String,
    pub vm_state_size: u64,
    pub date_sec: i64,
    pub date_nsec: i64,
    pub vm_clock_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskInfo {
    pub path: PathBuf,
    pub format: String,
    pub virtual_size_bytes: u64,
    pub actual_size_bytes: u64,
    pub cluster_size: Option<u64>,
    pub backing_filename: Option<String>,
    pub dirty_flag: bool,
    pub snapshots: Vec<Qcow2SnapshotEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskCheckResult {
    pub healthy: bool,
    pub image_end_offset: Option<u64>,
    pub corruptions: u64,
    pub leaks: u64,
    pub summary: String,
}

#[derive(Deserialize)]
struct RawQemuImgInfo {
    format: String,
    #[serde(rename = "virtual-size")]
    virtual_size: u64,
    #[serde(rename = "actual-size", default)]
    actual_size: u64,
    #[serde(rename = "cluster-size")]
    cluster_size: Option<u64>,
    #[serde(rename = "backing-filename")]
    backing_filename: Option<String>,
    #[serde(rename = "dirty-flag", default)]
    dirty_flag: bool,
    #[serde(default)]
    snapshots: Vec<RawSnapshotEntry>,
}

#[derive(Deserialize)]
struct RawSnapshotEntry {
    id: String,
    name: String,
    #[serde(rename = "vm-state-size", default)]
    vm_state_size: u64,
    #[serde(rename = "date-sec", default)]
    date_sec: i64,
    #[serde(rename = "date-nsec", default)]
    date_nsec: i64,
    #[serde(rename = "vm-clock-sec", default)]
    vm_clock_sec: i64,
}

pub(crate) async fn run_qemu_img(qemu_img: &Path, args: &[String]) -> Result<String, StorageError> {
    let validated_bin = validate_executable_path(qemu_img)?;
    let mut cmd = Command::new(&validated_bin);
    cmd.args(args).stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd.output().await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return Err(StorageError::QemuImgFailed {
            command: args.first().cloned().unwrap_or_else(|| "qemu-img".into()),
            stderr: detail,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Creates a new thin-provisioned QCOW2 v3 virtual disk inside `storage_root`.
pub async fn create_qcow2_disk(
    qemu_img: &Path,
    storage_root: &Path,
    disk_path: &Path,
    size_gb: u64,
) -> Result<PathBuf, StorageError> {
    if size_gb == 0 || size_gb > 16_384 {
        return Err(StorageError::ConstraintViolation(
            "Disk size must be between 1 GiB and 16,384 GiB.".into(),
        ));
    }

    std::fs::create_dir_all(storage_root)?;
    let canonical_target = validate_path_within_root(storage_root, disk_path)?;
    if canonical_target.exists() {
        return Err(StorageError::ConstraintViolation(format!(
            "Refusing to overwrite existing virtual disk '{}'.",
            canonical_target.display()
        )));
    }
    if let Some(parent) = canonical_target.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let args = vec![
        "create".to_string(),
        "-f".to_string(),
        "qcow2".to_string(),
        "-o".to_string(),
        "compat=1.1,lazy_refcounts=on".to_string(),
        canonical_target.to_string_lossy().into_owned(),
        format!("{size_gb}G"),
    ];
    run_qemu_img(qemu_img, &args).await?;
    Ok(canonical_target)
}

/// Converts a raw UEFI NVRAM variables file (`OVMF_VARS.fd` / `efivars.fd`) into a
/// QCOW2-backed NVRAM image (`efivars.qcow2`) so QEMU supports live RAM+disk `savevm`
/// snapshots on UEFI virtual machines.
pub async fn convert_raw_nvram_to_qcow2(
    qemu_img: &Path,
    storage_root: &Path,
    source_raw_nvram: &Path,
    target_qcow2_nvram: &Path,
) -> Result<PathBuf, StorageError> {
    if !source_raw_nvram.is_file() {
        return Err(StorageError::ConstraintViolation(format!(
            "Source UEFI NVRAM file does not exist: {}",
            source_raw_nvram.display()
        )));
    }
    std::fs::create_dir_all(storage_root)?;
    let canonical_target = validate_path_within_root(storage_root, target_qcow2_nvram)?;
    if let Some(parent) = canonical_target.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let args = vec![
        "convert".to_string(),
        "-f".to_string(),
        "raw".to_string(),
        "-O".to_string(),
        "qcow2".to_string(),
        source_raw_nvram.to_string_lossy().into_owned(),
        canonical_target.to_string_lossy().into_owned(),
    ];
    run_qemu_img(qemu_img, &args).await?;
    Ok(canonical_target)
}

/// Parses structured JSON metadata from `qemu-img info --output=json` for a managed disk.
pub async fn inspect_disk(
    qemu_img: &Path,
    storage_root: &Path,
    disk_path: &Path,
) -> Result<DiskInfo, StorageError> {
    let canonical = validate_path_within_root(storage_root, disk_path)?;
    if !canonical.exists() {
        return Err(StorageError::ConstraintViolation(format!(
            "Disk file does not exist: {}",
            canonical.display()
        )));
    }
    let args = vec![
        "info".to_string(),
        "--output=json".to_string(),
        canonical.to_string_lossy().into_owned(),
    ];
    let stdout = run_qemu_img(qemu_img, &args).await?;
    parse_qemu_img_info_json(&canonical, &stdout)
}

/// Read-only inspection of an external virtual disk (`.vdi`, `.vmdk`, `.vhd`, `.vhdx`, `.qcow2`, `.raw`)
/// prior to safely copying/converting it into IronBox's managed storage root.
pub async fn inspect_external_disk(
    qemu_img: &Path,
    source_disk_path: &Path,
) -> Result<DiskInfo, StorageError> {
    let canonical = validate_import_disk_path(source_disk_path)?;
    let args = vec![
        "info".to_string(),
        "--output=json".to_string(),
        canonical.to_string_lossy().into_owned(),
    ];
    let stdout = run_qemu_img(qemu_img, &args).await?;
    parse_qemu_img_info_json(&canonical, &stdout)
}

const MAX_IMPORT_VIRTUAL_BYTES: u64 = 16_384 * 1024 * 1024 * 1024; // 16 TiB
const ALLOWED_IMPORT_FORMATS: &[&str] = &["raw", "qcow2", "vdi", "vmdk", "vpc", "vhdx"];

fn normalize_cmp_path(p: &Path) -> String {
    let raw = p
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\");
    if cfg!(windows) {
        raw.to_ascii_lowercase()
    } else {
        raw
    }
}

/// Inspects an untrusted external disk image via `qemu-img info --output=json` and rejects
/// arbitrary-host-file-read vectors (backing files, QCOW2 external `data-file`, VMDK text
/// descriptors / external extents, unrecognized formats, and multi-TiB decompression bombs).
/// Returns the verified format name to pin with `-f` during `qemu-img convert`.
async fn verify_safe_import_image(
    qemu_img: &Path,
    canonical_src: &Path,
) -> Result<String, StorageError> {
    let args = vec![
        "info".to_string(),
        "--output=json".to_string(),
        canonical_src.to_string_lossy().into_owned(),
    ];
    let stdout = run_qemu_img(qemu_img, &args).await?;
    let val: serde_json::Value =
        serde_json::from_str(&stdout).map_err(|e| StorageError::ParseError(e.to_string()))?;

    let format = val
        .get("format")
        .and_then(|v| v.as_str())
        .ok_or_else(|| StorageError::ParseError("qemu-img info missing 'format' field".into()))?
        .to_ascii_lowercase();

    if !ALLOWED_IMPORT_FORMATS.contains(&format.as_str()) {
        return Err(StorageError::ConstraintViolation(format!(
            "Unsupported or unsafe external disk format '{format}'."
        )));
    }

    if val
        .get("backing-filename")
        .and_then(|v| v.as_str())
        .is_some()
        || val
            .get("full-backing-filename")
            .and_then(|v| v.as_str())
            .is_some()
    {
        return Err(StorageError::ConstraintViolation(
            "Refusing to import external disk with a backing-file reference (security restriction against arbitrary host file disclosure). Flatten or merge snapshots in the source hypervisor first."
                .into(),
        ));
    }

    // Reject QCOW2 v3 external `data-file` references (arbitrary host file read vector)
    if let Some(data_obj) = val.pointer("/format-specific/data") {
        if data_obj.get("data-file").and_then(|v| v.as_str()).is_some() {
            return Err(StorageError::ConstraintViolation(
                "Refusing to import QCOW2 image with an external data-file reference.".into(),
            ));
        }
    }

    // Reject VMDK text descriptors (`# Disk DescriptorFile`) and multi-extent VMDKs that could
    // point to arbitrary host files or remote UNC paths.
    if format == "vmdk" {
        use std::io::Read;
        let mut f = std::fs::File::open(canonical_src)?;
        let mut magic = [0u8; 4];
        let n = f.read(&mut magic)?;
        if n < 4 || &magic != b"KDMV" {
            return Err(StorageError::ConstraintViolation(
                "Refusing to import text-descriptor or non-monolithic VMDK (only single-file binary KDMV/streamOptimized VMDK images are allowed)."
                    .into(),
            ));
        }
        if let Some(extents) = val
            .pointer("/format-specific/data/extents")
            .and_then(|v| v.as_array())
        {
            if extents.len() > 1 {
                return Err(StorageError::ConstraintViolation(
                    "Refusing to import multi-extent VMDK image.".into(),
                ));
            }
            let expected_norm = normalize_cmp_path(canonical_src);
            for ext in extents {
                if let Some(fname) = ext.get("filename").and_then(|v| v.as_str()) {
                    let ext_norm = normalize_cmp_path(Path::new(fname));
                    if ext_norm != expected_norm {
                        return Err(StorageError::ConstraintViolation(
                            "Refusing to import VMDK referencing an external extent file.".into(),
                        ));
                    }
                }
            }
        }
    }

    let virtual_size = val
        .get("virtual-size")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if virtual_size == 0 || virtual_size > MAX_IMPORT_VIRTUAL_BYTES {
        return Err(StorageError::ConstraintViolation(format!(
            "External disk virtual size ({virtual_size} bytes) is out of safe bounds (1 B ..= 16 TiB)."
        )));
    }

    Ok(format)
}

/// Safely converts an external virtual disk (e.g., VirtualBox `.vdi`, VMware `.vmdk`, Hyper-V `.vhdx`)
/// into a brand-new standalone QCOW2 v3 image inside `storage_root`.
/// The original source file is validated against external file references, pinned with `-f`,
/// opened read-only by `qemu-img convert`, and never modified.
pub async fn import_disk_to_qcow2(
    qemu_img: &Path,
    storage_root: &Path,
    source_disk_path: &Path,
    dest_qcow2_path: &Path,
) -> Result<DiskInfo, StorageError> {
    let canonical_src = validate_import_disk_path(source_disk_path)?;
    let verified_format = verify_safe_import_image(qemu_img, &canonical_src).await?;

    std::fs::create_dir_all(storage_root)?;
    let canonical_dst = validate_path_within_root(storage_root, dest_qcow2_path)?;
    if canonical_dst.exists() {
        return Err(StorageError::ConstraintViolation(format!(
            "Refusing to overwrite existing virtual disk '{}'.",
            canonical_dst.display()
        )));
    }
    if let Some(parent) = canonical_dst.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let args = vec![
        "convert".to_string(),
        "-f".to_string(),
        verified_format,
        "-O".to_string(),
        "qcow2".to_string(),
        "-o".to_string(),
        "compat=1.1,lazy_refcounts=on".to_string(),
        canonical_src.to_string_lossy().into_owned(),
        canonical_dst.to_string_lossy().into_owned(),
    ];
    run_qemu_img(qemu_img, &args).await?;
    inspect_disk(qemu_img, storage_root, &canonical_dst).await
}

/// Creates a lightweight QCOW2 v3 Linked Clone referencing `backing_disk_path` as its
/// read-only backing chain. Instant (<50 ms) and uses kilobytes of disk space until writes occur.
pub async fn create_linked_clone_disk(
    qemu_img: &Path,
    storage_root: &Path,
    backing_disk_path: &Path,
    dest_qcow2_path: &Path,
) -> Result<PathBuf, StorageError> {
    let canonical_backing = validate_path_within_root(storage_root, backing_disk_path)?;
    if !canonical_backing.is_file() {
        return Err(StorageError::ConstraintViolation(format!(
            "Backing disk '{}' does not exist.",
            canonical_backing.display()
        )));
    }
    let backing_info = inspect_disk(qemu_img, storage_root, &canonical_backing).await?;
    let backing_fmt = match backing_info.format.to_ascii_lowercase().as_str() {
        "qcow2" => "qcow2",
        "raw" => "raw",
        other => {
            return Err(StorageError::ConstraintViolation(format!(
                "Linked clones only support QCOW2 or RAW backing disks (found '{other}')."
            )));
        }
    };
    let canonical_dst = validate_path_within_root(storage_root, dest_qcow2_path)?;
    if canonical_dst.exists() {
        return Err(StorageError::ConstraintViolation(format!(
            "Refusing to overwrite existing linked clone disk '{}'.",
            canonical_dst.display()
        )));
    }
    if let Some(parent) = canonical_dst.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let args = vec![
        "create".to_string(),
        "-f".to_string(),
        "qcow2".to_string(),
        "-F".to_string(),
        backing_fmt.to_string(),
        "-b".to_string(),
        canonical_backing.to_string_lossy().into_owned(),
        "-o".to_string(),
        "compat=1.1,lazy_refcounts=on".to_string(),
        canonical_dst.to_string_lossy().into_owned(),
    ];
    run_qemu_img(qemu_img, &args).await?;
    Ok(canonical_dst)
}

pub fn parse_qemu_img_info_json(
    disk_path: &Path,
    json_str: &str,
) -> Result<DiskInfo, StorageError> {
    let raw: RawQemuImgInfo =
        serde_json::from_str(json_str).map_err(|e| StorageError::ParseError(e.to_string()))?;
    Ok(DiskInfo {
        path: disk_path.to_path_buf(),
        format: raw.format,
        virtual_size_bytes: raw.virtual_size,
        actual_size_bytes: raw.actual_size,
        cluster_size: raw.cluster_size,
        backing_filename: raw.backing_filename,
        dirty_flag: raw.dirty_flag,
        snapshots: raw
            .snapshots
            .into_iter()
            .map(|s| Qcow2SnapshotEntry {
                id: s.id,
                name: s.name,
                vm_state_size: s.vm_state_size,
                date_sec: s.date_sec,
                date_nsec: s.date_nsec,
                vm_clock_sec: s.vm_clock_sec,
            })
            .collect(),
    })
}

/// Safely clones a QCOW2 disk to a brand-new standalone QCOW2 image (flattening any backing chains).
pub async fn clone_disk(
    qemu_img: Option<&Path>,
    storage_root: &Path,
    source_path: &Path,
    dest_path: &Path,
) -> Result<PathBuf, StorageError> {
    let src = validate_path_within_root(storage_root, source_path)?;
    let dst = validate_path_within_root(storage_root, dest_path)?;

    if !src.exists() {
        return Err(StorageError::ConstraintViolation(format!(
            "Source disk '{}' does not exist.",
            src.display()
        )));
    }
    if dst.exists() {
        return Err(StorageError::ConstraintViolation(format!(
            "Destination disk '{}' already exists.",
            dst.display()
        )));
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }

    if let Some(bin) = qemu_img {
        let args = vec![
            "convert".to_string(),
            "-O".to_string(),
            "qcow2".to_string(),
            src.to_string_lossy().into_owned(),
            dst.to_string_lossy().into_owned(),
        ];
        run_qemu_img(bin, &args).await?;
    } else {
        std::fs::copy(&src, &dst)?;
    }
    Ok(dst)
}

/// Safely expands a QCOW2 virtual disk. Refuses shrinking to protect guest filesystems.
pub async fn resize_qcow2_disk(
    qemu_img: &Path,
    storage_root: &Path,
    disk_path: &Path,
    new_size_gb: u64,
) -> Result<(), StorageError> {
    if new_size_gb == 0 || new_size_gb > 16_384 {
        return Err(StorageError::ConstraintViolation(
            "Target disk size must be between 1 GiB and 16,384 GiB.".into(),
        ));
    }
    let info = inspect_disk(qemu_img, storage_root, disk_path).await?;
    if !info.format.eq_ignore_ascii_case("qcow2") {
        return Err(StorageError::ConstraintViolation(format!(
            "Only QCOW2 virtual disks can be resized (found '{}').",
            info.format
        )));
    }
    let target_bytes = new_size_gb.saturating_mul(1024 * 1024 * 1024);
    if target_bytes <= info.virtual_size_bytes {
        return Err(StorageError::ConstraintViolation(
            "Only growing virtual disks is permitted; shrinking disks can destroy guest filesystems."
                .into(),
        ));
    }
    let args = vec![
        "resize".to_string(),
        info.path.to_string_lossy().into_owned(),
        format!("{new_size_gb}G"),
    ];
    run_qemu_img(qemu_img, &args).await?;
    Ok(())
}

/// Runs `qemu-img check --output=json` to detect QCOW2 corruptions or refcount leaks.
/// Per QEMU documentation, `qemu-img check` exits with status `0` (clean), `2` (corruptions
/// detected), or `3` (cluster leaks detected) while emitting structured JSON to stdout.
pub async fn check_disk(
    qemu_img: &Path,
    storage_root: &Path,
    disk_path: &Path,
) -> Result<DiskCheckResult, StorageError> {
    let canonical = validate_path_within_root(storage_root, disk_path)?;
    let validated_bin = validate_executable_path(qemu_img)?;
    let mut cmd = Command::new(&validated_bin);
    cmd.args(["check", "--output=json", &canonical.to_string_lossy()])
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd.output().await?;
    let code = output.status.code().unwrap_or(-1);
    if !matches!(code, 0 | 2 | 3) {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Err(StorageError::QemuImgFailed {
            command: "check".into(),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        });
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let val: serde_json::Value =
        serde_json::from_str(&stdout).map_err(|e| StorageError::ParseError(e.to_string()))?;
    let corruptions = val.get("corruptions").and_then(|v| v.as_u64()).unwrap_or(0);
    let leaks = val.get("leaks").and_then(|v| v.as_u64()).unwrap_or(0);
    let image_end_offset = val.get("image-end-offset").and_then(|v| v.as_u64());
    let healthy = code == 0 && corruptions == 0 && leaks == 0;
    let summary = if healthy {
        "No QCOW2 corruptions or cluster leaks detected.".into()
    } else {
        format!("Detected {corruptions} corruptions and {leaks} leaks.")
    };
    Ok(DiskCheckResult {
        healthy,
        image_end_offset,
        corruptions,
        leaks,
        summary,
    })
}

/// Sums actual on-disk host bytes for all disks configured on a VM.
pub fn calculate_disks_actual_bytes(disks: &[DiskConfig]) -> u64 {
    disks
        .iter()
        .filter_map(|d| std::fs::metadata(&d.path).ok())
        .map(|m| m.len())
        .sum()
}

/// Safely deletes a VM's dedicated directory ONLY when `explicit_confirmed == true` and
/// `vm_dir` is strictly a proper subdirectory inside `storage_root`.
pub fn delete_vm_directory_safely(
    storage_root: &Path,
    vm_dir: &Path,
    explicit_confirmed: bool,
) -> Result<(), StorageError> {
    if !explicit_confirmed {
        return Err(StorageError::DeletionRefused(
            "Explicit user confirmation is required before deleting VM disk files.".into(),
        ));
    }
    let canonical_root = vm_security::canonicalize_for_create(storage_root)?;
    let canonical_vm_dir = validate_path_within_root(&canonical_root, vm_dir)?;

    if canonical_vm_dir == canonical_root {
        return Err(StorageError::DeletionRefused(
            "Refusing to delete the root VM storage directory.".into(),
        ));
    }
    if canonical_vm_dir.parent() != Some(canonical_root.as_path()) {
        return Err(StorageError::DeletionRefused(
            "Target directory must be a direct VM folder under the managed VM storage root.".into(),
        ));
    }
    if canonical_vm_dir.exists() {
        std::fs::remove_dir_all(&canonical_vm_dir)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_qemu_img_info_json_with_snapshots() {
        let sample = r#"{
            "virtual-size": 42949672960,
            "filename": "system.qcow2",
            "cluster-size": 65536,
            "format": "qcow2",
            "actual-size": 196608,
            "dirty-flag": false,
            "snapshots": [
                {
                    "id": "1",
                    "name": "pre-update",
                    "vm-state-size": 0,
                    "date-sec": 1700000000,
                    "date-nsec": 0,
                    "vm-clock-sec": 0
                }
            ]
        }"#;
        let parsed = parse_qemu_img_info_json(Path::new("system.qcow2"), sample).unwrap();
        assert_eq!(parsed.format, "qcow2");
        assert_eq!(parsed.virtual_size_bytes, 42_949_672_960);
        assert_eq!(parsed.snapshots.len(), 1);
        assert_eq!(parsed.snapshots[0].name, "pre-update");
    }

    #[test]
    fn safe_deletion_requires_confirmation_and_strict_parent() {
        let root = tempdir().unwrap();
        let vm_dir = root.path().join("vm-123");
        std::fs::create_dir_all(&vm_dir).unwrap();
        std::fs::write(vm_dir.join("system.qcow2"), b"data").unwrap();

        // Without confirmation -> refused
        assert!(delete_vm_directory_safely(root.path(), &vm_dir, false).is_err());
        assert!(vm_dir.exists());

        // Attempting to delete root itself -> refused
        assert!(delete_vm_directory_safely(root.path(), root.path(), true).is_err());

        // Confirmed valid child -> succeeds
        delete_vm_directory_safely(root.path(), &vm_dir, true).unwrap();
        assert!(!vm_dir.exists());
    }
}
