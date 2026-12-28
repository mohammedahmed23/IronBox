use std::path::{Component, Path, PathBuf, Prefix};

use crate::error::SecurityError;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn normalize_for_prefix_match(path: &Path) -> String {
    path.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_path_equal_or_under(normalized_path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix.is_empty() {
        return false;
    }
    normalized_path == normalized_prefix
        || normalized_path.starts_with(&format!("{normalized_prefix}\\"))
}

fn check_basic_path_hygiene(path: &Path) -> Result<(), SecurityError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(SecurityError::InvalidPath("path cannot be empty".into()));
    }
    if raw.contains('\0') {
        return Err(SecurityError::InvalidPath("path contains NUL byte".into()));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(SecurityError::InvalidPath(
            "path contains control characters".into(),
        ));
    }

    // Reject Windows UNC network paths (`\\server\share`) and raw device namespaces (`\\.\...`)
    // before touching the filesystem to prevent outbound SMB / Net-NTLMv2 credential leaks.
    if raw.starts_with(r"\\.\")
        || raw.starts_with("//./")
        || raw.starts_with(r"\\?\UNC\")
        || raw.starts_with(r"\\?\unc\")
        || (raw.starts_with(r"\\") && !raw.starts_with(r"\\?\"))
        || raw.starts_with("//")
    {
        return Err(SecurityError::InvalidPath(
            "UNC network paths and raw device namespaces are disallowed".into(),
        ));
    }

    // Reject NTFS Alternate Data Streams (colon outside Windows drive prefix e.g. `C:`).
    let bytes = raw.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' {
            let is_drive_colon = idx == 1 && bytes[0].is_ascii_alphabetic();
            let is_verbatim_drive_colon =
                idx == 5 && raw.starts_with(r"\\?\") && bytes[4].is_ascii_alphabetic();
            if !is_drive_colon && !is_verbatim_drive_colon {
                return Err(SecurityError::InvalidPath(
                    "path contains disallowed colon (possible alternate data stream)".into(),
                ));
            }
        }
    }

    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::UNC(..) | Prefix::VerbatimUNC(..) | Prefix::DeviceNS(..) => {
                    return Err(SecurityError::InvalidPath(
                        "UNC network paths and raw device prefixes are disallowed".into(),
                    ));
                }
                _ => {}
            },
            Component::ParentDir => {
                return Err(SecurityError::PathTraversal {
                    path: raw.into_owned(),
                });
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                // Windows strips trailing spaces and dots before evaluating reserved device names.
                let trimmed = s.trim_end_matches([' ', '.']);
                let stem = trimmed
                    .split('.')
                    .next()
                    .unwrap_or(trimmed)
                    .trim_end_matches(' ')
                    .to_ascii_uppercase();
                if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
                    return Err(SecurityError::InvalidPath(format!(
                        "path contains reserved Windows device name '{s}'"
                    )));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validates a safe single-segment identifier (such as VM slug, snapshot name, or network ID).
pub fn validate_safe_identifier(value: &str, max_len: usize) -> Result<(), SecurityError> {
    if value.is_empty() || value.len() > max_len {
        return Err(SecurityError::InvalidIdentifier {
            value: value.to_string(),
            reason: format!("length must be between 1 and {max_len}"),
        });
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(SecurityError::InvalidIdentifier {
            value: value.to_string(),
            reason: "only ASCII letters, digits, '-', '_', and '.' are allowed".into(),
        });
    }
    if value.starts_with('.') || value.contains("..") {
        return Err(SecurityError::InvalidIdentifier {
            value: value.to_string(),
            reason: "cannot start with '.' or contain '..'".into(),
        });
    }
    let upper = value
        .split('.')
        .next()
        .unwrap_or(value)
        .to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&upper.as_str()) {
        return Err(SecurityError::InvalidIdentifier {
            value: value.to_string(),
            reason: "matches a Windows reserved device name".into(),
        });
    }
    Ok(())
}

/// Canonicalizes a target path that may not exist yet by canonicalizing its deepest
/// existing ancestor and re-appending the remaining validated segments.
///
/// Uses `symlink_metadata` so dangling symlinks cannot masquerade as non-existent paths
/// and redirect writes outside the intended root directory.
pub fn canonicalize_for_create(path: &Path) -> Result<PathBuf, SecurityError> {
    check_basic_path_hygiene(path)?;

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return path
                .canonicalize()
                .map_err(|_| SecurityError::PathTraversal {
                    path: path.display().to_string(),
                });
        }
        return path
            .canonicalize()
            .map_err(|e| SecurityError::InvalidPath(format!("failed to canonicalize path: {e}")));
    }

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path.to_path_buf();
    while std::fs::symlink_metadata(&cursor).is_err() {
        let file_name = cursor.file_name().ok_or_else(|| {
            SecurityError::InvalidPath("path has no existing ancestor directory".into())
        })?;
        tail.push(file_name.to_os_string());
        if !cursor.pop() {
            return Err(SecurityError::InvalidPath(
                "unable to resolve parent directory".into(),
            ));
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
        if meta.file_type().is_symlink() && !cursor.exists() {
            return Err(SecurityError::PathTraversal {
                path: path.display().to_string(),
            });
        }
    }

    let mut canonical = cursor.canonicalize().map_err(|e| {
        SecurityError::InvalidPath(format!("failed to canonicalize ancestor directory: {e}"))
    })?;
    for segment in tail.into_iter().rev() {
        canonical.push(segment);
    }
    Ok(canonical)
}

/// Ensures `candidate` resolves inside `allowed_root` after canonicalization, preventing
/// directory traversal and symlink escapes.
pub fn validate_path_within_root(
    allowed_root: &Path,
    candidate: &Path,
) -> Result<PathBuf, SecurityError> {
    check_basic_path_hygiene(allowed_root)?;
    check_basic_path_hygiene(candidate)?;

    let canonical_root = canonicalize_for_create(allowed_root)?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canonical_root.join(candidate)
    };
    let canonical_target = canonicalize_for_create(&joined)?;

    if !canonical_target.starts_with(&canonical_root) {
        return Err(SecurityError::PathTraversal {
            path: candidate.display().to_string(),
        });
    }
    Ok(canonical_target)
}

/// Validates an ISO image file selected by the user.
pub fn validate_iso_path(path: &Path) -> Result<PathBuf, SecurityError> {
    check_basic_path_hygiene(path)?;
    let canonical = path.canonicalize().map_err(|e| {
        SecurityError::InvalidPath(format!(
            "ISO file does not exist or cannot be accessed: {e}"
        ))
    })?;
    if !canonical.is_file() {
        return Err(SecurityError::InvalidPath(
            "ISO path must point to a regular file".into(),
        ));
    }
    let ext = canonical
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    if !matches!(ext.as_deref(), Some("iso") | Some("img")) {
        return Err(SecurityError::InvalidPath(
            "media image must have a .iso or .img extension".into(),
        ));
    }
    Ok(canonical)
}

/// Validates an external virtual disk image selected for read-only import conversion into QCOW2.
pub fn validate_import_disk_path(path: &Path) -> Result<PathBuf, SecurityError> {
    check_basic_path_hygiene(path)?;
    let canonical = path.canonicalize().map_err(|e| {
        SecurityError::InvalidPath(format!(
            "Virtual disk image does not exist or cannot be accessed: {e}"
        ))
    })?;
    if !canonical.is_file() {
        return Err(SecurityError::InvalidPath(
            "Virtual disk path must point to a regular file".into(),
        ));
    }
    let ext = canonical
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    if !matches!(
        ext.as_deref(),
        Some("vdi")
            | Some("vmdk")
            | Some("vhd")
            | Some("vhdx")
            | Some("qcow2")
            | Some("qcow")
            | Some("img")
            | Some("raw")
    ) {
        return Err(SecurityError::InvalidPath(
            "supported virtual disk formats are .vdi, .vmdk, .vhd, .vhdx, .qcow2, .qcow, .img, and .raw"
                .into(),
        ));
    }
    Ok(canonical)
}

/// Validates a VirtualBox `.vbox` VM configuration file selected for read-only inspection.
pub fn validate_vbox_file_path(path: &Path) -> Result<PathBuf, SecurityError> {
    check_basic_path_hygiene(path)?;
    let canonical = path.canonicalize().map_err(|e| {
        SecurityError::InvalidPath(format!(
            "VirtualBox .vbox file does not exist or cannot be accessed: {e}"
        ))
    })?;
    if !canonical.is_file() {
        return Err(SecurityError::InvalidPath(
            ".vbox path must point to a regular file".into(),
        ));
    }
    let ext = canonical
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    if ext.as_deref() != Some("vbox") {
        return Err(SecurityError::InvalidPath(
            "VirtualBox configuration file must have a .vbox extension".into(),
        ));
    }
    let meta = std::fs::metadata(&canonical).map_err(|e| {
        SecurityError::InvalidPath(format!("unable to read .vbox file metadata: {e}"))
    })?;
    if meta.len() > 4 * 1024 * 1024 {
        return Err(SecurityError::InvalidPath(
            ".vbox file exceeds the 4 MiB safety limit".into(),
        ));
    }
    Ok(canonical)
}

/// Validates an `.ova` or `.ovf` virtual appliance file selected for read-only import.
pub fn validate_ova_or_ovf_path(path: &Path) -> Result<PathBuf, SecurityError> {
    check_basic_path_hygiene(path)?;
    let canonical = path.canonicalize().map_err(|e| {
        SecurityError::InvalidPath(format!(
            "Appliance file does not exist or cannot be accessed: {e}"
        ))
    })?;
    if !canonical.is_file() {
        return Err(SecurityError::InvalidPath(
            "OVA/OVF path must point to a regular file".into(),
        ));
    }
    let ext = canonical
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    if !matches!(ext.as_deref(), Some("ova") | Some("ovf")) {
        return Err(SecurityError::InvalidPath(
            "appliance file must have a .ova or .ovf extension".into(),
        ));
    }
    Ok(canonical)
}

/// Validates a host directory selected for Host <-> Guest Shared Folders, rejecting
/// filesystem roots and sensitive OS system directories.
pub fn validate_shared_folder_path(path: &Path) -> Result<PathBuf, SecurityError> {
    check_basic_path_hygiene(path)?;
    let canonical = path.canonicalize().map_err(|e| {
        SecurityError::InvalidPath(format!(
            "Shared folder does not exist or cannot be accessed: {e}"
        ))
    })?;
    if !canonical.is_dir() {
        return Err(SecurityError::InvalidPath(
            "Shared folder path must point to an existing directory".into(),
        ));
    }
    if canonical.parent().is_none() {
        return Err(SecurityError::InvalidPath(
            "Refusing to share an entire filesystem root drive with a guest VM".into(),
        ));
    }
    let normalized = canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_ascii_lowercase();
    let mut blocked_prefixes: Vec<String> = vec![
        r"c:\windows".into(),
        r"c:\program files".into(),
        r"c:\program files (x86)".into(),
        r"c:\programdata".into(),
        r"\etc".into(),
        r"\usr".into(),
        r"\bin".into(),
        r"\sbin".into(),
        r"\boot".into(),
        r"\root".into(),
    ];
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let clean = sysroot
            .trim()
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .to_ascii_lowercase();
        if !clean.is_empty() {
            blocked_prefixes.push(clean);
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let ironbox_dir = format!(
            "{}\\ironbox",
            local_app_data
                .trim()
                .trim_end_matches(['\\', '/'])
                .replace('/', "\\")
                .to_ascii_lowercase()
        );
        blocked_prefixes.push(ironbox_dir);
    }
    for blocked in &blocked_prefixes {
        if normalized == *blocked || normalized.starts_with(&format!("{blocked}\\")) {
            return Err(SecurityError::InvalidPath(format!(
                "Refusing to share sensitive system or IronBox internal directory '{}'",
                canonical.display()
            )));
        }
    }
    Ok(canonical)
}

/// Validates and normalizes a 4-digit hexadecimal USB Vendor ID or Product ID (e.g. `0bda`).
pub fn validate_usb_hex_id(raw: &str) -> Result<String, SecurityError> {
    let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    if trimmed.len() != 4 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(SecurityError::InvalidIdentifier {
            value: raw.to_string(),
            reason: "USB Vendor/Product ID must be exactly 4 hexadecimal digits (e.g. 0bda)".into(),
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates a host executable path (such as `qemu-system-x86_64`, `qemu-img`, or `swtpm`).
pub fn validate_executable_path(path: &Path) -> Result<PathBuf, SecurityError> {
    check_basic_path_hygiene(path)?;
    let canonical = path
        .canonicalize()
        .map_err(|e| SecurityError::InvalidPath(format!("executable does not exist: {e}")))?;
    if !canonical.is_file() {
        return Err(SecurityError::InvalidPath(
            "executable path must be a regular file".into(),
        ));
    }
    Ok(canonical)
}

/// Validates a user-configured executable path and enforces an explicit allowlist of expected
/// binary filenames (e.g., `["qemu-system-x86_64.exe", "qemu-system-x86_64"]`).
pub fn validate_named_executable_path(
    path: &Path,
    allowed_filenames: &[&str],
) -> Result<PathBuf, SecurityError> {
    let canonical = validate_executable_path(path)?;
    let file_name = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| SecurityError::InvalidPath("executable path has no filename".into()))?;
    let matches = allowed_filenames.iter().any(|expected| {
        if cfg!(windows) {
            file_name.eq_ignore_ascii_case(expected)
        } else {
            file_name == *expected
        }
    });
    if !matches {
        return Err(SecurityError::InvalidPath(format!(
            "Executable '{}' is not in the allowed binary list ({})",
            file_name,
            allowed_filenames.join(", ")
        )));
    }
    Ok(canonical)
}

/// Validates a managed VM storage root directory configured in Preferences.
/// Blocks drive roots, OS system directories, user profile root, and the IronBox metadata root
/// itself (while allowing dedicated subdirectories such as `%LOCALAPPDATA%\IronBox\vms`).
pub fn validate_managed_storage_dir(path: &Path) -> Result<PathBuf, SecurityError> {
    let canonical = canonicalize_for_create(path)?;
    if canonical.parent().is_none() {
        return Err(SecurityError::InvalidPath(
            "VM storage directory cannot be an entire filesystem root drive".into(),
        ));
    }
    let normalized = normalize_for_prefix_match(&canonical);
    let mut blocked_prefixes: Vec<String> = vec![
        r"c:\windows".into(),
        r"c:\program files".into(),
        r"c:\program files (x86)".into(),
        r"c:\programdata".into(),
        r"\etc".into(),
        r"\usr".into(),
        r"\bin".into(),
        r"\sbin".into(),
        r"\boot".into(),
        r"\root".into(),
    ];
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let clean = normalize_for_prefix_match(Path::new(&sysroot));
        if !clean.is_empty() {
            blocked_prefixes.push(clean);
        }
    }
    for blocked in &blocked_prefixes {
        if is_path_equal_or_under(&normalized, blocked) {
            return Err(SecurityError::InvalidPath(format!(
                "Refusing to use sensitive OS directory '{}' as VM storage root",
                canonical.display()
            )));
        }
    }
    // Block selecting the user profile root directly (e.g. C:\Users\Alice or /home/alice)
    for env_key in ["USERPROFILE", "HOME"] {
        if let Ok(home) = std::env::var(env_key) {
            let norm_home = normalize_for_prefix_match(Path::new(&home));
            if !norm_home.is_empty() && normalized == norm_home {
                return Err(SecurityError::InvalidPath(
                    "Refusing to use the user profile root directly as VM storage directory; choose a dedicated subfolder instead."
                        .into(),
                ));
            }
        }
    }
    // Block the IronBox metadata root itself (which stores metadata.sqlite and audit.jsonl),
    // while allowing its dedicated `vms` child directory.
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let ironbox_root = format!(
            "{}\\ironbox",
            normalize_for_prefix_match(Path::new(&local_app_data))
        );
        if normalized == ironbox_root {
            return Err(SecurityError::InvalidPath(
                "Refusing to use IronBox's internal metadata root directly as VM storage directory; use a dedicated subfolder (e.g., IronBox\\vms)."
                    .into(),
            ));
        }
    }
    Ok(canonical)
}

/// Validates a host file selected for direct transfer into a VM dropzone / QGA, blocking UNC
/// network paths, OS system directories, IronBox's internal metadata directory, and standard
/// host credential directories (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.azure`).
pub fn validate_host_transfer_file(path: &Path) -> Result<PathBuf, SecurityError> {
    check_basic_path_hygiene(path)?;
    let canonical = path
        .canonicalize()
        .map_err(|e| SecurityError::InvalidPath(format!("Source file cannot be accessed: {e}")))?;
    if !canonical.is_file() {
        return Err(SecurityError::InvalidPath(
            "Only regular files can be transferred into a VM".into(),
        ));
    }
    let normalized = normalize_for_prefix_match(&canonical);
    let mut blocked_prefixes: Vec<String> = vec![
        r"c:\windows".into(),
        r"c:\program files".into(),
        r"c:\program files (x86)".into(),
        r"c:\programdata".into(),
        r"\etc".into(),
        r"\usr".into(),
        r"\bin".into(),
        r"\sbin".into(),
        r"\boot".into(),
        r"\root".into(),
    ];
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let clean = normalize_for_prefix_match(Path::new(&sysroot));
        if !clean.is_empty() {
            blocked_prefixes.push(clean);
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let ironbox_root = format!(
            "{}\\ironbox",
            normalize_for_prefix_match(Path::new(&local_app_data))
        );
        // Allow files already inside a VM dropzone, block metadata.sqlite / audit.jsonl / VM disks
        let is_dropzone_file = normalized.starts_with(&format!("{ironbox_root}\\vms\\"))
            && normalized.contains("\\dropzone\\");
        if !is_dropzone_file && is_path_equal_or_under(&normalized, &ironbox_root) {
            return Err(SecurityError::InvalidPath(
                "Refusing to transfer IronBox internal metadata or VM storage files into a guest"
                    .into(),
            ));
        }
    }
    for env_key in ["USERPROFILE", "HOME"] {
        if let Ok(home) = std::env::var(env_key) {
            let norm_home = normalize_for_prefix_match(Path::new(&home));
            if !norm_home.is_empty() {
                for secret_dir in [".ssh", ".aws", ".gnupg", ".kube", ".azure"] {
                    blocked_prefixes.push(format!("{norm_home}\\{secret_dir}"));
                }
            }
        }
    }
    for blocked in &blocked_prefixes {
        if is_path_equal_or_under(&normalized, blocked) {
            return Err(SecurityError::InvalidPath(format!(
                "Refusing to transfer sensitive host system or credential file '{}'",
                canonical.display()
            )));
        }
    }
    Ok(canonical)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn allows_valid_child_path_within_root() {
        let root = tempdir().unwrap();
        let target = root.path().join("vm-1").join("disk.qcow2");
        let resolved = validate_path_within_root(root.path(), &target).unwrap();
        assert!(resolved.ends_with("disk.qcow2"));
    }

    #[test]
    fn rejects_parent_traversal() {
        let root = tempdir().unwrap();
        let bad = root.path().join("..").join("escape.qcow2");
        let err = validate_path_within_root(root.path(), &bad).unwrap_err();
        assert!(matches!(err, SecurityError::PathTraversal { .. }));
    }

    #[test]
    fn rejects_windows_reserved_names_and_ads() {
        let root = tempdir().unwrap();
        assert!(validate_path_within_root(root.path(), Path::new("CON.qcow2")).is_err());
        assert!(validate_path_within_root(root.path(), Path::new("disk.qcow2:hidden")).is_err());
        assert!(validate_safe_identifier("nul", 64).is_err());
        assert!(validate_safe_identifier("kali-lab_01", 64).is_ok());
    }

    #[test]
    fn validates_iso_extension_and_existence() {
        let dir = tempdir().unwrap();
        let iso = dir.path().join("ubuntu.iso");
        fs::write(&iso, b"fake iso bytes").unwrap();
        assert!(validate_iso_path(&iso).is_ok());

        let exe = dir.path().join("bad.exe");
        fs::write(&exe, b"mz").unwrap();
        assert!(validate_iso_path(&exe).is_err());
    }
}
