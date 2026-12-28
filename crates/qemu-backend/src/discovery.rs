use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use vm_core::AppPreferences;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FirmwarePaths {
    pub ovmf_code: Option<PathBuf>,
    pub ovmf_vars: Option<PathBuf>,
    pub ovmf_code_secboot: Option<PathBuf>,
    pub ovmf_vars_secboot: Option<PathBuf>,
    pub searched_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QemuDiscovery {
    pub qemu_system_x86_64: Option<PathBuf>,
    pub qemu_img: Option<PathBuf>,
    pub swtpm: Option<PathBuf>,
    pub remote_viewer: Option<PathBuf>,
    pub qemu_version: Option<String>,
    pub supported_accelerators: Vec<String>,
    pub qemu_vdagent_supported: bool,
    pub spice_supported: bool,
    pub virgl_3d_supported: bool,
    pub firmware: FirmwarePaths,
}

fn find_in_path(binary_names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in binary_names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn first_existing_file(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|p| p.is_file()).cloned()
}

fn probe_command_stdout(bin: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd.output().ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Some(combined)
}

pub fn parse_accelerators_output(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.to_ascii_lowercase().starts_with("accelerators"))
        .map(|l| l.to_ascii_lowercase())
        .collect()
}

/// Discovers QEMU, `qemu-img`, `swtpm`, EDK2/OVMF UEFI firmware images, and supported QEMU capabilities.
pub fn discover_qemu_installation(prefs: &AppPreferences) -> QemuDiscovery {
    let mut qemu_candidates: Vec<PathBuf> = Vec::new();
    let mut img_candidates: Vec<PathBuf> = Vec::new();
    let mut swtpm_candidates: Vec<PathBuf> = Vec::new();
    let mut viewer_candidates: Vec<PathBuf> = Vec::new();

    if let Some(p) = &prefs.qemu_binary_path {
        qemu_candidates.push(p.clone());
    }
    if let Some(p) = &prefs.qemu_img_path {
        img_candidates.push(p.clone());
    }
    if let Some(p) = &prefs.swtpm_path {
        swtpm_candidates.push(p.clone());
    }

    #[cfg(windows)]
    {
        for base in [
            r"C:\Program Files\qemu",
            r"C:\Program Files (x86)\qemu",
            r"C:\msys64\ucrt64\bin",
            r"C:\msys64\mingw64\bin",
            r"C:\tools\qemu",
        ] {
            let b = PathBuf::from(base);
            qemu_candidates.push(b.join("qemu-system-x86_64.exe"));
            img_candidates.push(b.join("qemu-img.exe"));
            swtpm_candidates.push(b.join("swtpm.exe"));
        }
        if let Some(p) = find_in_path(&["qemu-system-x86_64.exe", "qemu-system-x86_64"]) {
            qemu_candidates.push(p);
        }
        if let Some(p) = find_in_path(&["qemu-img.exe", "qemu-img"]) {
            img_candidates.push(p);
        }
        if let Some(p) = find_in_path(&["swtpm.exe", "swtpm"]) {
            swtpm_candidates.push(p);
        }
        for viewer_base in [
            r"C:\Program Files\VirtViewer v11.0-256\bin",
            r"C:\Program Files\VirtViewer\bin",
            r"C:\msys64\ucrt64\bin",
        ] {
            viewer_candidates.push(PathBuf::from(viewer_base).join("remote-viewer.exe"));
        }
        if let Some(p) = find_in_path(&["remote-viewer.exe", "remote-viewer"]) {
            viewer_candidates.push(p);
        }
    }

    #[cfg(not(windows))]
    {
        if let Some(p) = find_in_path(&["qemu-system-x86_64"]) {
            qemu_candidates.push(p);
        }
        if let Some(p) = find_in_path(&["qemu-img"]) {
            img_candidates.push(p);
        }
        if let Some(p) = find_in_path(&["swtpm"]) {
            swtpm_candidates.push(p);
        }
        if let Some(p) = find_in_path(&["remote-viewer"]) {
            viewer_candidates.push(p);
        }
        for base in ["/usr/bin", "/usr/local/bin"] {
            let b = PathBuf::from(base);
            qemu_candidates.push(b.join("qemu-system-x86_64"));
            img_candidates.push(b.join("qemu-img"));
            swtpm_candidates.push(b.join("swtpm"));
            viewer_candidates.push(b.join("remote-viewer"));
        }
    }

    let qemu_bin = first_existing_file(&qemu_candidates);
    let qemu_img = first_existing_file(&img_candidates).or_else(|| {
        qemu_bin.as_ref().and_then(|q| {
            let sibling = q.parent()?.join(if cfg!(windows) {
                "qemu-img.exe"
            } else {
                "qemu-img"
            });
            sibling.is_file().then_some(sibling)
        })
    });
    let swtpm = first_existing_file(&swtpm_candidates);
    let remote_viewer = first_existing_file(&viewer_candidates);

    let mut qemu_version = None;
    let mut supported_accelerators = Vec::new();
    let mut qemu_vdagent_supported = false;
    let mut spice_supported = false;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut virgl_3d_supported = false;

    if let Some(ref bin) = qemu_bin {
        if let Some(ver) = probe_command_stdout(bin, &["--version"]) {
            qemu_version = ver.lines().next().map(|s| s.trim().to_string());
        }
        if let Some(accels) = probe_command_stdout(bin, &["-accel", "help"]) {
            supported_accelerators = parse_accelerators_output(&accels);
        }
        if let Some(chardevs) = probe_command_stdout(bin, &["-chardev", "help"]) {
            let lower = chardevs.to_ascii_lowercase();
            qemu_vdagent_supported = lower.contains("qemu-vdagent");
            spice_supported = lower.contains("spicevmc");
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(devices) = probe_command_stdout(bin, &["-device", "help"]) {
                let has_virtio_gl = devices.to_ascii_lowercase().contains("virtio-vga-gl");
                let has_render_node = Path::new("/dev/dri/renderD128").exists();
                virgl_3d_supported = has_virtio_gl && has_render_node;
            }
        }
    }

    let firmware = discover_firmware_files(prefs.firmware_dir.as_deref(), qemu_bin.as_deref());

    QemuDiscovery {
        qemu_system_x86_64: qemu_bin,
        qemu_img,
        swtpm,
        remote_viewer,
        qemu_version,
        supported_accelerators,
        qemu_vdagent_supported,
        spice_supported,
        virgl_3d_supported,
        firmware,
    }
}

fn discover_firmware_files(
    configured_dir: Option<&Path>,
    qemu_bin: Option<&Path>,
) -> FirmwarePaths {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = configured_dir {
        dirs.push(d.to_path_buf());
    }
    if let Some(q) = qemu_bin {
        if let Some(parent) = q.parent() {
            dirs.push(parent.join("share"));
            dirs.push(parent.join("share").join("qemu"));
            dirs.push(parent.join("..").join("share").join("qemu"));
            dirs.push(parent.join("..").join("share").join("edk2-ovmf"));
        }
    }

    #[cfg(windows)]
    {
        dirs.push(PathBuf::from(r"C:\Program Files\qemu\share"));
        dirs.push(PathBuf::from(r"C:\Program Files\qemu"));
        dirs.push(PathBuf::from(r"C:\msys64\ucrt64\share\qemu"));
        dirs.push(PathBuf::from(r"C:\msys64\mingw64\share\qemu"));
    }

    #[cfg(not(windows))]
    {
        dirs.push(PathBuf::from("/usr/share/OVMF"));
        dirs.push(PathBuf::from("/usr/share/edk2/ovmf"));
        dirs.push(PathBuf::from("/usr/share/edk2-ovmf/x64"));
        dirs.push(PathBuf::from("/usr/share/qemu"));
    }

    let find_first = |names: &[&str]| -> Option<PathBuf> {
        for dir in &dirs {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    };

    let ovmf_code = find_first(&[
        "edk2-x86_64-code.fd",
        "OVMF_CODE_4M.fd",
        "OVMF_CODE.fd",
        "OVMF.fd",
    ]);
    let ovmf_vars = find_first(&["edk2-i386-vars.fd", "OVMF_VARS_4M.fd", "OVMF_VARS.fd"]);
    let ovmf_code_secboot = find_first(&[
        "edk2-x86_64-secure-code.fd",
        "OVMF_CODE_4M.secboot.fd",
        "OVMF_CODE.secboot.fd",
    ]);
    let ovmf_vars_secboot = find_first(&[
        "OVMF_VARS_4M.ms.fd",
        "OVMF_VARS.ms.fd",
        "OVMF_VARS.secboot.fd",
        "edk2-i386-vars.fd",
    ]);

    FirmwarePaths {
        ovmf_code,
        ovmf_vars,
        ovmf_code_secboot,
        ovmf_vars_secboot,
        searched_dirs: dirs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_qemu_accel_help_output() {
        let raw = "Accelerators supported in QEMU binary:\nwhpx\ntcg\n";
        assert_eq!(parse_accelerators_output(raw), vec!["whpx", "tcg"]);
    }
}
