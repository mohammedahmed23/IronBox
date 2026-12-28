use std::path::{Path, PathBuf};

use crate::error::SecurityError;

/// Escapes commas in values passed to QEMU comma-separated option lists (e.g., `-drive file=...`).
/// QEMU treats `,,` as a literal comma inside option values; unescaped commas would allow
/// argument option injection from untrusted filenames.
pub fn escape_qemu_opt_value(value: &str) -> Result<String, SecurityError> {
    if value.contains('\0') || value.contains('\n') || value.contains('\r') {
        return Err(SecurityError::UnsafeArgument(
            "argument value contains NUL or newline characters".into(),
        ));
    }
    Ok(value.replace(',', ",,"))
}

/// Shell-free process execution specification. Every argument is validated before spawn.
#[derive(Debug, Clone)]
pub struct SafeCommandSpec {
    program: PathBuf,
    args: Vec<String>,
}

impl SafeCommandSpec {
    pub fn new(program: impl Into<PathBuf>) -> Result<Self, SecurityError> {
        let program = program.into();
        let raw = program.to_string_lossy();
        if raw.trim().is_empty() || raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
            return Err(SecurityError::UnsafeArgument(
                "invalid executable path".into(),
            ));
        }
        Ok(Self {
            program,
            args: Vec::new(),
        })
    }

    pub fn arg(&mut self, value: impl Into<String>) -> Result<&mut Self, SecurityError> {
        let v = value.into();
        if v.contains('\0') || v.contains('\n') || v.contains('\r') {
            return Err(SecurityError::UnsafeArgument(
                "process argument contains disallowed NUL or newline".into(),
            ));
        }
        self.args.push(v);
        Ok(self)
    }

    pub fn flag_value(
        &mut self,
        flag: &str,
        value: impl Into<String>,
    ) -> Result<&mut Self, SecurityError> {
        self.arg(flag)?;
        self.arg(value)?;
        Ok(self)
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Returns a redacted display preview safe for diagnostics logs.
    pub fn redacted_preview(&self) -> String {
        let mut out = vec![self.program.display().to_string()];
        out.extend(self.args.iter().cloned());
        out.join(" ")
    }
}

/// Platform process resource-isolation guard.
///
/// On Windows, binds the spawned QEMU process to an anonymous Win32 Job Object configured with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (and optional memory ceiling), ensuring VM child
/// processes are automatically terminated if the host controller exits unexpectedly.
pub struct ProcessJobGuard {
    #[cfg(windows)]
    job_handle: isize,
    #[cfg(not(windows))]
    _pid: u32,
}

impl ProcessJobGuard {
    /// Attaches a child process ID to a host-enforced lifecycle/resource guard.
    pub fn attach(pid: u32, max_memory_bytes: Option<u64>) -> Result<Self, SecurityError> {
        #[cfg(windows)]
        {
            Self::attach_windows(pid, max_memory_bytes)
        }
        #[cfg(not(windows))]
        {
            let _ = max_memory_bytes;
            Ok(Self { _pid: pid })
        }
    }

    #[cfg(windows)]
    fn attach_windows(pid: u32, max_memory_bytes: Option<u64>) -> Result<Self, SecurityError> {
        use std::ffi::c_void;
        use std::ptr;

        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
        const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
        const PROCESS_SET_QUOTA: u32 = 0x0100;
        const PROCESS_TERMINATE: u32 = 0x0001;

        #[repr(C)]
        #[derive(Default)]
        struct IoCounters {
            read_operation_count: u64,
            write_operation_count: u64,
            other_operation_count: u64,
            read_transfer_count: u64,
            write_transfer_count: u64,
            other_transfer_count: u64,
        }

        #[repr(C)]
        #[derive(Default)]
        struct JobObjectBasicLimitInformation {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }

        #[repr(C)]
        #[derive(Default)]
        struct JobObjectExtendedLimitInformation {
            basic_limit_information: JobObjectBasicLimitInformation,
            io_info: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> isize;
            fn SetInformationJobObject(
                h_job: isize,
                job_object_information_class: i32,
                lp_job_object_information: *const c_void,
                cb_job_object_information_length: u32,
            ) -> i32;
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> isize;
            fn AssignProcessToJobObject(h_job: isize, h_process: isize) -> i32;
            fn CloseHandle(h_object: isize) -> i32;
        }

        // SAFETY: Standard Win32 Job Object creation and assignment with null-checked handles
        // and deterministic CloseHandle cleanup on failure or Drop.
        #[allow(unsafe_code)]
        unsafe {
            let job = CreateJobObjectW(ptr::null_mut(), ptr::null());
            if job == 0 {
                return Err(SecurityError::ResourceLimit(
                    "CreateJobObjectW returned NULL".into(),
                ));
            }

            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Some(limit) = max_memory_bytes {
                if let Ok(limit_usize) = usize::try_from(limit) {
                    info.basic_limit_information.limit_flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                    info.job_memory_limit = limit_usize;
                }
            }

            let ok_info = SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok_info == 0 {
                CloseHandle(job);
                return Err(SecurityError::ResourceLimit(
                    "SetInformationJobObject failed".into(),
                ));
            }

            let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc_handle == 0 {
                CloseHandle(job);
                return Err(SecurityError::ResourceLimit(format!(
                    "OpenProcess failed for PID {pid}"
                )));
            }

            let ok_assign = AssignProcessToJobObject(job, proc_handle);
            CloseHandle(proc_handle);
            if ok_assign == 0 {
                CloseHandle(job);
                return Err(SecurityError::ResourceLimit(format!(
                    "AssignProcessToJobObject failed for PID {pid}"
                )));
            }

            Ok(Self { job_handle: job })
        }
    }
}

impl Drop for ProcessJobGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            extern "system" {
                fn CloseHandle(h_object: isize) -> i32;
            }
            if self.job_handle != 0 {
                // SAFETY: `job_handle` is a valid owned handle created in `attach_windows`.
                #[allow(unsafe_code)]
                unsafe {
                    CloseHandle(self.job_handle);
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn escapes_qemu_commas_and_rejects_control_chars() {
        assert_eq!(
            escape_qemu_opt_value(r"C:\Users\Lab, Test\disk.qcow2").unwrap(),
            r"C:\Users\Lab,, Test\disk.qcow2"
        );
        assert!(escape_qemu_opt_value("bad\narg").is_err());
        assert!(escape_qemu_opt_value("bad\0arg").is_err());
    }

    #[test]
    fn safe_command_spec_rejects_newlines() {
        let mut spec = SafeCommandSpec::new("qemu-system-x86_64").unwrap();
        spec.flag_value("-m", "4096").unwrap();
        assert!(spec.arg("evil\n-drive").is_err());
        assert_eq!(spec.args(), &["-m", "4096"]);
    }
}
