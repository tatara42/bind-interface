pub use bind_common::ExeArch;
use std::path::Path;

#[cfg(target_os = "windows")]
mod win;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub fn detect_exe_arch(path: &Path) -> ExeArch {
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut f) = File::open(path) else {
        return ExeArch::Unknown;
    };
    let mut dos = [0u8; 64];
    if f.read_exact(&mut dos).is_err() || &dos[0..2] != b"MZ" {
        return ExeArch::Unknown;
    }
    let pe_offset = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if f.seek(SeekFrom::Start(pe_offset)).is_err() {
        return ExeArch::Unknown;
    }
    let mut pe = [0u8; 6];
    if f.read_exact(&mut pe).is_err() || &pe[0..4] != b"PE\0\0" {
        return ExeArch::Unknown;
    }
    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    match machine {
        0x8664 => ExeArch::X64,
        0x014C => ExeArch::X86,
        _ => ExeArch::Unknown,
    }
}

#[cfg(target_os = "linux")]
pub fn detect_exe_arch(path: &Path) -> ExeArch {
    use std::fs::File;
    use std::io::Read;

    let Ok(mut f) = File::open(path) else {
        return ExeArch::Unknown;
    };
    let mut hdr = [0u8; 20];
    if f.read_exact(&mut hdr).is_err() || &hdr[0..4] != b"\x7FELF" {
        return ExeArch::Unknown;
    }
    let machine = u16::from_le_bytes([hdr[18], hdr[19]]);
    match machine {
        0x003E => ExeArch::X64, // EM_X86_64
        0x0003 => ExeArch::X86, // EM_386
        _ => ExeArch::Unknown,
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn detect_exe_arch(_path: &Path) -> ExeArch {
    ExeArch::Unknown
}

#[cfg(target_os = "windows")]
pub use win::{
    RunningProcess, attach_to_pid_with_options, close_pid, is_elevated, restart_as_admin,
    spawn_bound, spawn_bound_with_options,
};

#[cfg(target_os = "linux")]
pub use linux::{
    RunningProcess, attach_to_pid_with_options, close_pid, is_elevated, restart_as_admin,
    spawn_bound, spawn_bound_with_options,
};

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
use bind_common::{IsolationOptions, NetInterface};
#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub struct RunningProcess;

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
impl RunningProcess {
    pub fn pid(&self) -> u32 {
        0
    }
    pub fn supports_live_switch(&self) -> bool {
        false
    }
    pub fn is_alive(&mut self) -> bool {
        false
    }
    pub fn switch_interface(&mut self, _iface: &NetInterface) -> Result<u64, String> {
        Err("Unsupported OS".to_string())
    }
    pub fn read_socket_counts(&self) -> (u32, u32) {
        (0, 0)
    }
    pub fn close_old_sockets(&self) -> u64 {
        0
    }
    pub fn set_isolation_options(&mut self, _isolation: IsolationOptions) {}
    pub fn request_graceful_close(&self) -> bool {
        false
    }
    pub fn force_kill(&mut self) -> Result<(), String> {
        Err("Unsupported OS".to_string())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn spawn_bound(
    _app_path: &str,
    _iface: &NetInterface,
    _group_id: &str,
) -> Result<RunningProcess, String> {
    Err("Process-level socket binding is only supported on Windows and Linux.".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn spawn_bound_with_options(
    app_path: &str,
    iface: &NetInterface,
    group_id: &str,
    _isolation: IsolationOptions,
) -> Result<RunningProcess, String> {
    spawn_bound(app_path, iface, group_id)
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn attach_to_pid_with_options(
    _pid: u32,
    _app_path: &str,
    _iface: &NetInterface,
    _isolation: IsolationOptions,
) -> Result<RunningProcess, String> {
    Err("Live attach is only supported on Windows.".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn restart_as_admin() -> Result<(), String> {
    Err("Elevation is not supported on this OS.".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn close_pid(_pid: u32, _force: bool) -> Result<bool, String> {
    Err("Closing processes is not supported on this OS.".to_string())
}
