use crate::platform::{ExeArch, detect_exe_arch};
use bind_common::{
    ENV_GROUP_ID, ENV_SHM_NAME, IsolationOptions, NetInterface, SHARED_MEM_MAGIC,
    SHARED_MEM_VERSION, SharedPolicyState, shm_name_for_group, shm_name_for_pid,
};
use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE, LPARAM,
    STILL_ACTIVE, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W,
    Process32FirstW, Process32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{
    DONT_RESOLVE_DLL_REFERENCES, GetModuleHandleW, GetProcAddress, LoadLibraryExW,
};
use windows_sys::Win32::System::Memory::{
    FILE_MAP_ALL_ACCESS, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MapViewOfFile, PAGE_READWRITE,
    UnmapViewOfFile, VirtualAllocEx, VirtualFreeEx, CreateFileMappingW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, CreateRemoteThread,
    GetExitCodeProcess, GetExitCodeThread, INFINITE, OpenProcess, PROCESS_ALL_ACCESS,
    PROCESS_INFORMATION, PROCESS_TERMINATE, ResumeThread, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GW_OWNER, GetWindow, GetWindowThreadProcessId, IsWindowVisible, PostMessageW,
    WM_CLOSE,
};

struct SharedMapping {
    map_handle: HANDLE,
    view_ptr: *mut SharedPolicyState,
}

// SAFETY: Win32 file mapping handles and mapped views are process-wide kernel objects.
unsafe impl Send for SharedMapping {}

impl SharedMapping {
    fn create(
        shm_name: &str,
        iface: &NetInterface,
        isolation: IsolationOptions,
    ) -> Result<Self, String> {
        let nic = iface
            .to_target_nic()
            .ok_or_else(|| format!("Invalid IPv4 address for '{}'", iface.label))?;
        let wide = to_wide_null(shm_name);
        let handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE,
                0,
                size_of::<SharedPolicyState>() as u32,
                wide.as_ptr(),
            )
        };
        if handle.is_null() {
            return Err(format!(
                "CreateFileMappingW failed (err {}).",
                unsafe { GetLastError() }
            ));
        }

        let view = unsafe {
            MapViewOfFile(
                handle,
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                size_of::<SharedPolicyState>(),
            )
        };
        if view.Value.is_null() {
            let err = unsafe { GetLastError() };
            unsafe { CloseHandle(handle) };
            return Err(format!("MapViewOfFile failed (err {}).", err));
        }

        let state_ptr = view.Value as *mut SharedPolicyState;
        unsafe {
            std::ptr::write_bytes(state_ptr, 0, 1);
            (*state_ptr).initialize_with_options(nic, isolation);
            debug_assert_eq!((*state_ptr).magic, SHARED_MEM_MAGIC);
            debug_assert_eq!((*state_ptr).version, SHARED_MEM_VERSION);
        }

        Ok(Self {
            map_handle: handle,
            view_ptr: state_ptr,
        })
    }

    fn state(&self) -> &SharedPolicyState {
        unsafe { &*self.view_ptr }
    }
}

impl Drop for SharedMapping {
    fn drop(&mut self) {
        unsafe {
            if !self.view_ptr.is_null() {
                (*self.view_ptr)
                    .shutdown_requested
                    .store(true, std::sync::atomic::Ordering::Release);
                UnmapViewOfFile(windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.view_ptr.cast(),
                });
            }
            if !self.map_handle.is_null() {
                CloseHandle(self.map_handle);
            }
        }
    }
}

pub struct RunningProcess {
    pid: u32,
    process_handle: HANDLE,
    mapping: SharedMapping,
    alive: bool,
}

// SAFETY: Process handles are process-wide Win32 kernel handles safe to move across threads.
unsafe impl Send for RunningProcess {}

impl Drop for RunningProcess {
    fn drop(&mut self) {
        if !self.process_handle.is_null() {
            unsafe { CloseHandle(self.process_handle) };
        }
    }
}

impl RunningProcess {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn supports_live_switch(&self) -> bool {
        true
    }

    pub fn is_alive(&mut self) -> bool {
        if !self.alive {
            return false;
        }
        let wait = unsafe { WaitForSingleObject(self.process_handle, 0) };
        if wait != WAIT_TIMEOUT {
            let mut code: u32 = 0;
            if unsafe { GetExitCodeProcess(self.process_handle, &mut code) } != 0
                && code != STILL_ACTIVE as u32
            {
                self.alive = false;
                return false;
            }
            if wait == 0 {
                self.alive = false;
                return false;
            }
        }
        true
    }

    pub fn switch_interface(&mut self, iface: &NetInterface) -> Result<u64, String> {
        let nic = iface
            .to_target_nic()
            .ok_or_else(|| format!("Invalid IPv4 address for '{}'", iface.label))?;
        Ok(self.mapping.state().switch_single(nic))
    }

    pub fn read_socket_counts(&self) -> (u32, u32) {
        self.mapping.state().read_socket_counts()
    }

    pub fn close_old_sockets(&self) -> u64 {
        self.mapping.state().request_close_older_than_current()
    }

    pub fn set_isolation_options(&mut self, isolation: IsolationOptions) {
        self.mapping.state().set_isolation_options(isolation);
    }

    pub fn request_graceful_close(&self) -> bool {
        let pids = collect_process_tree_pids(self.pid);
        let mut ctx = EnumCloseCtx {
            pids: &pids,
            posted: 0,
        };
        unsafe {
            EnumWindows(
                Some(enum_close_window_proc),
                &mut ctx as *mut EnumCloseCtx<'_> as LPARAM,
            );
        }
        ctx.posted > 0
    }

    pub fn force_kill(&mut self) -> Result<(), String> {
        let pids = collect_process_tree_pids(self.pid);
        // Terminate root process handle directly; child processes generally exit or can be opened.
        let ok = unsafe { TerminateProcess(self.process_handle, 1) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if pids.is_empty() {
                return Err(format!("TerminateProcess failed (err {}).", err));
            }
            return Err(format!("TerminateProcess failed (err {}).", err));
        }
        Ok(())
    }
}

struct EnumCloseCtx<'a> {
    pids: &'a HashSet<u32>,
    posted: usize,
}

unsafe extern "system" fn enum_close_window_proc(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = unsafe { &mut *(lparam as *mut EnumCloseCtx<'_>) };
    let mut win_pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut win_pid) };
    if ctx.pids.contains(&win_pid) {
        let is_visible = unsafe { IsWindowVisible(hwnd) } != 0;
        let has_no_owner = unsafe { GetWindow(hwnd, GW_OWNER) }.is_null();
        if is_visible || has_no_owner {
            if unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) } != 0 {
                ctx.posted += 1;
            }
        }
    }
    1
}

fn collect_process_tree_pids(root_pid: u32) -> HashSet<u32> {
    let mut pids = HashSet::new();
    pids.insert(root_pid);

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return pids;
    }

    let mut pairs = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        pairs.push((entry.th32ProcessID, entry.th32ParentProcessID));
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };

    let mut added = true;
    while added {
        added = false;
        for &(pid, ppid) in &pairs {
            if pids.contains(&ppid) && pids.insert(pid) {
                added = true;
            }
        }
    }
    pids
}

#[allow(dead_code)]
pub fn spawn_bound(
    app_path: &str,
    iface: &NetInterface,
    group_id: &str,
) -> Result<RunningProcess, String> {
    spawn_bound_with_options(app_path, iface, group_id, IsolationOptions::default())
}

pub fn spawn_bound_with_options(
    app_path: &str,
    iface: &NetInterface,
    group_id: &str,
    isolation: IsolationOptions,
) -> Result<RunningProcess, String> {
    let app = Path::new(app_path);
    if !app.exists() {
        return Err(format!("Executable not found: {}", app_path));
    }

    let is_x86 = detect_exe_arch(app) == ExeArch::X86;
    let x64_setup = if !is_x86 {
        let dll_path = find_hook_dll()?;
        let init_rva = compute_init_hooks_rva(&dll_path)?;
        Some((dll_path, init_rva))
    } else {
        None
    };
    let x86_setup = if is_x86 {
        Some(find_x86_hook_and_injector()?)
    } else {
        None
    };

    let shm_name = shm_name_for_group(group_id);
    let mapping = SharedMapping::create(&shm_name, iface, isolation)?;

    let env_block = build_unicode_env_block(&shm_name, group_id);
    let mut cmd_line = to_wide_null(&format!("\"{}\"", app_path));
    let app_wide = to_wide_null(app_path);
    let cwd_wide = app
        .parent()
        .filter(|p| p.exists())
        .map(|p| to_wide_null(&p.to_string_lossy()));

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let created = unsafe {
        CreateProcessW(
            app_wide.as_ptr(),
            cmd_line.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr().cast(),
            cwd_wide.as_ref().map_or(null(), |w| w.as_ptr()),
            &si,
            &mut pi,
        )
    };
    if created == 0 {
        return Err(format!(
            "CreateProcessW failed (err {}).",
            unsafe { GetLastError() }
        ));
    }

    let inject_res = if let Some((dll_path, init_rva)) = x64_setup {
        unsafe { inject_and_init_dll(pi.hProcess, pi.dwProcessId, &dll_path, init_rva) }
    } else if let Some((injector_exe, dll_x86)) = x86_setup {
        inject_x86_via_helper(&injector_exe, pi.dwProcessId, &dll_x86)
    } else {
        Err("Unsupported target architecture.".to_string())
    };
    if let Err(err) = inject_res {
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        return Err(err);
    }

    unsafe {
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);
    }

    Ok(RunningProcess {
        pid: pi.dwProcessId,
        process_handle: pi.hProcess,
        mapping,
        alive: true,
    })
}

/// Attaches `winsock_hook.dll` live to an already-running process (`pid`) using `Local\InterfaceBind_PID_<pid>`.
pub fn attach_to_pid_with_options(
    pid: u32,
    app_path: &str,
    iface: &NetInterface,
    isolation: IsolationOptions,
) -> Result<RunningProcess, String> {
    let app = Path::new(app_path);
    let is_x86 = detect_exe_arch(app) == ExeArch::X86;
    let x64_setup = if !is_x86 {
        let dll_path = find_hook_dll()?;
        let init_rva = compute_init_hooks_rva(&dll_path)?;
        Some((dll_path, init_rva))
    } else {
        None
    };
    let x86_setup = if is_x86 {
        Some(find_x86_hook_and_injector()?)
    } else {
        None
    };

    let h_process = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
    if h_process.is_null() {
        let err = unsafe { GetLastError() };
        if err == 5 {
            return Err(
                "Access denied (elevated/protected process). Run Interface Binder as Admin or use Relaunch."
                    .to_string(),
            );
        }
        return Err(format!("OpenProcess({}) failed (err {}).", pid, err));
    }

    let shm_name = shm_name_for_pid(pid);
    let mapping = match SharedMapping::create(&shm_name, iface, isolation) {
        Ok(m) => m,
        Err(e) => {
            unsafe { CloseHandle(h_process) };
            return Err(e);
        }
    };

    let inject_res = if let Some((dll_path, init_rva)) = x64_setup {
        unsafe { inject_and_init_dll(h_process, pid, &dll_path, init_rva) }
    } else if let Some((injector_exe, dll_x86)) = x86_setup {
        inject_x86_via_helper(&injector_exe, pid, &dll_x86)
    } else {
        Err("Unsupported target architecture.".to_string())
    };

    if let Err(err) = inject_res {
        unsafe { CloseHandle(h_process) };
        return Err(err);
    }

    Ok(RunningProcess {
        pid,
        process_handle: h_process,
        mapping,
        alive: true,
    })
}

fn find_x86_hook_and_injector() -> Result<(PathBuf, PathBuf), String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));

    let injector = [
        exe_dir.join("injector-x86.exe"),
        PathBuf::from("injector-x86.exe"),
        PathBuf::from(r"target\i686-pc-windows-msvc\debug\injector-x86.exe"),
        PathBuf::from(r"target\i686-pc-windows-msvc\release\injector-x86.exe"),
    ]
    .into_iter()
    .find(|p| p.exists())
    .and_then(|p| std::fs::canonicalize(&p).ok().or(Some(p)))
    .map(strip_unc_prefix)
    .ok_or_else(|| {
        "injector-x86.exe not found. Build with `cargo build -p injector-x86 --target i686-pc-windows-msvc`."
            .to_string()
    })?;

    let dll = [
        exe_dir.join("winsock_hook_x86.dll"),
        PathBuf::from("winsock_hook_x86.dll"),
        PathBuf::from(r"target\i686-pc-windows-msvc\debug\winsock_hook.dll"),
        PathBuf::from(r"target\i686-pc-windows-msvc\release\winsock_hook.dll"),
    ]
    .into_iter()
    .find(|p| p.exists())
    .and_then(|p| std::fs::canonicalize(&p).ok().or(Some(p)))
    .map(strip_unc_prefix)
    .ok_or_else(|| {
        "32-bit winsock_hook.dll not found. Build with `cargo build -p winsock-hook --target i686-pc-windows-msvc`."
            .to_string()
    })?;

    Ok((injector, dll))
}

fn inject_x86_via_helper(injector: &Path, pid: u32, dll_x86: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let status = std::process::Command::new(injector)
        .arg(pid.to_string())
        .arg(dll_x86)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("Failed to run injector-x86.exe: {}", e))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "injector-x86.exe failed with exit code {:?}",
            status.code()
        ))
    }
}

fn find_hook_dll() -> Result<PathBuf, String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));

    let candidates = [
        exe_dir.join("winsock_hook.dll"),
        PathBuf::from("winsock_hook.dll"),
        PathBuf::from(r"target\debug\winsock_hook.dll"),
        PathBuf::from(r"target\release\winsock_hook.dll"),
    ];

    candidates
        .into_iter()
        .find(|p| p.exists())
        .and_then(|p| std::fs::canonicalize(&p).ok().or(Some(p)))
        .map(strip_unc_prefix)
        .ok_or_else(|| {
            "winsock_hook.dll not found. Build the workspace (`cargo build --workspace`) first."
                .to_string()
        })
}

fn strip_unc_prefix(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path
    }
}

fn compute_init_hooks_rva(dll_path: &Path) -> Result<usize, String> {
    let dll_wide = to_wide_null(&dll_path.to_string_lossy());
    let local_mod: HMODULE =
        unsafe { LoadLibraryExW(dll_wide.as_ptr(), null_mut(), DONT_RESOLVE_DLL_REFERENCES) };
    if local_mod.is_null() {
        return Err(format!(
            "Failed to inspect {} (err {}).",
            dll_path.display(),
            unsafe { GetLastError() }
        ));
    }

    let proc = unsafe { GetProcAddress(local_mod, c"InitHooks".as_ptr().cast()) };
    let rva = proc.map(|p| (p as usize).saturating_sub(local_mod as usize));
    unsafe { FreeLibrary(local_mod) };

    rva.ok_or_else(|| "winsock_hook.dll is missing InitHooks export.".to_string())
}

unsafe fn inject_and_init_dll(
    h_process: HANDLE,
    pid: u32,
    dll_path: &Path,
    init_rva: usize,
) -> Result<(), String> {
    let dll_str = dll_path.to_string_lossy();
    let dll_wide = to_wide_null(&dll_str);
    let bytes = dll_wide.len() * size_of::<u16>();

    let remote_mem = unsafe {
        VirtualAllocEx(h_process, null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    };
    if remote_mem.is_null() {
        return Err(format!(
            "VirtualAllocEx failed (err {}).",
            unsafe { GetLastError() }
        ));
    }

    let wrote = unsafe {
        WriteProcessMemory(
            h_process,
            remote_mem,
            dll_wide.as_ptr() as *const c_void,
            bytes,
            null_mut(),
        )
    };
    if wrote == 0 {
        let err = unsafe { GetLastError() };
        unsafe { VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE) };
        return Err(format!("WriteProcessMemory failed (err {}).", err));
    }

    let k32 = unsafe { GetModuleHandleW(to_wide_null("kernel32.dll").as_ptr()) };
    let load_lib = if k32.is_null() {
        None
    } else {
        unsafe { GetProcAddress(k32, c"LoadLibraryW".as_ptr().cast()) }
    };
    let Some(load_lib_fn) = load_lib else {
        unsafe { VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE) };
        return Err("Could not resolve kernel32!LoadLibraryW.".to_string());
    };

    let load_thread = unsafe {
        CreateRemoteThread(
            h_process,
            null(),
            0,
            Some(std::mem::transmute(load_lib_fn)),
            remote_mem,
            0,
            null_mut(),
        )
    };
    if load_thread.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE) };
        return Err(format!("CreateRemoteThread(LoadLibraryW) failed (err {}).", err));
    }
    unsafe {
        WaitForSingleObject(load_thread, INFINITE);
        CloseHandle(load_thread);
        VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
    }

    let remote_base = unsafe { find_remote_module_base(pid, &dll_str) }
        .ok_or_else(|| "winsock_hook.dll failed to load in target process.".to_string())?;
    let remote_init = remote_base.wrapping_add(init_rva);

    let init_thread = unsafe {
        CreateRemoteThread(
            h_process,
            null(),
            0,
            Some(std::mem::transmute(remote_init)),
            null(),
            0,
            null_mut(),
        )
    };
    if init_thread.is_null() {
        return Err(format!(
            "CreateRemoteThread(InitHooks) failed (err {}).",
            unsafe { GetLastError() }
        ));
    }
    let mut exit_code: u32 = 0;
    unsafe {
        WaitForSingleObject(init_thread, INFINITE);
        GetExitCodeThread(init_thread, &mut exit_code);
        CloseHandle(init_thread);
    }
    if exit_code == 0 {
        return Err("InitHooks reported shared-memory initialization failure.".to_string());
    }
    Ok(())
}

unsafe fn find_remote_module_base(pid: u32, dll_path: &str) -> Option<usize> {
    let target_name = Path::new(dll_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(dll_path)
        .to_ascii_lowercase();

    for _ in 0..10 {
        let snap =
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
        let mut ok = unsafe { Module32FirstW(snap, &mut entry) };
        while ok != 0 {
            let name_len = entry
                .szModule
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szModule.len());
            let mod_name =
                String::from_utf16_lossy(&entry.szModule[..name_len]).to_ascii_lowercase();
            if mod_name == target_name {
                let base = entry.modBaseAddr as usize;
                unsafe { CloseHandle(snap) };
                return Some(base);
            }
            ok = unsafe { Module32NextW(snap, &mut entry) };
        }
        unsafe { CloseHandle(snap) };
        std::thread::sleep(Duration::from_millis(5));
    }
    None
}

fn build_unicode_env_block(shm_name: &str, group_id: &str) -> Vec<u16> {
    let mut pairs: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let ks = k.to_string_lossy().into_owned();
            if ks.eq_ignore_ascii_case(ENV_SHM_NAME) || ks.eq_ignore_ascii_case(ENV_GROUP_ID) {
                None
            } else {
                Some((ks, v.to_string_lossy().into_owned()))
            }
        })
        .collect();
    pairs.push((ENV_SHM_NAME.to_string(), shm_name.to_string()));
    pairs.push((ENV_GROUP_ID.to_string(), group_id.to_string()));
    pairs.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));

    let mut block = Vec::new();
    for (k, v) in pairs {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_elevated() -> bool {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return false;
    }

    let mut elevation: TOKEN_ELEVATION = unsafe { std::mem::zeroed() };
    let mut ret_len: u32 = 0;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    unsafe { CloseHandle(token) };
    ok != 0 && elevation.TokenIsElevated != 0
}

pub fn restart_as_admin() -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_w = to_wide_null(&exe.to_string_lossy());
    let verb_w = to_wide_null("runas");
    let cwd_w = std::env::current_dir()
        .ok()
        .map(|p| to_wide_null(&p.to_string_lossy()));

    let h = unsafe {
        ShellExecuteW(
            null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            null(),
            cwd_w.as_ref().map_or(null(), |w| w.as_ptr()),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW returns > 32 on success.
    if (h as isize) <= 32 {
        return Err(format!(
            "Elevation cancelled or failed (code {}).",
            h as isize
        ));
    }
    Ok(())
}

/// Closes a running process by PID (`WM_CLOSE` when `force == false`, `TerminateProcess` when `force == true` or no window exists).
/// Returns `Ok(true)` if closed/signalled cleanly, `Ok(false)` if no window was found and `force == false`.
pub fn close_pid(pid: u32, force: bool) -> Result<bool, String> {
    if !force {
        let pids = collect_process_tree_pids(pid);
        let mut ctx = EnumCloseCtx {
            pids: &pids,
            posted: 0,
        };
        unsafe {
            EnumWindows(
                Some(enum_close_window_proc),
                &mut ctx as *mut EnumCloseCtx<'_> as LPARAM,
            );
        }
        if ctx.posted > 0 {
            return Ok(true);
        }
        return Ok(false);
    }

    let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if h.is_null() {
        let err = unsafe { GetLastError() };
        if err == 5 {
            return Err("Access denied (try 'Run as Admin').".to_string());
        }
        return Err(format!("OpenProcess({}) failed (err {}).", pid, err));
    }
    let ok = unsafe { TerminateProcess(h, 1) };
    let err = unsafe { GetLastError() };
    unsafe { CloseHandle(h) };
    if ok == 0 {
        return Err(format!("TerminateProcess failed (err {}).", err));
    }
    Ok(true)
}
