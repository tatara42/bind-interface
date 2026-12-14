#[cfg(windows)]
fn main() {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HMODULE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        DONT_RESOLVE_DLL_REFERENCES, GetModuleHandleW, GetProcAddress, LoadLibraryExW,
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
    };
    use windows_sys::Win32::System::Threading::{
        CreateRemoteThread, GetExitCodeThread, INFINITE, OpenProcess, PROCESS_ALL_ACCESS,
        WaitForSingleObject,
    };

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("Usage: injector_x86 <pid> <dll_path>");
        std::process::exit(2);
    }

    let pid: u32 = args[1].parse().unwrap_or_else(|_| std::process::exit(2));
    let dll_path = &args[2];
    let dll_wide = to_wide_null(dll_path);

    let local_mod: HMODULE =
        unsafe { LoadLibraryExW(dll_wide.as_ptr(), null_mut(), DONT_RESOLVE_DLL_REFERENCES) };
    if local_mod.is_null() {
        eprintln!("LoadLibraryExW failed: {}", unsafe { GetLastError() });
        std::process::exit(3);
    }
    let init_proc = unsafe { GetProcAddress(local_mod, c"InitHooks".as_ptr().cast()) };
    let init_rva = init_proc
        .map(|p| (p as usize).saturating_sub(local_mod as usize))
        .unwrap_or_else(|| std::process::exit(4));

    let h_process = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
    if h_process.is_null() {
        eprintln!("OpenProcess failed: {}", unsafe { GetLastError() });
        std::process::exit(5);
    }

    let bytes = dll_wide.len() * size_of::<u16>();
    let remote_mem = unsafe {
        VirtualAllocEx(h_process, null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    };
    if remote_mem.is_null() {
        std::process::exit(6);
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
        unsafe {
            VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            CloseHandle(h_process);
        }
        std::process::exit(7);
    }

    let k32 = unsafe { GetModuleHandleW(to_wide_null("kernel32.dll").as_ptr()) };
    let load_lib = unsafe { GetProcAddress(k32, c"LoadLibraryW".as_ptr().cast()) }
        .unwrap_or_else(|| std::process::exit(8));
    let load_thread = unsafe {
        CreateRemoteThread(
            h_process,
            null(),
            0,
            Some(std::mem::transmute(load_lib)),
            remote_mem,
            0,
            null_mut(),
        )
    };
    if load_thread.is_null() {
        unsafe {
            VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            CloseHandle(h_process);
        }
        std::process::exit(9);
    }
    unsafe {
        WaitForSingleObject(load_thread, INFINITE);
        CloseHandle(load_thread);
        VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
    }

    let target_name = Path::new(dll_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(dll_path)
        .to_ascii_lowercase();

    let mut remote_base: Option<usize> = None;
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
                remote_base = Some(entry.modBaseAddr as usize);
                break;
            }
            ok = unsafe { Module32NextW(snap, &mut entry) };
        }
        unsafe { CloseHandle(snap) };
        if remote_base.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let Some(base) = remote_base else {
        unsafe { CloseHandle(h_process) };
        std::process::exit(10);
    };
    let remote_init = base.wrapping_add(init_rva);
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
        unsafe { CloseHandle(h_process) };
        std::process::exit(11);
    }
    let mut exit_code: u32 = 0;
    unsafe {
        WaitForSingleObject(init_thread, INFINITE);
        GetExitCodeThread(init_thread, &mut exit_code);
        CloseHandle(init_thread);
        CloseHandle(h_process);
    }
    if exit_code == 0 {
        std::process::exit(12);
    }
}

#[cfg(not(windows))]
fn main() {}
