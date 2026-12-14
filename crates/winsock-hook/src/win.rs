use bind_common::{
    ENV_SHM_NAME, PolicyMode, PolicySnapshot, SHARED_MEM_MAGIC, SHARED_MEM_VERSION,
    SharedPolicyState, TargetNic, shm_name_for_pid,
};
#[cfg(target_arch = "x86_64")]
use retour::GenericDetour;
use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::{CStr, c_void};
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, Once, OnceLock};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE, SetLastError,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, IP_UNICAST_IF, IPPROTO_IP,
    IPPROTO_IPV6, IPV6_UNICAST_IF, INVALID_SOCKET, LPWSAOVERLAPPED_COMPLETION_ROUTINE, SD_BOTH,
    SIO_GET_EXTENSION_FUNCTION_POINTER, SOCK_STREAM, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKET, SOCKET_ERROR, WSABUF, WSAEAFNOSUPPORT, WSAID_CONNECTEX,
    WSAID_WSASENDMSG, WSAMSG, WSASetLastError,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows_sys::Win32::System::IO::{CancelIoEx, OVERLAPPED};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, GetModuleFileNameW, GetModuleHandleW, GetProcAddress, LoadLibraryW,
};
use windows_sys::Win32::System::Memory::{
    FILE_MAP_ALL_ACCESS, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MapViewOfFile, OpenFileMappingW,
    PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateRemoteThread, GetCurrentProcessId, GetExitCodeThread, GetProcessId,
    INFINITE, IsWow64Process, PROCESS_INFORMATION, ResumeThread, STARTUPINFOA, STARTUPINFOW,
    WaitForSingleObject,
};
use windows_sys::core::{GUID, PCSTR, PCWSTR, PSTR, PWSTR};

const DLL_PROCESS_ATTACH: u32 = 1;

// ============================================================================
// Function Types
// ============================================================================

type BindFn = unsafe extern "system" fn(SOCKET, *const SOCKADDR, i32) -> i32;
type ListenFn = unsafe extern "system" fn(SOCKET, i32) -> i32;
type GetSockNameFn = unsafe extern "system" fn(SOCKET, *mut SOCKADDR, *mut i32) -> i32;
type ConnectFn = unsafe extern "system" fn(SOCKET, *const SOCKADDR, i32) -> i32;
type WsaConnectFn = unsafe extern "system" fn(
    SOCKET,
    *const SOCKADDR,
    i32,
    *mut WSABUF,
    *mut WSABUF,
    *mut c_void,
    *mut c_void,
) -> i32;
type WsaConnectByNameWFn = unsafe extern "system" fn(
    SOCKET,
    PCWSTR,
    PCWSTR,
    *mut u32,
    *mut SOCKADDR,
    *mut u32,
    *mut SOCKADDR,
    *const c_void,
    *mut OVERLAPPED,
) -> i32;
type WsaConnectByNameAFn = unsafe extern "system" fn(
    SOCKET,
    PCSTR,
    PCSTR,
    *mut u32,
    *mut SOCKADDR,
    *mut u32,
    *mut SOCKADDR,
    *const c_void,
    *mut OVERLAPPED,
) -> i32;
type SendToFn =
    unsafe extern "system" fn(SOCKET, *const u8, i32, i32, *const SOCKADDR, i32) -> i32;
type WsaSendToFn = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    u32,
    *const SOCKADDR,
    i32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type WsaSendMsgFn = unsafe extern "system" fn(
    SOCKET,
    *mut WSAMSG,
    u32,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type WsaIoctlFn = unsafe extern "system" fn(
    SOCKET,
    u32,
    *const c_void,
    u32,
    *mut c_void,
    u32,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type ConnectExFn = unsafe extern "system" fn(
    SOCKET,
    *const SOCKADDR,
    i32,
    *const c_void,
    u32,
    *mut u32,
    *mut OVERLAPPED,
) -> i32;
type CloseSocketFn = unsafe extern "system" fn(SOCKET) -> i32;
type ShutdownFn = unsafe extern "system" fn(SOCKET, i32) -> i32;
type SetSockOptFn = unsafe extern "system" fn(SOCKET, i32, i32, *const u8, i32) -> i32;

type CreateProcessWFn = unsafe extern "system" fn(
    PCWSTR,
    PWSTR,
    *const SECURITY_ATTRIBUTES,
    *const SECURITY_ATTRIBUTES,
    i32,
    u32,
    *const c_void,
    PCWSTR,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> i32;

type CreateProcessAFn = unsafe extern "system" fn(
    PCSTR,
    PSTR,
    *const SECURITY_ATTRIBUTES,
    *const SECURITY_ATTRIBUTES,
    i32,
    u32,
    *const c_void,
    PCSTR,
    *const STARTUPINFOA,
    *mut PROCESS_INFORMATION,
) -> i32;

// ============================================================================
// Global State
// ============================================================================

#[cfg(target_arch = "x86_64")]
struct SyncDetour<T: retour::Function>(GenericDetour<T>);
// SAFETY: `retour::GenericDetour` points to immutable trampoline code after initialization.
#[cfg(target_arch = "x86_64")]
unsafe impl<T: retour::Function> Sync for SyncDetour<T> {}
#[cfg(target_arch = "x86_64")]
unsafe impl<T: retour::Function> Send for SyncDetour<T> {}

#[cfg(target_arch = "x86_64")]
impl<T: retour::Function> std::ops::Deref for SyncDetour<T> {
    type Target = GenericDetour<T>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(target_arch = "x86")]
struct SyncDetour<T: Copy>(T);
#[cfg(target_arch = "x86")]
unsafe impl<T: Copy> Sync for SyncDetour<T> {}
#[cfg(target_arch = "x86")]
unsafe impl<T: Copy> Send for SyncDetour<T> {}

#[cfg(target_arch = "x86")]
macro_rules! impl_x86_call {
    ($($arg:ident : $ty:ident),*) => {
        impl<$($ty,)* R> SyncDetour<unsafe extern "system" fn($($ty),*) -> R> {
            #[inline(always)]
            unsafe fn call(&self, $($arg: $ty),*) -> R {
                unsafe { (self.0)($($arg),*) }
            }
        }
    };
}

#[cfg(target_arch = "x86")]
impl_x86_call!(a1: A1);
#[cfg(target_arch = "x86")]
impl_x86_call!(a1: A1, a2: A2);
#[cfg(target_arch = "x86")]
impl_x86_call!(a1: A1, a2: A2, a3: A3);
#[cfg(target_arch = "x86")]
impl_x86_call!(a1: A1, a2: A2, a3: A3, a4: A4, a5: A5, a6: A6);
#[cfg(target_arch = "x86")]
impl_x86_call!(a1: A1, a2: A2, a3: A3, a4: A4, a5: A5, a6: A6, a7: A7);
#[cfg(target_arch = "x86")]
impl_x86_call!(a1: A1, a2: A2, a3: A3, a4: A4, a5: A5, a6: A6, a7: A7, a8: A8, a9: A9);
#[cfg(target_arch = "x86")]
impl_x86_call!(a1: A1, a2: A2, a3: A3, a4: A4, a5: A5, a6: A6, a7: A7, a8: A8, a9: A9, a10: A10);

struct ShmPtr(*const SharedPolicyState);
unsafe impl Sync for ShmPtr {}
unsafe impl Send for ShmPtr {}

static DLL_HINST: AtomicUsize = AtomicUsize::new(0);
static INIT_ONCE: Once = Once::new();
static HOOKS_ACTIVE: AtomicBool = AtomicBool::new(false);
static SHM_STATE: OnceLock<ShmPtr> = OnceLock::new();

static HOOK_BIND: OnceLock<SyncDetour<BindFn>> = OnceLock::new();
static HOOK_LISTEN: OnceLock<SyncDetour<ListenFn>> = OnceLock::new();
static HOOK_GETSOCKNAME: OnceLock<SyncDetour<GetSockNameFn>> = OnceLock::new();
static HOOK_CONNECT: OnceLock<SyncDetour<ConnectFn>> = OnceLock::new();
static HOOK_WSA_CONNECT: OnceLock<SyncDetour<WsaConnectFn>> = OnceLock::new();
static HOOK_WSA_CONNECT_BY_NAME_W: OnceLock<SyncDetour<WsaConnectByNameWFn>> = OnceLock::new();
static HOOK_WSA_CONNECT_BY_NAME_A: OnceLock<SyncDetour<WsaConnectByNameAFn>> = OnceLock::new();
static HOOK_SENDTO: OnceLock<SyncDetour<SendToFn>> = OnceLock::new();
static HOOK_WSA_SENDTO: OnceLock<SyncDetour<WsaSendToFn>> = OnceLock::new();
static HOOK_WSA_SENDMSG: OnceLock<SyncDetour<WsaSendMsgFn>> = OnceLock::new();
static HOOK_WSA_IOCTL: OnceLock<SyncDetour<WsaIoctlFn>> = OnceLock::new();
static HOOK_CLOSESOCKET: OnceLock<SyncDetour<CloseSocketFn>> = OnceLock::new();
static HOOK_CONNECT_EX: OnceLock<SyncDetour<ConnectExFn>> = OnceLock::new();
static HOOK_EXT_WSA_SENDMSG: OnceLock<SyncDetour<WsaSendMsgFn>> = OnceLock::new();
static HOOK_CREATE_PROCESS_W: OnceLock<SyncDetour<CreateProcessWFn>> = OnceLock::new();
static HOOK_CREATE_PROCESS_A: OnceLock<SyncDetour<CreateProcessAFn>> = OnceLock::new();

static REAL_SHUTDOWN: AtomicUsize = AtomicUsize::new(0);
static REAL_SETSOCKOPT: AtomicUsize = AtomicUsize::new(0);
static REAL_CONNECT_EX: AtomicUsize = AtomicUsize::new(0);
static REAL_EXT_WSA_SENDMSG: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeferredWildcard {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug)]
struct SocketEntry {
    policy_seq: Option<u64>,
    already_bound: bool,
    explicit_or_loopback: bool,
    deferred_wildcard: Option<DeferredWildcard>,
}

impl SocketEntry {
    const fn new() -> Self {
        Self {
            policy_seq: None,
            already_bound: false,
            explicit_or_loopback: false,
            deferred_wildcard: None,
        }
    }
}

static SOCKET_TABLE: OnceLock<Mutex<HashMap<usize, SocketEntry>>> = OnceLock::new();

fn socket_table() -> &'static Mutex<HashMap<usize, SocketEntry>> {
    SOCKET_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

thread_local! {
    static IN_CREATE_PROCESS: Cell<bool> = const { Cell::new(false) };
}

fn shared_state() -> Option<&'static SharedPolicyState> {
    SHM_STATE.get().map(|p| unsafe { &*p.0 })
}

// ============================================================================
// DLL Entrypoints
// ============================================================================

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(hinst: HMODULE, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        DLL_HINST.store(hinst as usize, Ordering::Release);
        unsafe {
            DisableThreadLibraryCalls(hinst);
        }
    }
    1
}

/// Exported initializer invoked via `CreateRemoteThread` before target `ResumeThread`
/// so hooks and shared memory initialize safely outside the Windows Loader Lock.
#[unsafe(no_mangle)]
pub extern "system" fn InitHooks(_param: *mut c_void) -> u32 {
    INIT_ONCE.call_once(|| {
        if init_shared_memory() {
            install_all_hooks();
            spawn_cutover_watcher();
            HOOKS_ACTIVE.store(true, Ordering::Release);
        }
    });
    u32::from(HOOKS_ACTIVE.load(Ordering::Acquire))
}

fn init_shared_memory() -> bool {
    let candidates = [
        std::env::var(ENV_SHM_NAME).ok(),
        Some(shm_name_for_pid(unsafe { GetCurrentProcessId() })),
    ];

    for shm_name in candidates.into_iter().flatten() {
        let wide = to_wide_null(&shm_name);
        unsafe {
            let handle = OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, wide.as_ptr());
            if handle.is_null() {
                continue;
            }
            let view =
                MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, size_of::<SharedPolicyState>());
            CloseHandle(handle);
            if view.Value.is_null() {
                continue;
            }
            let state = &*(view.Value as *const SharedPolicyState);
            if state.magic != SHARED_MEM_MAGIC || state.version != SHARED_MEM_VERSION {
                continue;
            }
            let _ = SHM_STATE.set(ShmPtr(view.Value as *const SharedPolicyState));
            return true;
        }
    }
    false
}

#[cfg(target_arch = "x86_64")]
unsafe fn install_detour_ptr<T: retour::Function>(
    proc_ptr: *const c_void,
    label: &CStr,
    detour_fn: T,
    slot: &OnceLock<SyncDetour<T>>,
) {
    let target: T = unsafe { std::mem::transmute_copy(&proc_ptr) };
    match unsafe { GenericDetour::new(target, detour_fn) } {
        Ok(detour) => match unsafe { detour.enable() } {
            Ok(()) => {
                let _ = slot.set(SyncDetour(detour));
            }
            Err(e) => {
                if std::env::var_os("IBIND_DEBUG").is_some() {
                    eprintln!("[winsock-hook] enable {:?} failed: {:?}", label, e);
                }
            }
        },
        Err(e) => {
            if std::env::var_os("IBIND_DEBUG").is_some() {
                eprintln!("[winsock-hook] detour {:?} failed: {:?}", label, e);
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn install_detour<T: retour::Function>(
    module: HMODULE,
    proc_name: &CStr,
    detour_fn: T,
    slot: &OnceLock<SyncDetour<T>>,
) {
    if module.is_null() {
        return;
    }
    let Some(proc_ptr) = (unsafe { GetProcAddress(module, proc_name.as_ptr().cast()) }) else {
        return;
    };
    unsafe { install_detour_ptr(proc_ptr as *const c_void, proc_name, detour_fn, slot) };
}

#[cfg(target_arch = "x86")]
unsafe fn install_detour_ptr<T: Copy>(
    proc_ptr: *const c_void,
    _label: &CStr,
    detour_fn: T,
    slot: &OnceLock<SyncDetour<T>>,
) {
    use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
    use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READWRITE, VirtualProtect};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut addr = proc_ptr as usize;
    let detour_addr: usize = unsafe { std::mem::transmute_copy(&detour_fn) };

    unsafe {
        let p = addr as *const u8;
        if *p == 0xFF && *p.add(1) == 0x25 {
            let slot_ptr = std::ptr::read_unaligned(p.add(2) as *const usize);
            addr = *(slot_ptr as *const usize);
        }
        let target = addr as *mut u8;
        let is_hotpatch = (*target == 0x8B && *target.add(1) == 0xFF)
            && (1..=5).all(|off| matches!(*target.sub(off), 0x90 | 0xCC));
        if !is_hotpatch {
            return;
        }
        let patch_start = target.sub(5);
        let mut old_prot: u32 = 0;
        if VirtualProtect(patch_start.cast(), 7, PAGE_EXECUTE_READWRITE, &mut old_prot) == 0 {
            return;
        }
        let rel = (detour_addr as isize).wrapping_sub(addr as isize) as i32;
        *patch_start = 0xE9;
        std::ptr::write_unaligned(patch_start.add(1).cast::<i32>(), rel);
        *target = 0xEB;
        *target.add(1) = 0xF9;
        let mut dummy: u32 = 0;
        VirtualProtect(patch_start.cast(), 7, old_prot, &mut dummy);
        FlushInstructionCache(GetCurrentProcess(), patch_start.cast(), 7);

        let trampoline_addr = addr + 2;
        let trampoline: T = std::mem::transmute_copy(&trampoline_addr);
        let _ = slot.set(SyncDetour(trampoline));
    }
}

#[cfg(target_arch = "x86")]
unsafe fn install_detour<T: Copy>(
    module: HMODULE,
    proc_name: &CStr,
    detour_fn: T,
    slot: &OnceLock<SyncDetour<T>>,
) {
    if module.is_null() {
        return;
    }
    let Some(proc_ptr) = (unsafe { GetProcAddress(module, proc_name.as_ptr().cast()) }) else {
        return;
    };
    unsafe { install_detour_ptr(proc_ptr as *const c_void, proc_name, detour_fn, slot) };
}

fn install_all_hooks() {
    unsafe {
        let ws2_wide = to_wide_null("ws2_32.dll");
        let ws2 = LoadLibraryW(ws2_wide.as_ptr());
        if !ws2.is_null() {
            if let Some(p) = GetProcAddress(ws2, c"shutdown".as_ptr().cast()) {
                REAL_SHUTDOWN.store(p as usize, Ordering::Release);
            }
            if let Some(p) = GetProcAddress(ws2, c"setsockopt".as_ptr().cast()) {
                REAL_SETSOCKOPT.store(p as usize, Ordering::Release);
            }

            // Directly detour mswsock extension functions (ConnectEx, WSASendMsg) before hooking
            // WSAIoctl so already-running processes with cached pointers are also intercepted.
            install_extension_detours(ws2);

            install_detour::<BindFn>(ws2, c"bind", hook_bind, &HOOK_BIND);
            install_detour::<ListenFn>(ws2, c"listen", hook_listen, &HOOK_LISTEN);
            install_detour::<GetSockNameFn>(
                ws2,
                c"getsockname",
                hook_getsockname,
                &HOOK_GETSOCKNAME,
            );
            install_detour::<ConnectFn>(ws2, c"connect", hook_connect, &HOOK_CONNECT);
            install_detour::<WsaConnectFn>(ws2, c"WSAConnect", hook_wsa_connect, &HOOK_WSA_CONNECT);
            install_detour::<WsaConnectByNameWFn>(
                ws2,
                c"WSAConnectByNameW",
                hook_wsa_connect_by_name_w,
                &HOOK_WSA_CONNECT_BY_NAME_W,
            );
            install_detour::<WsaConnectByNameAFn>(
                ws2,
                c"WSAConnectByNameA",
                hook_wsa_connect_by_name_a,
                &HOOK_WSA_CONNECT_BY_NAME_A,
            );
            install_detour::<SendToFn>(ws2, c"sendto", hook_sendto, &HOOK_SENDTO);
            install_detour::<WsaSendToFn>(ws2, c"WSASendTo", hook_wsa_sendto, &HOOK_WSA_SENDTO);
            install_detour::<WsaSendMsgFn>(ws2, c"WSASendMsg", hook_wsa_sendmsg, &HOOK_WSA_SENDMSG);
            install_detour::<WsaIoctlFn>(ws2, c"WSAIoctl", hook_wsa_ioctl, &HOOK_WSA_IOCTL);
            install_detour::<CloseSocketFn>(
                ws2,
                c"closesocket",
                hook_closesocket,
                &HOOK_CLOSESOCKET,
            );
        }

        let k32_wide = to_wide_null("kernel32.dll");
        let k32 = GetModuleHandleW(k32_wide.as_ptr());
        if !k32.is_null() {
            install_detour::<CreateProcessWFn>(
                k32,
                c"CreateProcessW",
                hook_create_process_w,
                &HOOK_CREATE_PROCESS_W,
            );
            install_detour::<CreateProcessAFn>(
                k32,
                c"CreateProcessA",
                hook_create_process_a,
                &HOOK_CREATE_PROCESS_A,
            );
        }
    }
}

unsafe fn install_extension_detours(ws2: HMODULE) {
    type SocketFn = unsafe extern "system" fn(i32, i32, i32) -> SOCKET;
    let Some(sock_ptr) = (unsafe { GetProcAddress(ws2, c"socket".as_ptr().cast()) }) else {
        return;
    };
    let Some(ioctl_ptr) = (unsafe { GetProcAddress(ws2, c"WSAIoctl".as_ptr().cast()) }) else {
        return;
    };
    let Some(close_ptr) = (unsafe { GetProcAddress(ws2, c"closesocket".as_ptr().cast()) }) else {
        return;
    };
    let real_socket: SocketFn = unsafe { std::mem::transmute(sock_ptr) };
    let real_ioctl: WsaIoctlFn = unsafe { std::mem::transmute(ioctl_ptr) };
    let real_close: CloseSocketFn = unsafe { std::mem::transmute(close_ptr) };

    let s = unsafe { real_socket(AF_INET as i32, SOCK_STREAM as i32, 0) };
    if s == INVALID_SOCKET {
        return;
    }

    let mut bytes_ret: u32 = 0;
    let mut connect_ex_ptr: usize = 0;
    let res = unsafe {
        real_ioctl(
            s,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &WSAID_CONNECTEX as *const GUID as *const c_void,
            size_of::<GUID>() as u32,
            &mut connect_ex_ptr as *mut usize as *mut c_void,
            size_of::<usize>() as u32,
            &mut bytes_ret,
            null_mut(),
            None,
        )
    };
    if res == 0 && connect_ex_ptr != 0 {
        unsafe {
            install_detour_ptr::<ConnectExFn>(
                connect_ex_ptr as *const c_void,
                c"ConnectEx",
                hook_connect_ex,
                &HOOK_CONNECT_EX,
            );
        }
    }

    let mut wsa_sendmsg_ptr: usize = 0;
    let res2 = unsafe {
        real_ioctl(
            s,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &WSAID_WSASENDMSG as *const GUID as *const c_void,
            size_of::<GUID>() as u32,
            &mut wsa_sendmsg_ptr as *mut usize as *mut c_void,
            size_of::<usize>() as u32,
            &mut bytes_ret,
            null_mut(),
            None,
        )
    };
    if res2 == 0 && wsa_sendmsg_ptr != 0 {
        unsafe {
            install_detour_ptr::<WsaSendMsgFn>(
                wsa_sendmsg_ptr as *const c_void,
                c"WSASendMsg_ext",
                hook_ext_wsa_sendmsg,
                &HOOK_EXT_WSA_SENDMSG,
            );
        }
    }

    unsafe { real_close(s) };
}

fn spawn_cutover_watcher() {
    let _ = std::thread::Builder::new()
        .name("ibind-watcher".to_string())
        .spawn(|| {
            let mut last_cutoff = 0u64;
            loop {
                std::thread::sleep(Duration::from_millis(200));
                let Some(state) = shared_state() else {
                    break;
                };
                if state.shutdown_requested.load(Ordering::Acquire) {
                    break;
                }
                let cutoff = state.cutoff_seq.load(Ordering::Acquire);
                if cutoff > last_cutoff {
                    last_cutoff = cutoff;
                    shutdown_sockets_up_to(cutoff);
                }
            }
        });
}

fn shutdown_sockets_up_to(cutoff_seq: u64) {
    let targets: Vec<SOCKET> = {
        let Ok(table) = socket_table().lock() else {
            return;
        };
        table
            .iter()
            .filter_map(|(&sock, info)| {
                if let Some(seq) = info.policy_seq
                    && seq <= cutoff_seq
                {
                    Some(sock)
                } else {
                    None
                }
            })
            .collect()
    };

    let shutdown_addr = REAL_SHUTDOWN.load(Ordering::Acquire);
    if shutdown_addr == 0 {
        return;
    }
    let real_shutdown: ShutdownFn = unsafe { std::mem::transmute(shutdown_addr) };

    for sock in targets {
        unsafe {
            // Abort TCP stream + cancel any pending overlapped/IOCP I/O without closing handle
            // behind the app's back (avoiding handle recycling races).
            real_shutdown(sock, SD_BOTH);
            CancelIoEx(sock as HANDLE, null());
        }
    }
}

// ============================================================================
// Address Classification & Binding Helpers
// ============================================================================

fn is_loopback_or_special_v4_be(ip_be: u32) -> bool {
    let ip = u32::from_be(ip_be);
    if ip == 0 || ip == 0xFFFF_FFFF {
        return true;
    }
    let first_octet = ip >> 24;
    if first_octet == 127 {
        return true;
    }
    // 169.254.0.0/16 link-local
    if (ip >> 16) == 0xA9FE {
        return true;
    }
    // 224.0.0.0/4 multicast
    if (ip >> 28) == 0xE {
        return true;
    }
    false
}

fn extract_v4_mapped(octets: &[u8; 16]) -> Option<u32> {
    if octets[..10] == [0; 10] && octets[10] == 0xFF && octets[11] == 0xFF {
        Some(u32::from_be_bytes([
            octets[12], octets[13], octets[14], octets[15],
        ]))
    } else {
        None
    }
}

fn is_loopback_or_special_v6(octets: &[u8; 16]) -> bool {
    if *octets == [0u8; 16] {
        return true;
    }
    let mut loopback = [0u8; 16];
    loopback[15] = 1;
    if *octets == loopback {
        return true;
    }
    if let Some(v4_be) = extract_v4_mapped(octets) {
        return is_loopback_or_special_v4_be(v4_be);
    }
    // fe80::/10 link-local or ff00::/8 multicast
    if (octets[0] == 0xFE && (octets[1] & 0xC0) == 0x80) || octets[0] == 0xFF {
        return true;
    }
    false
}

enum DestKind {
    SkipBinding,
    V4,
    V6Native,
    V6MappedV4,
}

fn is_rfc1918_v4_be(ip_be: u32) -> bool {
    let ip = u32::from_be(ip_be);
    let o1 = ip >> 24;
    let o2 = (ip >> 16) & 0xFF;
    o1 == 10 || (o1 == 172 && (16..=31).contains(&o2)) || (o1 == 192 && o2 == 168)
}

unsafe fn classify_sockaddr(addr: *const SOCKADDR, namelen: i32) -> DestKind {
    if addr.is_null() || namelen < size_of::<u16>() as i32 {
        return DestKind::SkipBinding;
    }
    let bypass_lan = shared_state().is_some_and(|s| s.bypass_lan.load(Ordering::Acquire));
    let family = unsafe { (*addr).sa_family };
    if family == AF_INET && namelen >= size_of::<SOCKADDR_IN>() as i32 {
        let v4 = unsafe { &*(addr as *const SOCKADDR_IN) };
        let ip_be = unsafe { v4.sin_addr.S_un.S_addr };
        if is_loopback_or_special_v4_be(ip_be) || (bypass_lan && is_rfc1918_v4_be(ip_be)) {
            DestKind::SkipBinding
        } else {
            DestKind::V4
        }
    } else if family == AF_INET6 && namelen >= size_of::<SOCKADDR_IN6>() as i32 {
        let v6 = unsafe { &*(addr as *const SOCKADDR_IN6) };
        let octets = unsafe { v6.sin6_addr.u.Byte };
        if is_loopback_or_special_v6(&octets) {
            DestKind::SkipBinding
        } else if let Some(v4_be) = extract_v4_mapped(&octets) {
            if bypass_lan && is_rfc1918_v4_be(v4_be) {
                DestKind::SkipBinding
            } else {
                DestKind::V6MappedV4
            }
        } else {
            DestKind::V6Native
        }
    } else {
        DestKind::SkipBinding
    }
}

fn select_nic_from_snapshot(state: &SharedPolicyState, snap: &PolicySnapshot) -> Option<TargetNic> {
    let len = (snap.pool_len as usize).min(snap.pool.len());
    if len == 0 {
        return None;
    }
    if snap.mode == PolicyMode::MultiPool as u32 && len > 1 {
        let idx = (state.rr_cursor.fetch_add(1, Ordering::Relaxed) as usize) % len;
        Some(snap.pool[idx])
    } else {
        Some(snap.pool[0])
    }
}

fn call_real_bind(s: SOCKET, addr: *const SOCKADDR, namelen: i32) -> i32 {
    if let Some(hook) = HOOK_BIND.get() {
        unsafe { hook.call(s, addr, namelen) }
    } else {
        SOCKET_ERROR
    }
}

fn call_real_setsockopt(s: SOCKET, level: i32, optname: i32, optval: *const u8, optlen: i32) {
    let addr = REAL_SETSOCKOPT.load(Ordering::Acquire);
    if addr != 0 {
        let f: SetSockOptFn = unsafe { std::mem::transmute(addr) };
        unsafe {
            f(s, level, optname, optval, optlen);
        }
    }
}

fn set_unicast_if_v4(s: SOCKET, if_index: u32) {
    if if_index != 0 {
        // IP_UNICAST_IF requires network byte order.
        let if_be = if_index.to_be();
        call_real_setsockopt(
            s,
            IPPROTO_IP,
            IP_UNICAST_IF,
            &if_be as *const u32 as *const u8,
            size_of::<u32>() as i32,
        );
    }
}

fn set_unicast_if_v6(s: SOCKET, if_index: u32) {
    if if_index != 0 {
        // IPV6_UNICAST_IF requires host byte order.
        call_real_setsockopt(
            s,
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            &if_index as *const u32 as *const u8,
            size_of::<u32>() as i32,
        );
    }
}

fn make_v4_sockaddr(s_addr_ne: u32, port_be: u16) -> SOCKADDR_IN {
    SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: port_be,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 { S_addr: s_addr_ne },
        },
        sin_zero: [0; 8],
    }
}

fn make_v6_sockaddr(octets: [u8; 16], port_be: u16) -> SOCKADDR_IN6 {
    SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_port: port_be,
        sin6_flowinfo: 0,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 { Byte: octets },
        },
        Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
    }
}

/// Materializes any deferred `bind(0.0.0.0:0)` as an unbound wildcard for loopback/listening sockets.
fn materialize_wildcard_if_deferred(s: SOCKET) {
    let deferred = {
        let Ok(mut table) = socket_table().lock() else {
            return;
        };
        let Some(entry) = table.get_mut(&s) else {
            return;
        };
        if entry.already_bound {
            return;
        }
        let d = entry.deferred_wildcard.take();
        if d.is_some() {
            entry.already_bound = true;
            entry.explicit_or_loopback = true;
        }
        d
    };

    if let Some(kind) = deferred {
        match kind {
            DeferredWildcard::V4 => {
                let sa = make_v4_sockaddr(0, 0);
                call_real_bind(s, &sa as *const SOCKADDR_IN as *const SOCKADDR, size_of::<SOCKADDR_IN>() as i32);
            }
            DeferredWildcard::V6 => {
                let sa = make_v6_sockaddr([0u8; 16], 0);
                call_real_bind(s, &sa as *const SOCKADDR_IN6 as *const SOCKADDR, size_of::<SOCKADDR_IN6>() as i32);
            }
        }
    }
}

/// Ensures socket `s` is bound to the current policy's target NIC prior to an external connect/send.
/// Returns `Err(WSAEAFNOSUPPORT)` when `strict_ipv6_guard` blocks native IPv6 on an IPv4-only NIC.
fn ensure_socket_bound_for_dest(s: SOCKET, dest_kind: DestKind) -> Result<(), i32> {
    if matches!(dest_kind, DestKind::SkipBinding) {
        materialize_wildcard_if_deferred(s);
        return Ok(());
    }

    let should_bind = {
        let Ok(table) = socket_table().lock() else {
            return Ok(());
        };
        match table.get(&s) {
            Some(entry) if entry.explicit_or_loopback || entry.already_bound => false,
            _ => true,
        }
    };
    if !should_bind {
        return Ok(());
    }

    let Some(state) = shared_state() else {
        materialize_wildcard_if_deferred(s);
        return Ok(());
    };
    let (seq, snap) = state.read_snapshot();
    let Some(nic) = select_nic_from_snapshot(state, &snap) else {
        materialize_wildcard_if_deferred(s);
        return Ok(());
    };

    let bound_ok = match dest_kind {
        DestKind::V4 if nic.has_ipv4 == 1 => {
            set_unicast_if_v4(s, nic.if_index);
            let sa = make_v4_sockaddr(u32::from_ne_bytes(nic.ipv4), 0);
            call_real_bind(
                s,
                &sa as *const SOCKADDR_IN as *const SOCKADDR,
                size_of::<SOCKADDR_IN>() as i32,
            ) == 0
        }
        DestKind::V6MappedV4 if nic.has_ipv4 == 1 => {
            set_unicast_if_v4(s, nic.if_index);
            set_unicast_if_v6(s, nic.if_index);
            let octets = nic.ipv4;
            let mapped = [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, octets[0], octets[1], octets[2],
                octets[3],
            ];
            let sa = make_v6_sockaddr(mapped, 0);
            call_real_bind(
                s,
                &sa as *const SOCKADDR_IN6 as *const SOCKADDR,
                size_of::<SOCKADDR_IN6>() as i32,
            ) == 0
        }
        DestKind::V6Native if nic.has_ipv6 == 1 => {
            set_unicast_if_v6(s, nic.if_index);
            let sa = make_v6_sockaddr(nic.ipv6, 0);
            call_real_bind(
                s,
                &sa as *const SOCKADDR_IN6 as *const SOCKADDR,
                size_of::<SOCKADDR_IN6>() as i32,
            ) == 0
        }
        DestKind::V6Native if nic.has_ipv6 == 0 => {
            if state.strict_ipv6_guard.load(Ordering::Acquire) {
                return Err(WSAEAFNOSUPPORT);
            }
            materialize_wildcard_if_deferred(s);
            return Ok(());
        }
        _ => {
            materialize_wildcard_if_deferred(s);
            return Ok(());
        }
    };

    if std::env::var_os("IBIND_DEBUG").is_some() {
        eprintln!(
            "[winsock-hook] ensure_socket_bound_for_dest sock={} bound_ok={} seq={}",
            s, bound_ok, seq
        );
    }

    if let Ok(mut table) = socket_table().lock() {
        let entry = table.entry(s).or_insert_with(SocketEntry::new);
        entry.already_bound = true;
        entry.deferred_wildcard = None;
        if bound_ok && entry.policy_seq.is_none() {
            entry.policy_seq = Some(seq);
            state.record_socket_bound(seq);
        }
    }
    Ok(())
}

// ============================================================================
// Winsock Hooks
// ============================================================================

unsafe extern "system" fn hook_bind(s: SOCKET, name: *const SOCKADDR, namelen: i32) -> i32 {
    if name.is_null() || namelen < size_of::<u16>() as i32 {
        return call_real_bind(s, name, namelen);
    }

    let family = unsafe { (*name).sa_family };
    if family == AF_INET && namelen >= size_of::<SOCKADDR_IN>() as i32 {
        let sa = unsafe { &*(name as *const SOCKADDR_IN) };
        let ip_be = unsafe { sa.sin_addr.S_un.S_addr };
        let port_be = sa.sin_port;

        if is_loopback_or_special_v4_be(ip_be) && ip_be != 0 {
            if let Ok(mut table) = socket_table().lock() {
                let entry = table.entry(s).or_insert_with(SocketEntry::new);
                entry.already_bound = true;
                entry.explicit_or_loopback = true;
            }
            return call_real_bind(s, name, namelen);
        }

        if ip_be == 0 {
            if port_be == 0 {
                // Defer wildcard ephemeral binds so loopback vs external destination is known
                // before committing an interface IP via bind().
                if let Ok(mut table) = socket_table().lock() {
                    let entry = table.entry(s).or_insert_with(SocketEntry::new);
                    if !entry.already_bound {
                        entry.deferred_wildcard = Some(DeferredWildcard::V4);
                        return 0;
                    }
                }
                return call_real_bind(s, name, namelen);
            }

            // Explicit port wildcard bind (e.g. UDP/P2P socket on port N): bind to policy NIC.
            if let Some(state) = shared_state() {
                let (seq, snap) = state.read_snapshot();
                if let Some(nic) = select_nic_from_snapshot(state, &snap)
                    && nic.has_ipv4 == 1
                {
                    set_unicast_if_v4(s, nic.if_index);
                    let rewritten = make_v4_sockaddr(u32::from_ne_bytes(nic.ipv4), port_be);
                    let res = call_real_bind(
                        s,
                        &rewritten as *const SOCKADDR_IN as *const SOCKADDR,
                        size_of::<SOCKADDR_IN>() as i32,
                    );
                    if res == 0
                        && let Ok(mut table) = socket_table().lock()
                    {
                        let entry = table.entry(s).or_insert_with(SocketEntry::new);
                        entry.already_bound = true;
                        entry.policy_seq = Some(seq);
                        state.record_socket_bound(seq);
                    }
                    return res;
                }
            }
        }

        if let Ok(mut table) = socket_table().lock() {
            let entry = table.entry(s).or_insert_with(SocketEntry::new);
            entry.already_bound = true;
            entry.explicit_or_loopback = true;
        }
        return call_real_bind(s, name, namelen);
    }

    if family == AF_INET6 && namelen >= size_of::<SOCKADDR_IN6>() as i32 {
        let sa6 = unsafe { &*(name as *const SOCKADDR_IN6) };
        let octets = unsafe { sa6.sin6_addr.u.Byte };
        if octets == [0u8; 16] && sa6.sin6_port == 0 {
            if let Ok(mut table) = socket_table().lock() {
                let entry = table.entry(s).or_insert_with(SocketEntry::new);
                if !entry.already_bound {
                    entry.deferred_wildcard = Some(DeferredWildcard::V6);
                    return 0;
                }
            }
        } else if let Ok(mut table) = socket_table().lock() {
            let entry = table.entry(s).or_insert_with(SocketEntry::new);
            entry.already_bound = true;
            entry.explicit_or_loopback = true;
        }
    }

    call_real_bind(s, name, namelen)
}

unsafe extern "system" fn hook_listen(s: SOCKET, backlog: i32) -> i32 {
    materialize_wildcard_if_deferred(s);
    if let Some(hook) = HOOK_LISTEN.get() {
        unsafe { hook.call(s, backlog) }
    } else {
        SOCKET_ERROR
    }
}

unsafe extern "system" fn hook_getsockname(s: SOCKET, name: *mut SOCKADDR, namelen: *mut i32) -> i32 {
    // If an app calls getsockname right after deferred bind(0.0.0.0:0), bind to current NIC first
    // so it receives an actual local address and ephemeral port.
    let has_deferred = socket_table()
        .lock()
        .ok()
        .and_then(|t| t.get(&s).and_then(|e| e.deferred_wildcard));
    if let Some(kind) = has_deferred {
        let dest_kind = match kind {
            DeferredWildcard::V4 => DestKind::V4,
            DeferredWildcard::V6 => DestKind::V6Native,
        };
        let _ = ensure_socket_bound_for_dest(s, dest_kind);
    }

    if let Some(hook) = HOOK_GETSOCKNAME.get() {
        unsafe { hook.call(s, name, namelen) }
    } else {
        SOCKET_ERROR
    }
}

unsafe extern "system" fn hook_connect(s: SOCKET, name: *const SOCKADDR, namelen: i32) -> i32 {
    if std::env::var_os("IBIND_DEBUG").is_some() {
        eprintln!("[winsock-hook] hook_connect sock={} namelen={}", s, namelen);
    }
    let dest_kind = unsafe { classify_sockaddr(name, namelen) };
    if let Err(err) = ensure_socket_bound_for_dest(s, dest_kind) {
        unsafe { WSASetLastError(err) };
        return SOCKET_ERROR;
    }
    if let Some(hook) = HOOK_CONNECT.get() {
        unsafe { hook.call(s, name, namelen) }
    } else {
        SOCKET_ERROR
    }
}

unsafe extern "system" fn hook_wsa_connect(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    lp_caller_data: *mut WSABUF,
    lp_callee_data: *mut WSABUF,
    lp_sqos: *mut c_void,
    lp_gqos: *mut c_void,
) -> i32 {
    let dest_kind = unsafe { classify_sockaddr(name, namelen) };
    if let Err(err) = ensure_socket_bound_for_dest(s, dest_kind) {
        unsafe { WSASetLastError(err) };
        return SOCKET_ERROR;
    }
    if let Some(hook) = HOOK_WSA_CONNECT.get() {
        unsafe {
            hook.call(
                s,
                name,
                namelen,
                lp_caller_data,
                lp_callee_data,
                lp_sqos,
                lp_gqos,
            )
        }
    } else {
        SOCKET_ERROR
    }
}

fn is_loopback_host_str(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == "localhost" || lower == "127.0.0.1" || lower == "::1" || lower.starts_with("127.")
}

unsafe extern "system" fn hook_wsa_connect_by_name_w(
    s: SOCKET,
    nodename: PCWSTR,
    servicename: PCWSTR,
    local_addr_len: *mut u32,
    local_addr: *mut SOCKADDR,
    remote_addr_len: *mut u32,
    remote_addr: *mut SOCKADDR,
    timeout: *const c_void,
    reserved: *mut OVERLAPPED,
) -> i32 {
    let host = unsafe { ptr_wide_to_string(nodename) };
    if is_loopback_host_str(&host) {
        materialize_wildcard_if_deferred(s);
    } else if let Err(err) = ensure_socket_bound_for_dest(s, DestKind::V4) {
        unsafe { WSASetLastError(err) };
        return 0;
    }
    if let Some(hook) = HOOK_WSA_CONNECT_BY_NAME_W.get() {
        unsafe {
            hook.call(
                s,
                nodename,
                servicename,
                local_addr_len,
                local_addr,
                remote_addr_len,
                remote_addr,
                timeout,
                reserved,
            )
        }
    } else {
        0
    }
}

unsafe extern "system" fn hook_wsa_connect_by_name_a(
    s: SOCKET,
    nodename: PCSTR,
    servicename: PCSTR,
    local_addr_len: *mut u32,
    local_addr: *mut SOCKADDR,
    remote_addr_len: *mut u32,
    remote_addr: *mut SOCKADDR,
    timeout: *const c_void,
    reserved: *mut OVERLAPPED,
) -> i32 {
    let host = if nodename.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(nodename.cast()) }
            .to_string_lossy()
            .into_owned()
    };
    if is_loopback_host_str(&host) {
        materialize_wildcard_if_deferred(s);
    } else if let Err(err) = ensure_socket_bound_for_dest(s, DestKind::V4) {
        unsafe { WSASetLastError(err) };
        return 0;
    }
    if let Some(hook) = HOOK_WSA_CONNECT_BY_NAME_A.get() {
        unsafe {
            hook.call(
                s,
                nodename,
                servicename,
                local_addr_len,
                local_addr,
                remote_addr_len,
                remote_addr,
                timeout,
                reserved,
            )
        }
    } else {
        0
    }
}

unsafe extern "system" fn hook_connect_ex(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    lp_send_buffer: *const c_void,
    dw_send_data_length: u32,
    lpdw_bytes_sent: *mut u32,
    lp_overlapped: *mut OVERLAPPED,
) -> i32 {
    let dest_kind = unsafe { classify_sockaddr(name, namelen) };
    if let Err(err) = ensure_socket_bound_for_dest(s, dest_kind) {
        unsafe { WSASetLastError(err) };
        return 0;
    }
    if let Some(hook) = HOOK_CONNECT_EX.get() {
        return unsafe {
            hook.call(
                s,
                name,
                namelen,
                lp_send_buffer,
                dw_send_data_length,
                lpdw_bytes_sent,
                lp_overlapped,
            )
        };
    }
    let real_addr = REAL_CONNECT_EX.load(Ordering::Acquire);
    if real_addr == 0 {
        return 0;
    }
    let real_fn: ConnectExFn = unsafe { std::mem::transmute(real_addr) };
    unsafe {
        real_fn(
            s,
            name,
            namelen,
            lp_send_buffer,
            dw_send_data_length,
            lpdw_bytes_sent,
            lp_overlapped,
        )
    }
}

unsafe extern "system" fn hook_sendto(
    s: SOCKET,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const SOCKADDR,
    tolen: i32,
) -> i32 {
    let dest_kind = unsafe { classify_sockaddr(to, tolen) };
    if let Err(err) = ensure_socket_bound_for_dest(s, dest_kind) {
        unsafe { WSASetLastError(err) };
        return SOCKET_ERROR;
    }
    if let Some(hook) = HOOK_SENDTO.get() {
        unsafe { hook.call(s, buf, len, flags, to, tolen) }
    } else {
        SOCKET_ERROR
    }
}

unsafe extern "system" fn hook_wsa_sendto(
    s: SOCKET,
    lp_buffers: *const WSABUF,
    dw_buffer_count: u32,
    lp_number_of_bytes_sent: *mut u32,
    dw_flags: u32,
    lp_to: *const SOCKADDR,
    i_tolen: i32,
    lp_overlapped: *mut OVERLAPPED,
    lp_completion_routine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let dest_kind = unsafe { classify_sockaddr(lp_to, i_tolen) };
    if let Err(err) = ensure_socket_bound_for_dest(s, dest_kind) {
        unsafe { WSASetLastError(err) };
        return SOCKET_ERROR;
    }
    if let Some(hook) = HOOK_WSA_SENDTO.get() {
        unsafe {
            hook.call(
                s,
                lp_buffers,
                dw_buffer_count,
                lp_number_of_bytes_sent,
                dw_flags,
                lp_to,
                i_tolen,
                lp_overlapped,
                lp_completion_routine,
            )
        }
    } else {
        SOCKET_ERROR
    }
}

unsafe extern "system" fn hook_wsa_sendmsg(
    s: SOCKET,
    lp_msg: *mut WSAMSG,
    dw_flags: u32,
    lp_number_of_bytes_sent: *mut u32,
    lp_overlapped: *mut OVERLAPPED,
    lp_completion_routine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    if !lp_msg.is_null() {
        let msg = unsafe { &*lp_msg };
        let dest_kind = unsafe { classify_sockaddr(msg.name, msg.namelen) };
        if let Err(err) = ensure_socket_bound_for_dest(s, dest_kind) {
            unsafe { WSASetLastError(err) };
            return SOCKET_ERROR;
        }
    }
    if let Some(hook) = HOOK_WSA_SENDMSG.get() {
        unsafe {
            hook.call(
                s,
                lp_msg,
                dw_flags,
                lp_number_of_bytes_sent,
                lp_overlapped,
                lp_completion_routine,
            )
        }
    } else {
        SOCKET_ERROR
    }
}

unsafe extern "system" fn hook_ext_wsa_sendmsg(
    s: SOCKET,
    lp_msg: *mut WSAMSG,
    dw_flags: u32,
    lp_number_of_bytes_sent: *mut u32,
    lp_overlapped: *mut OVERLAPPED,
    lp_completion_routine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    if !lp_msg.is_null() {
        let msg = unsafe { &*lp_msg };
        let dest_kind = unsafe { classify_sockaddr(msg.name, msg.namelen) };
        if let Err(err) = ensure_socket_bound_for_dest(s, dest_kind) {
            unsafe { WSASetLastError(err) };
            return SOCKET_ERROR;
        }
    }
    if let Some(hook) = HOOK_EXT_WSA_SENDMSG.get() {
        return unsafe {
            hook.call(
                s,
                lp_msg,
                dw_flags,
                lp_number_of_bytes_sent,
                lp_overlapped,
                lp_completion_routine,
            )
        };
    }
    let real_addr = REAL_EXT_WSA_SENDMSG.load(Ordering::Acquire);
    if real_addr == 0 {
        return SOCKET_ERROR;
    }
    let real_fn: WsaSendMsgFn = unsafe { std::mem::transmute(real_addr) };
    unsafe {
        real_fn(
            s,
            lp_msg,
            dw_flags,
            lp_number_of_bytes_sent,
            lp_overlapped,
            lp_completion_routine,
        )
    }
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

unsafe extern "system" fn hook_wsa_ioctl(
    s: SOCKET,
    dw_io_control_code: u32,
    lpv_in_buffer: *const c_void,
    cb_in_buffer: u32,
    lpv_out_buffer: *mut c_void,
    cb_out_buffer: u32,
    lpcb_bytes_returned: *mut u32,
    lp_overlapped: *mut OVERLAPPED,
    lp_completion_routine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let Some(hook) = HOOK_WSA_IOCTL.get() else {
        return SOCKET_ERROR;
    };
    let res = unsafe {
        hook.call(
            s,
            dw_io_control_code,
            lpv_in_buffer,
            cb_in_buffer,
            lpv_out_buffer,
            cb_out_buffer,
            lpcb_bytes_returned,
            lp_overlapped,
            lp_completion_routine,
        )
    };

    if res == 0
        && dw_io_control_code == SIO_GET_EXTENSION_FUNCTION_POINTER
        && !lpv_in_buffer.is_null()
        && cb_in_buffer as usize >= size_of::<GUID>()
        && !lpv_out_buffer.is_null()
        && cb_out_buffer as usize >= size_of::<usize>()
    {
        let guid = unsafe { &*(lpv_in_buffer as *const GUID) };
        let out_ptr = lpv_out_buffer as *mut usize;
        if guid_eq(guid, &WSAID_CONNECTEX) {
            let real_fn = unsafe { *out_ptr };
            let hook_addr = hook_connect_ex as *const () as usize;
            if real_fn != 0 && real_fn != hook_addr {
                REAL_CONNECT_EX.store(real_fn, Ordering::Release);
                unsafe {
                    *out_ptr = hook_addr;
                }
            }
        } else if guid_eq(guid, &WSAID_WSASENDMSG) {
            let real_fn = unsafe { *out_ptr };
            let hook_addr = hook_ext_wsa_sendmsg as *const () as usize;
            if real_fn != 0 && real_fn != hook_addr {
                REAL_EXT_WSA_SENDMSG.store(real_fn, Ordering::Release);
                unsafe {
                    *out_ptr = hook_addr;
                }
            }
        }
    }

    res
}

unsafe extern "system" fn hook_closesocket(s: SOCKET) -> i32 {
    let removed = socket_table().lock().ok().and_then(|mut t| t.remove(&s));
    if let Some(entry) = removed
        && let Some(seq) = entry.policy_seq
        && let Some(state) = shared_state()
    {
        state.record_socket_closed(seq);
    }

    if let Some(hook) = HOOK_CLOSESOCKET.get() {
        unsafe { hook.call(s) }
    } else {
        SOCKET_ERROR
    }
}

// ============================================================================
// Child Process Inheritance (CreateProcessW / CreateProcessA)
// ============================================================================

unsafe fn run_create_process_with_injection<F>(
    dw_creation_flags: u32,
    lp_process_information: *mut PROCESS_INFORMATION,
    invoke: F,
) -> i32
where
    F: FnOnce(u32) -> i32,
{
    let nested = IN_CREATE_PROCESS.with(|c| {
        let prev = c.get();
        c.set(true);
        prev
    });
    if nested {
        return invoke(dw_creation_flags);
    }

    let was_suspended = (dw_creation_flags & CREATE_SUSPENDED) != 0;
    let res = invoke(dw_creation_flags | CREATE_SUSPENDED);
    IN_CREATE_PROCESS.with(|c| c.set(false));

    if res != 0 && !lp_process_information.is_null() {
        let saved_err = unsafe { GetLastError() };
        let pi = unsafe { &*lp_process_information };
        unsafe { inject_self_into_child(pi.hProcess) };
        if !was_suspended {
            unsafe {
                ResumeThread(pi.hThread);
            }
        }
        unsafe { SetLastError(saved_err) };
    }
    res
}

unsafe extern "system" fn hook_create_process_w(
    lp_application_name: PCWSTR,
    lp_command_line: PWSTR,
    lp_process_attributes: *const SECURITY_ATTRIBUTES,
    lp_thread_attributes: *const SECURITY_ATTRIBUTES,
    b_inherit_handles: i32,
    dw_creation_flags: u32,
    lp_environment: *const c_void,
    lp_current_directory: PCWSTR,
    lp_startup_info: *const STARTUPINFOW,
    lp_process_information: *mut PROCESS_INFORMATION,
) -> i32 {
    let Some(hook) = HOOK_CREATE_PROCESS_W.get() else {
        return 0;
    };
    unsafe {
        run_create_process_with_injection(dw_creation_flags, lp_process_information, |flags| {
            hook.call(
                lp_application_name,
                lp_command_line,
                lp_process_attributes,
                lp_thread_attributes,
                b_inherit_handles,
                flags,
                lp_environment,
                lp_current_directory,
                lp_startup_info,
                lp_process_information,
            )
        })
    }
}

unsafe extern "system" fn hook_create_process_a(
    lp_application_name: PCSTR,
    lp_command_line: PSTR,
    lp_process_attributes: *const SECURITY_ATTRIBUTES,
    lp_thread_attributes: *const SECURITY_ATTRIBUTES,
    b_inherit_handles: i32,
    dw_creation_flags: u32,
    lp_environment: *const c_void,
    lp_current_directory: PCSTR,
    lp_startup_info: *const STARTUPINFOA,
    lp_process_information: *mut PROCESS_INFORMATION,
) -> i32 {
    let Some(hook) = HOOK_CREATE_PROCESS_A.get() else {
        return 0;
    };
    unsafe {
        run_create_process_with_injection(dw_creation_flags, lp_process_information, |flags| {
            hook.call(
                lp_application_name,
                lp_command_line,
                lp_process_attributes,
                lp_thread_attributes,
                b_inherit_handles,
                flags,
                lp_environment,
                lp_current_directory,
                lp_startup_info,
                lp_process_information,
            )
        })
    }
}

unsafe fn find_remote_module_base(pid: u32, module_path: &str) -> Option<usize> {
    let target_name = std::path::Path::new(module_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(module_path)
        .to_ascii_lowercase();

    for _ in 0..8 {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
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
            let mod_name = String::from_utf16_lossy(&entry.szModule[..name_len]).to_ascii_lowercase();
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

unsafe fn inject_self_into_child(h_process: HANDLE) {
    if h_process.is_null() || h_process == INVALID_HANDLE_VALUE {
        return;
    }

    let mut is_wow64: i32 = 0;
    if unsafe { IsWow64Process(h_process, &mut is_wow64) } != 0 {
        #[cfg(target_arch = "x86_64")]
        if is_wow64 != 0 {
            return;
        }
        #[cfg(target_arch = "x86")]
        if is_wow64 == 0 {
            return;
        }
    }

    let self_hinst = DLL_HINST.load(Ordering::Acquire) as HMODULE;
    if self_hinst.is_null() {
        return;
    }

    let mut path_buf = [0u16; 1024];
    let len = unsafe { GetModuleFileNameW(self_hinst, path_buf.as_mut_ptr(), path_buf.len() as u32) };
    if len == 0 || len as usize >= path_buf.len() {
        return;
    }
    let dll_path_str = String::from_utf16_lossy(&path_buf[..len as usize]);
    let dll_wide = &path_buf[..=len as usize]; // includes NUL
    let bytes = dll_wide.len() * size_of::<u16>();

    let remote_mem = unsafe {
        VirtualAllocEx(h_process, null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    };
    if remote_mem.is_null() {
        return;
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
        }
        return;
    }

    let k32 = unsafe { GetModuleHandleW(to_wide_null("kernel32.dll").as_ptr()) };
    let load_lib = if k32.is_null() {
        None
    } else {
        unsafe { GetProcAddress(k32, c"LoadLibraryW".as_ptr().cast()) }
    };
    let Some(load_lib_fn) = load_lib else {
        unsafe {
            VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
        }
        return;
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
    if !load_thread.is_null() {
        unsafe {
            WaitForSingleObject(load_thread, INFINITE);
            CloseHandle(load_thread);
        }
    }
    unsafe {
        VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
    }

    let child_pid = unsafe { GetProcessId(h_process) };
    let remote_base = unsafe { find_remote_module_base(child_pid, &dll_path_str) }
        .unwrap_or(self_hinst as usize);
    let init_rva = (InitHooks as *const () as usize).saturating_sub(self_hinst as usize);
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
    if !init_thread.is_null() {
        unsafe {
            WaitForSingleObject(init_thread, INFINITE);
            let mut _code: u32 = 0;
            GetExitCodeThread(init_thread, &mut _code);
            CloseHandle(init_thread);
        }
    }
}

// ============================================================================
// String Helpers
// ============================================================================

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn ptr_wide_to_string(ptr: PCWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}
