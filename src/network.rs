use bind_common::{ExeArch, NetInterface};

#[derive(Clone, Debug)]
pub struct InternetProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub arch: ExeArch,
    pub active_connections: u32,
    pub observed_interfaces: Vec<String>,
}

#[cfg(target_os = "windows")]
pub fn get_active_interfaces() -> Vec<NetInterface> {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, GetBestInterface, GetIpForwardTable2, FreeMibTable,
        IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    // Ask Windows which adapter carries default internet traffic (1.1.1.1).
    let mut best_if_index: u32 = 0;
    let best_ip = u32::from_be_bytes([1, 1, 1, 1]);
    let has_best = unsafe { GetBestInterface(best_ip, &mut best_if_index) } == NO_ERROR;

    // Collect IPv4 default route (0.0.0.0/0) effective metrics per interface index.
    let mut route_metrics: HashMap<u32, u32> = HashMap::new();
    let mut fwd_table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut fwd_table) } == NO_ERROR && !fwd_table.is_null() {
        let count = unsafe { (*fwd_table).NumEntries as usize };
        let rows = unsafe { std::slice::from_raw_parts((*fwd_table).Table.as_ptr(), count) };
        for row in rows {
            if row.DestinationPrefix.PrefixLength == 0 {
                let entry = route_metrics.entry(row.InterfaceIndex).or_insert(u32::MAX);
                *entry = (*entry).min(row.Metric);
            }
        }
        unsafe { FreeMibTable(fwd_table.cast()) };
    }

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 32 * 1024;
    let mut buf = vec![0u8; size as usize];

    let mut ret = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
            &mut size,
        )
    };
    if ret == ERROR_BUFFER_OVERFLOW {
        buf.resize(size as usize, 0);
        ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
    }

    if ret != NO_ERROR {
        return fallback_interfaces();
    }

    let mut result = Vec::new();
    let mut cursor = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();

    while !cursor.is_null() {
        let adapter = unsafe { &*cursor };
        if adapter.OperStatus == IfOperStatusUp && adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
            let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let friendly = unsafe { wide_ptr_to_string(adapter.FriendlyName) };
            let adapter_guid = unsafe { c_ptr_to_string(adapter.AdapterName) };

            let mut v4_addr: Option<Ipv4Addr> = None;
            let mut v6_addr: Option<Ipv6Addr> = None;

            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                let u = unsafe { &*unicast };
                let sa = u.Address.lpSockaddr;
                if !sa.is_null() {
                    let family = unsafe { (*sa).sa_family };
                    if family == AF_INET && v4_addr.is_none() {
                        let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                        let ip = Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
                        if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                            v4_addr = Some(ip);
                        }
                    } else if family == AF_INET6 && v6_addr.is_none() {
                        let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
                        let ip6 = Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte });
                        let octets = ip6.octets();
                        let is_link_local = octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80;
                        if !ip6.is_loopback() && !ip6.is_unspecified() && !is_link_local {
                            v6_addr = Some(ip6);
                        }
                    }
                }
                unicast = u.Next;
            }

            if let Some(ip4) = v4_addr {
                let ip_str = ip4.to_string();
                let name = if friendly.is_empty() {
                    adapter_guid.clone()
                } else {
                    friendly
                };
                let label = format!("{} ({})", name, ip_str);
                let is_os_default = has_best && if_index == best_if_index;
                let route_metric = route_metrics
                    .get(&if_index)
                    .copied()
                    .or(Some(adapter.Ipv4Metric));

                result.push(NetInterface {
                    id: adapter_guid,
                    name,
                    ip: ip_str,
                    ipv6: v6_addr.map(|v| v.to_string()),
                    if_index,
                    route_metric,
                    is_os_default,
                    label,
                });
            }
        }
        cursor = adapter.Next;
    }

    if result.is_empty() {
        return fallback_interfaces();
    }

    result.sort_by(|a, b| a.label.cmp(&b.label));
    result.dedup_by(|a, b| a.label == b.label);
    result
}

#[cfg(target_os = "linux")]
pub fn get_active_interfaces() -> Vec<NetInterface> {
    use local_ip_address::list_afinet_netifas;
    use std::collections::HashMap;
    use std::net::IpAddr;

    let Ok(netifs) = list_afinet_netifas() else {
        return Vec::new();
    };

    let route_info = std::fs::read_to_string("/proc/net/route")
        .map(|s| parse_proc_net_route(&s))
        .unwrap_or_default();
    let best_default_iface = route_info
        .iter()
        .min_by_key(|(_, (_, metric))| *metric)
        .map(|(iface, _)| iface.clone());

    let mut v6_map: HashMap<String, String> = HashMap::new();
    for (name, ip) in &netifs {
        if let IpAddr::V6(v6) = ip {
            let octets = v6.octets();
            let is_link_local = octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80;
            if !v6.is_loopback() && !v6.is_unspecified() && !is_link_local {
                v6_map.entry(name.clone()).or_insert_with(|| v6.to_string());
            }
        }
    }

    let mut result: Vec<NetInterface> = netifs
        .into_iter()
        .filter_map(|(name, ip)| match ip {
            IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() => {
                let ip_str = v4.to_string();
                let label = format!("{} ({})", name, ip_str);
                let if_index = std::fs::read_to_string(format!("/sys/class/net/{}/ifindex", name))
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .unwrap_or(0);
                let route_metric = route_info.get(&name).map(|(_, m)| *m);
                let is_os_default = best_default_iface.as_deref() == Some(name.as_str());

                Some(NetInterface {
                    id: name.clone(),
                    ipv6: v6_map.get(&name).cloned(),
                    name,
                    ip: ip_str,
                    if_index,
                    route_metric,
                    is_os_default,
                    label,
                })
            }
            _ => None,
        })
        .collect();

    result.sort_by(|a, b| a.label.cmp(&b.label));
    result.dedup_by(|a, b| a.label == b.label);
    result
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn get_active_interfaces() -> Vec<NetInterface> {
    fallback_interfaces()
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
fn fallback_interfaces() -> Vec<NetInterface> {
    use local_ip_address::list_afinet_netifas;
    use std::net::IpAddr;

    let Ok(netifs) = list_afinet_netifas() else {
        return Vec::new();
    };

    let mut result: Vec<NetInterface> = netifs
        .into_iter()
        .filter_map(|(name, ip)| match ip {
            IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() => {
                let ip_str = v4.to_string();
                let label = format!("{} ({})", name, ip_str);
                Some(NetInterface {
                    id: name.clone(),
                    name,
                    ip: ip_str,
                    ipv6: None,
                    if_index: 0,
                    route_metric: None,
                    is_os_default: false,
                    label,
                })
            }
            _ => None,
        })
        .collect();

    result.sort_by(|a, b| a.label.cmp(&b.label));
    result.dedup_by(|a, b| a.label == b.label);
    result
}

#[cfg(target_os = "windows")]
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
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

#[cfg(target_os = "windows")]
unsafe fn c_ptr_to_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr(ptr.cast()) }
        .to_string_lossy()
        .into_owned()
}

/// Promotes `target` to the lowest IPv4 interface metric (`5`) via an elevated `netsh` UAC prompt
/// so unbound Windows traffic ("other things") uses `target` while pinned apps stay isolated.
#[cfg(target_os = "windows")]
pub fn set_os_default_interface(
    target: &NetInterface,
    all_interfaces: &[NetInterface],
) -> Result<(), String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    if target.if_index == 0 {
        return Err("Adapter does not have a valid Windows interface index.".to_string());
    }

    let mut cmds = vec![format!(
        "netsh interface ipv4 set interface {} metric=5",
        target.if_index
    )];
    for other in all_interfaces {
        if other.if_index != 0 && other.if_index != target.if_index {
            cmds.push(format!(
                "netsh interface ipv4 set interface {} metric=100",
                other.if_index
            ));
        }
    }

    let cmd_line = cmds.join(" & ");
    if crate::platform::is_elevated() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let status = std::process::Command::new("cmd.exe")
            .args(["/C", &cmd_line])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| format!("Failed to run netsh: {}", e))?;
        return if status.success() {
            Ok(())
        } else {
            Err(format!("netsh exited with code {:?}.", status.code()))
        };
    }

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = "cmd.exe\0".encode_utf16().collect();
    let params_str = format!("/C {}", cmd_line);
    let params: Vec<u16> = params_str.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        return Err(format!(
            "Elevated metric update cancelled or failed (err {}).",
            unsafe { GetLastError() }
        ));
    }
    let mut exit_code: u32 = 0;
    if !sei.hProcess.is_null() {
        unsafe {
            WaitForSingleObject(sei.hProcess, INFINITE);
            GetExitCodeProcess(sei.hProcess, &mut exit_code);
            CloseHandle(sei.hProcess);
        }
    }
    let _ = (null::<u16>(), null_mut::<u16>());
    if exit_code != 0 {
        return Err(format!("netsh exited with code {}.", exit_code));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn set_os_default_interface(
    target: &NetInterface,
    _all_interfaces: &[NetInterface],
) -> Result<(), String> {
    use std::process::Command;

    let route_txt = std::fs::read_to_string("/proc/net/route")
        .map_err(|e| format!("Failed to read /proc/net/route: {}", e))?;
    let routes = parse_proc_net_route(&route_txt);
    let Some((gateway, _)) = routes.get(&target.name) else {
        return Err(format!(
            "No default IPv4 gateway found for '{}' in /proc/net/route.",
            target.name
        ));
    };

    let args = [
        "route",
        "replace",
        "default",
        "via",
        gateway.as_str(),
        "dev",
        target.name.as_str(),
        "metric",
        "5",
    ];

    // Try direct `ip` if running as root, otherwise `pkexec ip ...`
    let direct = Command::new("ip").args(args).status();
    if direct.as_ref().is_ok_and(|s| s.success()) {
        return Ok(());
    }

    let pk = Command::new("pkexec").arg("ip").args(args).status();
    match pk {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("pkexec ip route exited with {:?}.", s.code())),
        Err(e) => Err(format!(
            "Root privileges required to update Linux default route (pkexec error: {}).",
            e
        )),
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn set_os_default_interface(
    _target: &NetInterface,
    _all_interfaces: &[NetInterface],
) -> Result<(), String> {
    Err("Setting OS default interface metric from UI is only supported on Windows and Linux.".to_string())
}

#[cfg(target_os = "windows")]
pub fn get_internet_processes(interfaces: &[NetInterface]) -> Vec<InternetProcessInfo> {
    use std::collections::{BTreeSet, HashMap};
    use std::net::Ipv4Addr;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_LISTEN, MIB_TCPTABLE_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    let self_pid = std::process::id();
    let mut stats: HashMap<u32, (u32, BTreeSet<String>)> = HashMap::new();

    // 1. Active non-loopback IPv4 TCP connections
    let mut size: u32 = 0;
    let mut ret = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret == ERROR_INSUFFICIENT_BUFFER && size > 0 {
        let mut buf = vec![0u8; size as usize];
        ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret == NO_ERROR {
            let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()) };
            let rows = unsafe {
                std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
            };
            for row in rows {
                let pid = row.dwOwningPid;
                if pid == 0 || pid == 4 || pid == self_pid {
                    continue;
                }
                if row.dwState == MIB_TCP_STATE_LISTEN as u32 {
                    continue;
                }
                let remote = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                if remote.is_unspecified() || remote.is_loopback() {
                    continue;
                }
                let local_str = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string();
                let entry = stats.entry(pid).or_insert_with(|| (0, BTreeSet::new()));
                entry.0 += 1;
                if let Some(iface) = interfaces.iter().find(|i| i.ip == local_str) {
                    entry.1.insert(iface.label.clone());
                }
            }
        }
    }

    // 2. Non-loopback, interface-bound IPv4 UDP sockets
    let mut udp_size: u32 = 0;
    let mut udp_ret = unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut udp_size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if udp_ret == ERROR_INSUFFICIENT_BUFFER && udp_size > 0 {
        let mut buf = vec![0u8; udp_size as usize];
        udp_ret = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut udp_size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if udp_ret == NO_ERROR {
            let table = unsafe { &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>()) };
            let rows = unsafe {
                std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
            };
            for row in rows {
                let pid = row.dwOwningPid;
                if pid == 0 || pid == 4 || pid == self_pid {
                    continue;
                }
                let local = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                if local.is_unspecified() || local.is_loopback() {
                    continue;
                }
                let local_str = local.to_string();
                if let Some(iface) = interfaces.iter().find(|i| i.ip == local_str) {
                    let entry = stats.entry(pid).or_insert_with(|| (0, BTreeSet::new()));
                    entry.0 += 1;
                    entry.1.insert(iface.label.clone());
                }
            }
        }
    }

    let mut result = Vec::new();
    for (pid, (count, observed)) in stats {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            continue;
        }
        let mut path_buf = [0u16; 1024];
        let mut len = path_buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, path_buf.as_mut_ptr(), &mut len) };
        unsafe { CloseHandle(h) };
        if ok == 0 || len == 0 {
            continue;
        }
        let path = String::from_utf16_lossy(&path_buf[..len as usize]);
        let name = Path::new(&path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&path)
            .to_string();

        let arch = crate::platform::detect_exe_arch(Path::new(&path));
        result.push(InternetProcessInfo {
            pid,
            name,
            path,
            arch,
            active_connections: count,
            observed_interfaces: observed.into_iter().collect(),
        });
    }

    result.sort_by(|a, b| {
        b.active_connections
            .cmp(&a.active_connections)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    result
}

#[cfg(target_os = "linux")]
pub fn get_internet_processes(interfaces: &[NetInterface]) -> Vec<InternetProcessInfo> {
    use std::collections::{BTreeSet, HashMap};
    use std::fs;
    use std::path::Path;

    let mut inode_to_iface: HashMap<u64, Option<String>> = HashMap::new();
    if let Ok(tcp) = fs::read_to_string("/proc/net/tcp") {
        for (inode, local_ip) in parse_proc_net_tcp_active_inodes(&tcp) {
            let iface_label = interfaces
                .iter()
                .find(|i| i.ip == local_ip)
                .map(|i| i.label.clone());
            inode_to_iface.insert(inode, iface_label);
        }
    }
    if let Ok(udp) = fs::read_to_string("/proc/net/udp") {
        for (inode, local_ip) in parse_proc_net_udp_bound_inodes(&udp) {
            if let Some(iface) = interfaces.iter().find(|i| i.ip == local_ip) {
                inode_to_iface.insert(inode, Some(iface.label.clone()));
            }
        }
    }

    if inode_to_iface.is_empty() {
        return Vec::new();
    }

    let self_pid = std::process::id();
    let Ok(proc_dir) = fs::read_dir("/proc") else {
        return Vec::new();
    };

    let mut result = Vec::new();
    for entry in proc_dir.flatten() {
        let Ok(pid_str) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == self_pid {
            continue;
        }

        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };

        let mut count = 0u32;
        let mut observed = BTreeSet::new();
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let target_str = target.to_string_lossy();
            if let Some(rest) = target_str
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                && let Ok(inode) = rest.parse::<u64>()
                && let Some(maybe_iface) = inode_to_iface.get(&inode)
            {
                count += 1;
                if let Some(label) = maybe_iface {
                    observed.insert(label.clone());
                }
            }
        }

        if count == 0 {
            continue;
        }

        let Ok(exe_path_buf) = fs::read_link(entry.path().join("exe")) else {
            continue;
        };
        let path = exe_path_buf.to_string_lossy().into_owned();
        let name = Path::new(&path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&path)
            .to_string();
        let arch = crate::platform::detect_exe_arch(&exe_path_buf);

        result.push(InternetProcessInfo {
            pid,
            name,
            path,
            arch,
            active_connections: count,
            observed_interfaces: observed.into_iter().collect(),
        });
    }

    result.sort_by(|a, b| {
        b.active_connections
            .cmp(&a.active_connections)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    result
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub fn get_internet_processes(_interfaces: &[NetInterface]) -> Vec<InternetProcessInfo> {
    Vec::new()
}

/// Parses `/proc/net/route` returning `iface -> (gateway_ipv4, metric)` for default (`00000000`) routes.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_route(content: &str) -> std::collections::HashMap<String, (String, u32)> {
    let mut map = std::collections::HashMap::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let gw_hex = cols[2];
        let metric = cols[6].parse::<u32>().unwrap_or(0);
        if dest == "00000000"
            && let Some(gw_ip) = parse_proc_hex_ipv4(gw_hex)
            && !gw_ip.is_unspecified()
        {
            let entry = map
                .entry(iface.to_string())
                .or_insert_with(|| (gw_ip.to_string(), metric));
            if metric < entry.1 {
                *entry = (gw_ip.to_string(), metric);
            }
        }
    }
    map
}

/// Parses `/proc/net/tcp` returning `(socket_inode, local_ipv4_string)` for active non-loopback connections.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_tcp_active_inodes(content: &str) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let state = cols[3];
        if state == "0A" {
            // TCP_LISTEN
            continue;
        }
        let Some((local_ip, _)) = cols[1].split_once(':') else {
            continue;
        };
        let Some((remote_ip, _)) = cols[2].split_once(':') else {
            continue;
        };
        let Some(local_v4) = parse_proc_hex_ipv4(local_ip) else {
            continue;
        };
        let Some(remote_v4) = parse_proc_hex_ipv4(remote_ip) else {
            continue;
        };
        if remote_v4.is_unspecified() || remote_v4.is_loopback() {
            continue;
        }
        if let Ok(inode) = cols[9].parse::<u64>()
            && inode != 0
        {
            out.push((inode, local_v4.to_string()));
        }
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_udp_bound_inodes(content: &str) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip, _)) = cols[1].split_once(':') else {
            continue;
        };
        let Some(local_v4) = parse_proc_hex_ipv4(local_ip) else {
            continue;
        };
        if local_v4.is_unspecified() || local_v4.is_loopback() {
            continue;
        }
        if let Ok(inode) = cols[9].parse::<u64>()
            && inode != 0
        {
            out.push((inode, local_v4.to_string()));
        }
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_hex_ipv4(hex_str: &str) -> Option<std::net::Ipv4Addr> {
    let raw = u32::from_str_radix(hex_str, 16).ok()?;
    // /proc/net/* stores IPv4 in host byte order (little-endian on x86/ARM64).
    Some(std::net::Ipv4Addr::from(raw.to_ne_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_proc_net_route_and_tcp_parsers_work() {
        let route_sample = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth1\t00000000\t0102A8C0\t0003\t0\t0\t50\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let routes = parse_proc_net_route(route_sample);
        assert_eq!(routes.get("eth0"), Some(&("192.168.1.1".to_string(), 100)));
        assert_eq!(routes.get("eth1"), Some(&("192.168.2.1".to_string(), 50)));

        let tcp_sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0
   1: 0A01A8C0:C001 22D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0000000000000000 100 0 0 10 0
";
        let active = parse_proc_net_tcp_active_inodes(tcp_sample);
        assert_eq!(active, vec![(22222, "192.168.1.10".to_string())]);

        let udp_sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 33333
   1: 0A01A8C0:D431 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 44444
";
        let udp_active = parse_proc_net_udp_bound_inodes(udp_sample);
        assert_eq!(udp_active, vec![(44444, "192.168.1.10".to_string())]);
    }
}
