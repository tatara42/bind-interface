use serde::{Deserialize, Serialize};
use std::cell::UnsafeCell;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub const CONFIG_FILE: &str = "app_bindings.json";
pub const USE_DEFAULT: &str = "Use Default";
pub const ENV_SHM_NAME: &str = "INTERFACE_BIND_SHM";
pub const ENV_GROUP_ID: &str = "INTERFACE_BIND_GROUP_ID";
pub const ENV_HOOK_DLL_PATH: &str = "INTERFACE_BIND_HOOK_DLL";

pub const SHARED_MEM_MAGIC: u32 = 0x4942_4E44; // "IBND"
pub const SHARED_MEM_VERSION: u32 = 2;
pub const MAX_POOL_NICS: usize = 8;
pub const POLICY_RING_LEN: usize = 8;
pub const MAX_HISTORY_SLOTS: usize = 16;

/// Stable reference to a network interface persisted in config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceRef {
    /// OS adapter identifier (GUID/LUID string on Windows, interface name on Linux).
    #[serde(default)]
    pub id: String,
    /// Human-friendly adapter name (e.g. "Ethernet").
    #[serde(default)]
    pub name: String,
    /// Last seen IPv4 address string.
    #[serde(default)]
    pub last_ip: String,
    /// Legacy label format ("Ethernet (10.32.234.217)") for matching/display.
    pub label: String,
}

impl InterfaceRef {
    pub fn from_label(label: impl Into<String>) -> Self {
        let label = label.into();
        let (name, last_ip) = parse_legacy_label(&label);
        Self {
            id: String::new(),
            name,
            last_ip,
            label,
        }
    }
}

/// Active network adapter info discovered at runtime.
#[derive(Clone, Debug)]
pub struct NetInterface {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub ipv6: Option<String>,
    pub if_index: u32,
    pub route_metric: Option<u32>,
    pub is_os_default: bool,
    pub label: String,
}

impl NetInterface {
    pub fn to_ref(&self) -> InterfaceRef {
        InterfaceRef {
            id: self.id.clone(),
            name: self.name.clone(),
            last_ip: self.ip.clone(),
            label: self.label.clone(),
        }
    }

    pub fn to_target_nic(&self) -> Option<TargetNic> {
        let v4: Ipv4Addr = self.ip.parse().ok()?;
        let (ipv6, has_ipv6) =
            match self.ipv6.as_deref().and_then(|s| s.parse::<Ipv6Addr>().ok()) {
                Some(v6) => (v6.octets(), 1),
                None => ([0u8; 16], 0),
            };
        Some(TargetNic {
            ipv4: v4.octets(),
            ipv6,
            has_ipv4: 1,
            has_ipv6,
            _pad: [0; 2],
            if_index: self.if_index,
            weight: 1,
        })
    }

    /// Match a persisted InterfaceRef by stable id first, then adapter name, then legacy label.
    pub fn matches_ref(&self, r: &InterfaceRef) -> bool {
        if !r.id.is_empty() && self.id == r.id {
            return true;
        }
        if !r.label.is_empty() && self.label == r.label {
            return true;
        }
        if !r.name.is_empty() && self.name == r.name {
            return true;
        }
        false
    }
}

/// Persisted binding selection for an application.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BindingSpec {
    #[default]
    UseDefault,
    Single {
        interface: InterfaceRef,
    },
    /// Reserved for Phase 3 multi-NIC load-balanced aggregation.
    MultiPool {
        interfaces: Vec<InterfaceRef>,
    },
}

impl BindingSpec {
    pub fn display_label(&self) -> String {
        match self {
            BindingSpec::UseDefault => USE_DEFAULT.to_string(),
            BindingSpec::Single { interface } => interface.label.clone(),
            BindingSpec::MultiPool { interfaces } => {
                if interfaces.is_empty() {
                    "Multi-NIC (empty)".to_string()
                } else {
                    format!("Multi-NIC ({} interfaces)", interfaces.len())
                }
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppEntry {
    pub path: String,
    #[serde(default)]
    pub binding: BindingSpec,
    /// Optional drain timeout override in seconds (0 = follow global preset).
    #[serde(default)]
    pub drain_timeout_secs: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainTimeoutPreset {
    #[default]
    Manual,
    Seconds10,
    Seconds30,
}

impl DrainTimeoutPreset {
    pub fn as_secs(self) -> Option<u64> {
        match self {
            Self::Manual => None,
            Self::Seconds10 => Some(10),
            Self::Seconds30 => Some(30),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Manual => "Manual",
            Self::Seconds10 => "10s auto-cutover",
            Self::Seconds30 => "30s auto-cutover",
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationOptions {
    #[serde(default = "default_true")]
    pub strict_ipv6_guard: bool,
    #[serde(default)]
    pub bypass_lan: bool,
}

impl Default for IsolationOptions {
    fn default() -> Self {
        Self {
            strict_ipv6_guard: true,
            bypass_lan: false,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct SavedConfig {
    #[serde(default)]
    pub default_interface: String,
    #[serde(default)]
    pub default_interface_ref: Option<InterfaceRef>,
    #[serde(default)]
    pub drain_timeout: DrainTimeoutPreset,
    #[serde(default)]
    pub isolation: IsolationOptions,
    #[serde(default = "default_true")]
    pub confirm_close_app: bool,
    #[serde(default)]
    pub apps: Vec<AppEntry>,
}

impl Default for SavedConfig {
    fn default() -> Self {
        Self {
            default_interface: String::new(),
            default_interface_ref: None,
            drain_timeout: DrainTimeoutPreset::default(),
            isolation: IsolationOptions::default(),
            confirm_close_app: true,
            apps: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
struct RawAppEntry {
    path: String,
    #[serde(default)]
    binding: Option<BindingSpec>,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default)]
    drain_timeout_secs: u32,
}

#[derive(Deserialize)]
struct RawSavedConfig {
    #[serde(default)]
    default_interface: String,
    #[serde(default)]
    default_interface_ref: Option<InterfaceRef>,
    #[serde(default)]
    drain_timeout: DrainTimeoutPreset,
    #[serde(default)]
    isolation: IsolationOptions,
    #[serde(default = "default_true")]
    confirm_close_app: bool,
    #[serde(default)]
    apps: Vec<RawAppEntry>,
}

/// Parses `app_bindings.json`, seamlessly migrating legacy `"interface"` string entries.
pub fn parse_saved_config(json: &str) -> Result<SavedConfig, String> {
    let raw: RawSavedConfig = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let apps = raw
        .apps
        .into_iter()
        .map(|entry| {
            let binding = if let Some(b) = entry.binding {
                b
            } else if let Some(legacy) = entry.interface {
                if legacy.is_empty() || legacy == USE_DEFAULT {
                    BindingSpec::UseDefault
                } else {
                    BindingSpec::Single {
                        interface: InterfaceRef::from_label(legacy),
                    }
                }
            } else {
                BindingSpec::UseDefault
            };
            AppEntry {
                path: entry.path,
                binding,
                drain_timeout_secs: entry.drain_timeout_secs,
            }
        })
        .collect();

    Ok(SavedConfig {
        default_interface: raw.default_interface,
        default_interface_ref: raw.default_interface_ref,
        drain_timeout: raw.drain_timeout,
        isolation: raw.isolation,
        confirm_close_app: raw.confirm_close_app,
        apps,
    })
}

fn parse_legacy_label(label: &str) -> (String, String) {
    if let Some(open_idx) = label.rfind(" (")
        && label.ends_with(')')
    {
        let name = label[..open_idx].trim().to_string();
        let ip = label[open_idx + 2..label.len() - 1].trim().to_string();
        return (name, ip);
    }
    (label.to_string(), String::new())
}

// ============================================================================
// Shared Memory ABI for Live Policy Updates & Socket Drain Telemetry
// ============================================================================

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyMode {
    Single = 1,
    MultiPool = 2,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TargetNic {
    /// IPv4 address octets in network byte order ([a, b, c, d]).
    pub ipv4: [u8; 4],
    /// IPv6 address bytes (network byte order).
    pub ipv6: [u8; 16],
    pub has_ipv4: u8,
    pub has_ipv6: u8,
    pub _pad: [u8; 2],
    /// Adapter interface index (host byte order).
    pub if_index: u32,
    pub weight: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicySnapshot {
    pub mode: u32,
    pub pool_len: u32,
    pub pool: [TargetNic; MAX_POOL_NICS],
}

/// Per-generation socket counter slot in shared memory.
#[repr(C)]
pub struct GenSocketSlot {
    pub seq: AtomicU64,
    pub active_sockets: AtomicU32,
    pub ipv4_be: AtomicU32,
    pub if_index: AtomicU32,
    pub _pad: u32,
}

impl GenSocketSlot {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            active_sockets: AtomicU32::new(0),
            ipv4_be: AtomicU32::new(0),
            if_index: AtomicU32::new(0),
            _pad: 0,
        }
    }
}

/// Shared-memory block mapped by both `interface-bind.exe` and `winsock_hook.dll`.
/// Uses a ring of `PolicySnapshot` entries guarded by `policy_seq` for lock-free, tear-free reads.
#[repr(C)]
pub struct SharedPolicyState {
    pub magic: u32,
    pub version: u32,
    /// Incremented whenever the active policy changes. Hooks read with Acquire.
    pub policy_seq: AtomicU64,
    /// Sockets bound with `seq <= cutoff_seq` should be gracefully shut down (`SD_BOTH`).
    pub cutoff_seq: AtomicU64,
    /// Round-robin cursor for MultiPool mode.
    pub rr_cursor: AtomicU64,
    /// Set by GUI when detaching/shutting down.
    pub shutdown_requested: AtomicBool,
    /// Block native IPv6 connections when the target NIC has no IPv6 address.
    pub strict_ipv6_guard: AtomicBool,
    /// Exempt RFC1918 LAN subnets from forced interface binding.
    pub bypass_lan: AtomicBool,
    pub _pad: [u8; 5],
    /// Ring buffer of policy snapshots indexed by `policy_seq % POLICY_RING_LEN`.
    snapshots: UnsafeCell<[PolicySnapshot; POLICY_RING_LEN]>,
    /// Ring buffer of socket counts per `policy_seq` for live draining telemetry.
    pub gen_slots: [GenSocketSlot; MAX_HISTORY_SLOTS],
}

// SAFETY: Concurrent readers read `snapshots` only via `read_snapshot()` which verifies
// `policy_seq` before and after copying, while only the owning controller mutates slots
// strictly ahead of `policy_seq` publication.
unsafe impl Sync for SharedPolicyState {}

impl SharedPolicyState {
    pub fn initialize_with_single(&mut self, nic: TargetNic) {
        self.initialize_with_options(nic, IsolationOptions::default());
    }

    pub fn initialize_with_options(&mut self, nic: TargetNic, isolation: IsolationOptions) {
        self.magic = SHARED_MEM_MAGIC;
        self.version = SHARED_MEM_VERSION;
        self.cutoff_seq.store(0, Ordering::Release);
        self.rr_cursor.store(0, Ordering::Release);
        self.shutdown_requested.store(false, Ordering::Release);
        self.strict_ipv6_guard
            .store(isolation.strict_ipv6_guard, Ordering::Release);
        self.bypass_lan.store(isolation.bypass_lan, Ordering::Release);

        let mut snap = PolicySnapshot {
            mode: PolicyMode::Single as u32,
            pool_len: 1,
            pool: [TargetNic::default(); MAX_POOL_NICS],
        };
        snap.pool[0] = nic;

        let snaps = self.snapshots.get_mut();
        *snaps = [PolicySnapshot::default(); POLICY_RING_LEN];
        snaps[1 % POLICY_RING_LEN] = snap;

        for slot in &self.gen_slots {
            slot.seq.store(0, Ordering::Release);
            slot.active_sockets.store(0, Ordering::Release);
            slot.ipv4_be.store(0, Ordering::Release);
            slot.if_index.store(0, Ordering::Release);
        }
        let slot = &self.gen_slots[1 % MAX_HISTORY_SLOTS];
        slot.ipv4_be
            .store(u32::from_ne_bytes(nic.ipv4), Ordering::Release);
        slot.if_index.store(nic.if_index, Ordering::Release);
        slot.seq.store(1, Ordering::Release);

        self.policy_seq.store(1, Ordering::Release);
    }

    /// Update the active single target interface live without restarting the process.
    /// Must only be called by the single owner (GUI process). Returns the new `policy_seq`.
    pub fn switch_single(&self, nic: TargetNic) -> u64 {
        let prev = self.policy_seq.load(Ordering::Acquire);
        let next = prev + 1;

        let mut snap = PolicySnapshot {
            mode: PolicyMode::Single as u32,
            pool_len: 1,
            pool: [TargetNic::default(); MAX_POOL_NICS],
        };
        snap.pool[0] = nic;

        // SAFETY: Single writer updates the `next` ring slot before publishing `next` via Release.
        unsafe {
            let ptr = self.snapshots.get();
            std::ptr::write_volatile(&mut (*ptr)[(next as usize) % POLICY_RING_LEN], snap);
        }

        let slot = &self.gen_slots[(next as usize) % MAX_HISTORY_SLOTS];
        slot.active_sockets.store(0, Ordering::Release);
        slot.ipv4_be
            .store(u32::from_ne_bytes(nic.ipv4), Ordering::Release);
        slot.if_index.store(nic.if_index, Ordering::Release);
        slot.seq.store(next, Ordering::Release);

        std::sync::atomic::fence(Ordering::Release);
        self.policy_seq.store(next, Ordering::Release);
        next
    }

    pub fn set_isolation_options(&self, isolation: IsolationOptions) {
        self.strict_ipv6_guard
            .store(isolation.strict_ipv6_guard, Ordering::Release);
        self.bypass_lan.store(isolation.bypass_lan, Ordering::Release);
    }

    /// Lock-free, tear-free snapshot read used inside Winsock hooks.
    pub fn read_snapshot(&self) -> (u64, PolicySnapshot) {
        loop {
            let seq1 = self.policy_seq.load(Ordering::Acquire);
            if seq1 == 0 {
                return (0, PolicySnapshot::default());
            }
            // SAFETY: Verify `policy_seq` did not advance by >= POLICY_RING_LEN during copy.
            let snap = unsafe {
                let ptr = self.snapshots.get();
                std::ptr::read_volatile(&(*ptr)[(seq1 as usize) % POLICY_RING_LEN])
            };
            std::sync::atomic::fence(Ordering::Acquire);
            let seq2 = self.policy_seq.load(Ordering::Acquire);
            if seq1 == seq2 {
                return (seq1, snap);
            }
        }
    }

    /// Request graceful shutdown (`SD_BOTH`) of all sockets from generations older than `current_seq`.
    pub fn request_close_older_than_current(&self) -> u64 {
        let current = self.policy_seq.load(Ordering::Acquire);
        if current > 1 {
            let cutoff = current - 1;
            self.cutoff_seq.store(cutoff, Ordering::Release);
            cutoff
        } else {
            0
        }
    }

    /// Read current active sockets on `policy_seq` and total draining sockets on older sequences.
    pub fn read_socket_counts(&self) -> (u32, u32) {
        let current = self.policy_seq.load(Ordering::Acquire);
        let mut active_current = 0u32;
        let mut draining_old = 0u32;

        for slot in &self.gen_slots {
            let seq = slot.seq.load(Ordering::Acquire);
            if seq == 0 {
                continue;
            }
            let count = slot.active_sockets.load(Ordering::Acquire);
            if seq == current {
                active_current = active_current.saturating_add(count);
            } else if seq < current {
                draining_old = draining_old.saturating_add(count);
            }
        }
        (active_current, draining_old)
    }

    pub fn record_socket_bound(&self, seq: u64) {
        let slot = &self.gen_slots[(seq as usize) % MAX_HISTORY_SLOTS];
        if slot.seq.load(Ordering::Acquire) == seq {
            slot.active_sockets.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn record_socket_closed(&self, seq: u64) {
        let slot = &self.gen_slots[(seq as usize) % MAX_HISTORY_SLOTS];
        if slot.seq.load(Ordering::Acquire) == seq {
            let _ = slot.active_sockets.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |curr| curr.checked_sub(1),
            );
        }
    }
}

pub fn shm_name_for_group(group_id: &str) -> String {
    format!("Local\\InterfaceBind_{}", group_id)
}

pub fn shm_name_for_pid(pid: u32) -> String {
    format!("Local\\InterfaceBind_PID_{}", pid)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExeArch {
    X64,
    X86,
    Unknown,
}

impl ExeArch {
    pub fn label(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
            Self::Unknown => "?",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_app_bindings_json_migrates_cleanly() {
        let legacy = r#"{
  "default_interface": "Ethernet (10.32.234.217)",
  "apps": [
    { "path": "C:\\Tools\\curl.exe", "interface": "Ethernet (10.32.234.217)" },
    { "path": "C:\\Tools\\app.exe", "interface": "Use Default" }
  ]
}"#;
        let cfg = parse_saved_config(legacy).expect("legacy json should parse");
        assert_eq!(cfg.default_interface, "Ethernet (10.32.234.217)");
        assert_eq!(cfg.apps.len(), 2);
        match &cfg.apps[0].binding {
            BindingSpec::Single { interface } => {
                assert_eq!(interface.name, "Ethernet");
                assert_eq!(interface.last_ip, "10.32.234.217");
                assert_eq!(interface.label, "Ethernet (10.32.234.217)");
            }
            other => panic!("unexpected binding: {:?}", other),
        }
        assert_eq!(cfg.apps[1].binding, BindingSpec::UseDefault);
    }

    #[test]
    fn shared_policy_socket_counters_track_switch_and_drain() {
        let mut state: SharedPolicyState = unsafe { std::mem::zeroed() };
        let nic1 = TargetNic {
            ipv4: [10, 0, 0, 1],
            has_ipv4: 1,
            if_index: 5,
            weight: 1,
            ..Default::default()
        };
        let nic2 = TargetNic {
            ipv4: [192, 168, 1, 50],
            has_ipv4: 1,
            if_index: 9,
            weight: 1,
            ..Default::default()
        };

        state.initialize_with_single(nic1);
        let (seq1, snap1) = state.read_snapshot();
        assert_eq!(seq1, 1);
        assert_eq!(snap1.pool[0].ipv4, nic1.ipv4);

        state.record_socket_bound(1);
        state.record_socket_bound(1);
        assert_eq!(state.read_socket_counts(), (2, 0));

        let seq2 = state.switch_single(nic2);
        assert_eq!(seq2, 2);
        let (read_seq2, snap2) = state.read_snapshot();
        assert_eq!(read_seq2, 2);
        assert_eq!(snap2.pool[0].ipv4, nic2.ipv4);
        assert_eq!(state.read_socket_counts(), (0, 2));

        state.record_socket_bound(2);
        assert_eq!(state.read_socket_counts(), (1, 2));

        state.record_socket_closed(1);
        state.record_socket_closed(1);
        assert_eq!(state.read_socket_counts(), (1, 0));

        assert!(state.strict_ipv6_guard.load(Ordering::Acquire));
        assert!(!state.bypass_lan.load(Ordering::Acquire));
        state.set_isolation_options(IsolationOptions {
            strict_ipv6_guard: false,
            bypass_lan: true,
        });
        assert!(!state.strict_ipv6_guard.load(Ordering::Acquire));
        assert!(state.bypass_lan.load(Ordering::Acquire));
    }
}
