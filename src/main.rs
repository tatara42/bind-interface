#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use bind_common::{
    AppEntry, BindingSpec, CONFIG_FILE, DrainTimeoutPreset, ExeArch, IsolationOptions,
    NetInterface, SavedConfig, USE_DEFAULT, parse_saved_config,
};
use eframe::egui;
use interface_bind::network::{
    InternetProcessInfo, get_active_interfaces, get_internet_processes, set_os_default_interface,
};
use interface_bind::platform::{close_pid, is_elevated, restart_as_admin};
use interface_bind::process::{ManagedApp, PollOutcome, short_name};
use std::collections::HashSet;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const PROCESS_SCAN_INTERVAL: Duration = Duration::from_millis(1500);

enum WorkerCmd {
    SetContext(egui::Context),
    RefreshAll {
        manual: bool,
    },
    SetOsDefault {
        target: NetInterface,
        all_interfaces: Vec<NetInterface>,
    },
    AttachPid {
        pid: u32,
        app_path: String,
        target_iface: NetInterface,
        isolation: IsolationOptions,
    },
    SpawnApp {
        app_path: String,
        target_iface: NetInterface,
        seq_id: u64,
        isolation: IsolationOptions,
    },
}

enum WorkerEvent {
    Snapshot {
        interfaces: Vec<NetInterface>,
        processes: Vec<InternetProcessInfo>,
        manual: bool,
    },
    OsDefaultFinished {
        target_label: String,
        result: Result<(), String>,
        interfaces: Vec<NetInterface>,
    },
    Attached {
        pid: u32,
        app_path: String,
        target_label: String,
        result: Result<ManagedApp, String>,
    },
    Spawned {
        app_path: String,
        target_label: String,
        result: Result<ManagedApp, String>,
        processes: Vec<InternetProcessInfo>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Processes,
    SavedApps,
}

struct AppInterfaceBinder {
    _runtime: tokio::runtime::Runtime,
    cmd_tx: mpsc::UnboundedSender<WorkerCmd>,
    event_rx: mpsc::UnboundedReceiver<WorkerEvent>,
    ctx_sent: bool,

    interfaces: Vec<NetInterface>,
    default_interface: String,
    drain_timeout: DrainTimeoutPreset,
    isolation: IsolationOptions,
    confirm_close_app: bool,
    pending_close_confirm: Option<(u32, String)>,
    saved_prefs: Vec<AppEntry>,
    internet_processes: Vec<InternetProcessInfo>,
    active_tab: ActiveTab,
    filter_text: String,
    running: Vec<ManagedApp>,
    attaching_pids: HashSet<u32>,
    switching_os_default: bool,
    is_admin: bool,
    next_launch_id: u64,
    status: String,
}

fn os_default_label(interfaces: &[NetInterface]) -> String {
    interfaces
        .iter()
        .find(|i| i.is_os_default)
        .or_else(|| interfaces.first())
        .map(|i| i.label.clone())
        .unwrap_or_default()
}

fn spawn_tokio_worker() -> (
    tokio::runtime::Runtime,
    mpsc::UnboundedSender<WorkerCmd>,
    mpsc::UnboundedReceiver<WorkerEvent>,
) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .expect("Failed to build Tokio runtime");

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<WorkerCmd>();
    let (event_tx, event_rx) = mpsc::unbounded_channel::<WorkerEvent>();
    let ui_ctx: Arc<Mutex<Option<egui::Context>>> = Arc::new(Mutex::new(None));

    let notify_ui = |ctx_lock: &Arc<Mutex<Option<egui::Context>>>| {
        if let Ok(guard) = ctx_lock.lock()
            && let Some(c) = guard.as_ref()
        {
            c.request_repaint();
        }
    };

    // Periodic background scanner task (never blocks UI thread)
    let scan_etx = event_tx.clone();
    let scan_ctx = Arc::clone(&ui_ctx);
    runtime.spawn(async move {
        let mut scan_tick = tokio::time::interval(PROCESS_SCAN_INTERVAL);
        scan_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            scan_tick.tick().await;
            if let Ok((interfaces, processes)) = tokio::task::spawn_blocking(|| {
                let ifaces = get_active_interfaces();
                let procs = get_internet_processes(&ifaces);
                (ifaces, procs)
            })
            .await
            {
                if scan_etx
                    .send(WorkerEvent::Snapshot {
                        interfaces,
                        processes,
                        manual: false,
                    })
                    .is_err()
                {
                    break;
                }
                if let Ok(guard) = scan_ctx.lock()
                    && let Some(c) = guard.as_ref()
                {
                    c.request_repaint();
                }
            }
        }
    });

    // Command dispatcher task
    runtime.spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                WorkerCmd::SetContext(ctx) => {
                    if let Ok(mut guard) = ui_ctx.lock() {
                        *guard = Some(ctx);
                    }
                }
                WorkerCmd::RefreshAll { manual } => {
                    let etx = event_tx.clone();
                    let ctx_clone = Arc::clone(&ui_ctx);
                    tokio::spawn(async move {
                        if let Ok((interfaces, processes)) = tokio::task::spawn_blocking(|| {
                            let ifaces = get_active_interfaces();
                            let procs = get_internet_processes(&ifaces);
                            (ifaces, procs)
                        })
                        .await
                        {
                            let _ = etx.send(WorkerEvent::Snapshot {
                                interfaces,
                                processes,
                                manual,
                            });
                            if let Ok(guard) = ctx_clone.lock()
                                && let Some(c) = guard.as_ref()
                            {
                                c.request_repaint();
                            }
                        }
                    });
                }
                WorkerCmd::SetOsDefault {
                    target,
                    all_interfaces,
                } => {
                    let etx = event_tx.clone();
                    let ctx_clone = Arc::clone(&ui_ctx);
                    tokio::spawn(async move {
                        let target_label = target.label.clone();
                        let target_idx = target.if_index;
                        let res = tokio::task::spawn_blocking(move || {
                            set_os_default_interface(&target, &all_interfaces)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("Task panicked: {}", e)));

                        let mut final_ifaces = Vec::new();
                        if res.is_ok() {
                            for _ in 0..8 {
                                if let Ok(ifaces) =
                                    tokio::task::spawn_blocking(get_active_interfaces).await
                                {
                                    let settled = ifaces
                                        .iter()
                                        .any(|i| i.if_index == target_idx && i.is_os_default);
                                    final_ifaces = ifaces;
                                    if settled {
                                        break;
                                    }
                                }
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        } else if let Ok(ifaces) =
                            tokio::task::spawn_blocking(get_active_interfaces).await
                        {
                            final_ifaces = ifaces;
                        }

                        let _ = etx.send(WorkerEvent::OsDefaultFinished {
                            target_label,
                            result: res,
                            interfaces: final_ifaces,
                        });
                        if let Ok(guard) = ctx_clone.lock()
                            && let Some(c) = guard.as_ref()
                        {
                            c.request_repaint();
                        }
                    });
                }
                WorkerCmd::AttachPid {
                    pid,
                    app_path,
                    target_iface,
                    isolation,
                } => {
                    let etx = event_tx.clone();
                    let ctx_clone = Arc::clone(&ui_ctx);
                    tokio::spawn(async move {
                        let target_label = target_iface.label.clone();
                        let path_clone = app_path.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            ManagedApp::attach(pid, &path_clone, &target_iface, isolation)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("Task panicked: {}", e)));

                        let _ = etx.send(WorkerEvent::Attached {
                            pid,
                            app_path,
                            target_label,
                            result: res,
                        });
                        if let Ok(guard) = ctx_clone.lock()
                            && let Some(c) = guard.as_ref()
                        {
                            c.request_repaint();
                        }
                    });
                }
                WorkerCmd::SpawnApp {
                    app_path,
                    target_iface,
                    seq_id,
                    isolation,
                } => {
                    let etx = event_tx.clone();
                    let ctx_clone = Arc::clone(&ui_ctx);
                    tokio::spawn(async move {
                        let target_label = target_iface.label.clone();
                        let path_clone = app_path.clone();
                        let (res, processes) = tokio::task::spawn_blocking(move || {
                            let spawned =
                                ManagedApp::spawn(&path_clone, &target_iface, seq_id, isolation);
                            let ifaces = get_active_interfaces();
                            let procs = get_internet_processes(&ifaces);
                            (spawned, procs)
                        })
                        .await
                        .unwrap_or_else(|e| (Err(format!("Task panicked: {}", e)), Vec::new()));

                        let _ = etx.send(WorkerEvent::Spawned {
                            app_path,
                            target_label,
                            result: res,
                            processes,
                        });
                        if let Ok(guard) = ctx_clone.lock()
                            && let Some(c) = guard.as_ref()
                        {
                            c.request_repaint();
                        }
                    });
                }
            }
        }
        let _ = notify_ui;
    });

    (runtime, cmd_tx, event_rx)
}

impl Default for AppInterfaceBinder {
    fn default() -> Self {
        let (runtime, cmd_tx, event_rx) = spawn_tokio_worker();
        let interfaces = get_active_interfaces();
        let default_interface = os_default_label(&interfaces);

        let mut app = Self {
            _runtime: runtime,
            cmd_tx,
            event_rx,
            ctx_sent: false,
            interfaces,
            default_interface,
            drain_timeout: DrainTimeoutPreset::Manual,
            isolation: IsolationOptions::default(),
            confirm_close_app: true,
            pending_close_confirm: None,
            saved_prefs: Vec::new(),
            internet_processes: Vec::new(),
            active_tab: ActiveTab::Processes,
            filter_text: String::new(),
            running: Vec::new(),
            attaching_pids: HashSet::new(),
            switching_os_default: false,
            is_admin: is_elevated(),
            next_launch_id: 1,
            status: "Scanning active internet processes...".to_string(),
        };
        app.load_config();
        let _ = app.cmd_tx.send(WorkerCmd::RefreshAll { manual: false });
        app
    }
}

impl AppInterfaceBinder {
    fn drain_worker_events(&mut self) {
        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                WorkerEvent::Snapshot {
                    interfaces,
                    processes,
                    manual,
                } => {
                    self.interfaces = interfaces;
                    if (self.default_interface.is_empty()
                        || !self
                            .interfaces
                            .iter()
                            .any(|i| i.label == self.default_interface))
                        && !self.switching_os_default
                    {
                        let live_default = os_default_label(&self.interfaces);
                        if !live_default.is_empty() {
                            self.default_interface = live_default;
                        }
                    }
                    self.internet_processes = processes;
                    if manual {
                        self.status = format!(
                            "{} interface(s), {} active internet process(es).",
                            self.interfaces.len(),
                            self.internet_processes.len()
                        );
                    }
                }
                WorkerEvent::OsDefaultFinished {
                    target_label,
                    result,
                    interfaces,
                } => {
                    self.switching_os_default = false;
                    if !interfaces.is_empty() {
                        self.interfaces = interfaces;
                    }
                    match result {
                        Ok(()) => {
                            self.default_interface = target_label;
                            self.save_config();
                            self.switch_default_bound_instances();
                            self.status = format!(
                                "Default interface set to {} (OS Default).",
                                self.default_interface
                            );
                        }
                        Err(err) => {
                            self.status = format!(
                                "App default set to {} (Windows OS route unchanged: {}).",
                                self.default_interface, err
                            );
                        }
                    }
                }
                WorkerEvent::Attached {
                    pid,
                    app_path,
                    target_label,
                    result,
                } => {
                    self.attaching_pids.remove(&pid);
                    let app_name = short_name(&app_path);
                    match result {
                        Ok(managed) => {
                            self.running.retain(|r| r.pid() != pid);
                            self.running.push(managed);
                            self.status = format!(
                                "Attached to {} (PID {}) -> {} (new connections will use this adapter)",
                                app_name, pid, target_label
                            );
                        }
                        Err(err) => {
                            self.status =
                                format!("Attach failed for {} (PID {}): {}", app_name, pid, err);
                        }
                    }
                }
                WorkerEvent::Spawned {
                    app_path,
                    target_label,
                    result,
                    processes,
                } => {
                    if !processes.is_empty() {
                        self.internet_processes = processes;
                    }
                    let app_name = short_name(&app_path);
                    match result {
                        Ok(new_app) => {
                            self.status = format!(
                                "Gracefully relaunched {} (PID {}) on {}",
                                app_name,
                                new_app.pid(),
                                target_label
                            );
                            self.running.push(new_app);
                        }
                        Err(err) => {
                            self.status =
                                format!("Graceful relaunch of {} failed: {}", app_name, err);
                        }
                    }
                }
            }
        }
    }

    fn apply_default_interface(&mut self, selected_label: &str) {
        let Some(target_iface) = self
            .interfaces
            .iter()
            .find(|i| i.label == selected_label)
            .cloned()
        else {
            return;
        };

        self.default_interface = target_iface.label.clone();
        self.save_config();
        self.switch_default_bound_instances();

        if cfg!(target_os = "windows") && !target_iface.is_os_default {
            self.switching_os_default = true;
            self.status = format!(
                "Default interface set to {} (updating Windows OS route...)",
                target_iface.label
            );
            let _ = self.cmd_tx.send(WorkerCmd::SetOsDefault {
                target: target_iface,
                all_interfaces: self.interfaces.clone(),
            });
        } else {
            self.status = format!("Default interface set to {}.", self.default_interface);
        }
    }

    fn binding_for_path(&self, app_path: &str) -> BindingSpec {
        self.saved_prefs
            .iter()
            .find(|a| a.path.eq_ignore_ascii_case(app_path))
            .map(|a| a.binding.clone())
            .unwrap_or(BindingSpec::UseDefault)
    }

    fn set_binding_for_path(&mut self, app_path: &str, binding: BindingSpec) {
        if let Some(entry) = self
            .saved_prefs
            .iter_mut()
            .find(|a| a.path.eq_ignore_ascii_case(app_path))
        {
            entry.binding = binding;
        } else {
            self.saved_prefs.push(AppEntry {
                path: app_path.to_string(),
                binding,
                drain_timeout_secs: 0,
            });
        }
        self.save_config();
    }

    fn select_app(&mut self) {
        let mut dialog = rfd::FileDialog::new().set_title("Select Application");
        if cfg!(target_os = "windows") {
            dialog = dialog.add_filter("Executables", &["exe"]);
        }

        if let Some(path) = dialog.pick_file() {
            let path_str = path.to_string_lossy().to_string();
            if self
                .saved_prefs
                .iter()
                .any(|a| a.path.eq_ignore_ascii_case(&path_str))
            {
                self.status = "App is already in the list.".to_string();
                return;
            }
            self.saved_prefs.push(AppEntry {
                path: path_str,
                binding: BindingSpec::UseDefault,
                drain_timeout_secs: 0,
            });
            self.save_config();
            self.status = "Added app.".to_string();
        }
    }

    fn launch_saved_app(&mut self, app_path: &str, binding: &BindingSpec) {
        let target_iface = match self.resolve_interface_for_binding(binding) {
            Ok(i) => i.clone(),
            Err(err) => {
                self.status = format!("Error: {}", err);
                return;
            }
        };
        self.next_launch_id += 1;
        self.status = format!(
            "Launching {} on {}...",
            short_name(app_path),
            target_iface.label
        );
        let _ = self.cmd_tx.send(WorkerCmd::SpawnApp {
            app_path: app_path.to_string(),
            target_iface,
            seq_id: self.next_launch_id,
            isolation: self.isolation,
        });
    }

    fn resolve_interface_for_binding(&self, binding: &BindingSpec) -> Result<&NetInterface, String> {
        match binding {
            BindingSpec::UseDefault => self
                .interfaces
                .iter()
                .find(|i| i.label == self.default_interface)
                .ok_or_else(|| {
                    format!(
                        "Default interface '{}' is not connected.",
                        self.default_interface
                    )
                }),
            BindingSpec::Single { interface } => self
                .interfaces
                .iter()
                .find(|i| i.matches_ref(interface))
                .ok_or_else(|| {
                    format!("Interface '{}' is not currently connected.", interface.label)
                }),
            BindingSpec::MultiPool { interfaces } => {
                let first = interfaces
                    .first()
                    .ok_or_else(|| "Multi-NIC pool has no interfaces selected.".to_string())?;
                self.interfaces
                    .iter()
                    .find(|i| i.matches_ref(first))
                    .ok_or_else(|| format!("Interface '{}' is not currently connected.", first.label))
            }
        }
    }

    fn bind_or_switch_running_pid(&mut self, pid: u32, app_path: &str, binding: &BindingSpec) {
        let target_iface = match self.resolve_interface_for_binding(binding) {
            Ok(i) => i.clone(),
            Err(err) => {
                self.status = format!("Switch skipped: {}", err);
                return;
            }
        };
        let app_name = short_name(app_path).to_string();

        if let Some(inst) = self.running.iter_mut().find(|r| r.pid() == pid) {
            match inst.switch_live(&target_iface) {
                Ok(_) => {
                    if inst.draining_sockets > 0 {
                        self.status = format!(
                            "Switching {} (PID {}) -> {} (draining {} old socket(s))",
                            app_name, pid, target_iface.label, inst.draining_sockets
                        );
                    } else {
                        self.status = format!(
                            "Switched {} (PID {}) -> {}",
                            app_name, pid, target_iface.label
                        );
                    }
                }
                Err(err) => {
                    self.status = format!("Live switch failed for {}: {}", app_name, err);
                }
            }
            return;
        }

        if self.attaching_pids.contains(&pid) {
            return;
        }
        self.attaching_pids.insert(pid);
        self.status = format!(
            "Attaching to {} (PID {}) -> {}...",
            app_name, pid, target_iface.label
        );
        let _ = self.cmd_tx.send(WorkerCmd::AttachPid {
            pid,
            app_path: app_path.to_string(),
            target_iface,
            isolation: self.isolation,
        });
    }

    fn start_relaunch_for_pid(&mut self, pid: u32, app_path: &str) {
        let binding = self.binding_for_path(app_path);
        let target_iface = match self.resolve_interface_for_binding(&binding) {
            Ok(i) => i.clone(),
            Err(err) => {
                self.status = format!("Cannot relaunch: {}", err);
                return;
            }
        };

        if !self.running.iter().any(|r| r.pid() == pid) {
            // Attach without blocking? For relaunch we only need the process handle + WM_CLOSE.
            // Dispatching attach first isn't needed if already hooked, and if not hooked yet we can attach synchronously or reuse attach.
            match ManagedApp::attach(pid, app_path, &target_iface, self.isolation) {
                Ok(managed) => self.running.push(managed),
                Err(err) => {
                    self.status = format!("Cannot control PID {}: {}", pid, err);
                    return;
                }
            }
        }

        if let Some(inst) = self.running.iter_mut().find(|r| r.pid() == pid) {
            let sent = inst.start_graceful_relaunch(target_iface.clone());
            self.status = if sent {
                format!("Closing PID {} to relaunch on {}...", pid, target_iface.label)
            } else {
                format!(
                    "PID {} has no window for graceful close; use Force Relaunch.",
                    pid
                )
            };
        }
    }

    fn switch_default_bound_instances(&mut self) {
        let Some(target_iface) = self
            .interfaces
            .iter()
            .find(|i| i.label == self.default_interface)
            .cloned()
        else {
            return;
        };

        let default_paths: Vec<String> = self
            .running
            .iter()
            .filter(|inst| matches!(self.binding_for_path(&inst.app_path), BindingSpec::UseDefault))
            .map(|inst| inst.app_path.clone())
            .collect();

        let mut switched_count = 0usize;
        for path in default_paths {
            for inst in &mut self.running {
                if inst.app_path == path && inst.switch_live(&target_iface).is_ok() {
                    switched_count += 1;
                }
            }
        }
        if switched_count > 0 {
            self.status = format!(
                "Switched {} default-bound process(es) -> {}.",
                switched_count, target_iface.label
            );
        }
    }

    fn poll_running_apps(&mut self) {
        let mut i = 0;
        while i < self.running.len() {
            let outcome = self.running[i].poll(self.drain_timeout);
            match outcome {
                PollOutcome::StillRunning => {
                    i += 1;
                }
                PollOutcome::Exited { status_msg } => {
                    self.running.remove(i);
                    self.status = status_msg;
                }
                PollOutcome::ReadyToRelaunch {
                    app_path,
                    target_iface,
                    isolation,
                } => {
                    self.running.remove(i);
                    self.next_launch_id += 1;
                    self.status = format!(
                        "Relaunching {} on {}...",
                        short_name(&app_path),
                        target_iface.label
                    );
                    let _ = self.cmd_tx.send(WorkerCmd::SpawnApp {
                        app_path,
                        target_iface,
                        seq_id: self.next_launch_id,
                        isolation,
                    });
                }
            }
        }
    }

    fn save_config(&self) {
        let default_ref = self
            .interfaces
            .iter()
            .find(|i| i.label == self.default_interface)
            .map(NetInterface::to_ref);

        let cfg = SavedConfig {
            default_interface: self.default_interface.clone(),
            default_interface_ref: default_ref,
            drain_timeout: self.drain_timeout,
            isolation: self.isolation,
            confirm_close_app: self.confirm_close_app,
            apps: self.saved_prefs.clone(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&cfg) {
            let tmp_path = format!("{}.tmp", CONFIG_FILE);
            if fs::write(&tmp_path, &json).is_ok() {
                if fs::rename(&tmp_path, CONFIG_FILE).is_err() {
                    let _ = fs::write(CONFIG_FILE, json);
                    let _ = fs::remove_file(&tmp_path);
                }
            }
        }
    }

    fn load_config(&mut self) {
        let Ok(content) = fs::read_to_string(CONFIG_FILE) else {
            return;
        };
        if let Ok(cfg) = parse_saved_config(&content) {
            let live_os_default = os_default_label(&self.interfaces);
            if !live_os_default.is_empty() && self.interfaces.iter().any(|i| i.is_os_default) {
                self.default_interface = live_os_default;
            } else if let Some(def_ref) = &cfg.default_interface_ref
                && let Some(found) = self.interfaces.iter().find(|i| i.matches_ref(def_ref))
            {
                self.default_interface = found.label.clone();
            } else if self
                .interfaces
                .iter()
                .any(|i| i.label == cfg.default_interface)
            {
                self.default_interface = cfg.default_interface;
            }
            self.drain_timeout = cfg.drain_timeout;
            self.isolation = cfg.isolation;
            self.confirm_close_app = cfg.confirm_close_app;
            self.saved_prefs = cfg.apps;
        }
    }

    fn adapter_summary_tooltip(&self) -> String {
        if self.interfaces.is_empty() {
            return "No active IPv4 adapters detected.".to_string();
        }
        self.interfaces
            .iter()
            .map(|i| {
                let tag = if i.is_os_default { " [OS Default]" } else { "" };
                let metric = i
                    .route_metric
                    .map(|m| format!(" (metric {})", m))
                    .unwrap_or_default();
                format!("{}{}{}", i.label, metric, tag)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn binding_combo_ui(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash,
    current: &BindingSpec,
    interfaces: &[NetInterface],
) -> Option<BindingSpec> {
    let selected_label = match current {
        BindingSpec::UseDefault => "Use Default (OS)".to_string(),
        _ => current.display_label(),
    };
    let mut selected_key = match current {
        BindingSpec::UseDefault => USE_DEFAULT.to_string(),
        BindingSpec::Single { interface } => interfaces
            .iter()
            .find(|i| i.matches_ref(interface))
            .map(|i| i.label.clone())
            .unwrap_or_else(|| interface.label.clone()),
        BindingSpec::MultiPool { .. } => selected_label.clone(),
    };
    let prev_key = selected_key.clone();

    egui::ComboBox::from_id_salt(id_salt)
        .width(210.0)
        .selected_text(&selected_label)
        .show_ui(ui, |ui| {
            ui.selectable_value(
                &mut selected_key,
                USE_DEFAULT.to_string(),
                "Use Default (OS)",
            );
            for iface in interfaces {
                ui.selectable_value(&mut selected_key, iface.label.clone(), &iface.label);
            }
        });

    if selected_key != prev_key {
        let next = if selected_key == USE_DEFAULT {
            BindingSpec::UseDefault
        } else if let Some(iface) = interfaces.iter().find(|i| i.label == selected_key) {
            BindingSpec::Single {
                interface: iface.to_ref(),
            }
        } else {
            BindingSpec::UseDefault
        };
        Some(next)
    } else {
        None
    }
}

impl AppInterfaceBinder {
    fn perform_close_app(&mut self, pid: u32, name: &str, force: bool) {
        let res = if force {
            close_pid(pid, true)
        } else {
            match close_pid(pid, false) {
                Ok(true) => Ok(true),
                Ok(false) => close_pid(pid, true),
                Err(err) => Err(err),
            }
        };
        match res {
            Ok(_) => {
                self.status = if force {
                    format!("Force closed {} (PID {}).", name, pid)
                } else {
                    format!("Closed {} (PID {}).", name, pid)
                };
                let _ = self.cmd_tx.send(WorkerCmd::RefreshAll { manual: false });
            }
            Err(err) => {
                self.status = format!("Close failed for {} (PID {}): {}", name, pid, err);
            }
        }
    }
}

impl eframe::App for AppInterfaceBinder {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.running.clear();
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.ctx_sent {
            self.ctx_sent = true;
            ctx.set_visuals(egui::Visuals::dark());
            let _ = self.cmd_tx.send(WorkerCmd::SetContext(ctx.clone()));
        }

        self.drain_worker_events();
        self.poll_running_apps();

        if !self.running.is_empty() || !self.attaching_pids.is_empty() || self.switching_os_default {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                let lower = self.status.to_ascii_lowercase();
                let dot_color = if lower.contains("failed") || lower.contains("error") {
                    egui::Color32::from_rgb(220, 80, 80)
                } else if lower.contains("switching")
                    || lower.contains("attaching")
                    || lower.contains("updating")
                    || lower.contains("closing")
                {
                    egui::Color32::LIGHT_BLUE
                } else {
                    egui::Color32::from_rgb(90, 200, 120)
                };
                ui.small(egui::RichText::new("●").color(dot_color));
                ui.small(egui::RichText::new(&self.status).weak());
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);

            // --- Row 1: Unified Default Interface (OS Default) + Refresh + Add App + Admin + Settings ---
            let mut pending_default: Option<String> = None;
            ui.horizontal(|ui| {
                ui.strong("Default Interface");
                let mut selected_default = self.default_interface.clone();
                ui.add_enabled_ui(!self.switching_os_default, |ui| {
                    egui::ComboBox::from_id_salt("default_iface_combo")
                        .width(210.0)
                        .selected_text(&self.default_interface)
                        .show_ui(ui, |ui| {
                            for iface in &self.interfaces {
                                let display = if iface.is_os_default {
                                    format!("{} [OS]", iface.label)
                                } else {
                                    iface.label.clone()
                                };
                                if ui
                                    .selectable_value(
                                        &mut selected_default,
                                        iface.label.clone(),
                                        display,
                                    )
                                    .changed()
                                {
                                    pending_default = Some(selected_default.clone());
                                }
                            }
                        });
                });

                if ui
                    .button("Refresh")
                    .on_hover_text(self.adapter_summary_tooltip())
                    .clicked()
                {
                    let _ = self.cmd_tx.send(WorkerCmd::RefreshAll { manual: true });
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.menu_button("Settings", |ui| {
                        ui.label(egui::RichText::new("Drain Cutover").strong());
                        let mut settings_changed = false;
                        for preset in [
                            DrainTimeoutPreset::Manual,
                            DrainTimeoutPreset::Seconds10,
                            DrainTimeoutPreset::Seconds30,
                        ] {
                            if ui
                                .selectable_value(&mut self.drain_timeout, preset, preset.label())
                                .changed()
                            {
                                settings_changed = true;
                            }
                        }

                        ui.separator();
                        ui.label(egui::RichText::new("Isolation").strong());
                        let mut iso_changed = false;
                        if ui
                            .checkbox(
                                &mut self.isolation.strict_ipv6_guard,
                                "Strict IPv6 Guard",
                            )
                            .on_hover_text(
                                "Block native IPv6 when the pinned adapter has no IPv6 address.",
                            )
                            .changed()
                        {
                            iso_changed = true;
                        }
                        if ui
                            .checkbox(&mut self.isolation.bypass_lan, "Bypass LAN Subnets")
                            .on_hover_text("Exempt private RFC1918 LAN traffic from binding.")
                            .changed()
                        {
                            iso_changed = true;
                        }
                        if iso_changed {
                            settings_changed = true;
                            for inst in &mut self.running {
                                inst.set_isolation_options(self.isolation);
                            }
                        }

                        ui.separator();
                        ui.label(egui::RichText::new("Apps").strong());
                        if ui
                            .checkbox(
                                &mut self.confirm_close_app,
                                "Confirm before closing app (X)",
                            )
                            .changed()
                        {
                            settings_changed = true;
                        }

                        if settings_changed {
                            self.save_config();
                        }
                    });

                    if self.is_admin {
                        ui.small(
                            egui::RichText::new("[Admin]")
                                .color(egui::Color32::from_rgb(90, 200, 120))
                                .strong(),
                        )
                        .on_hover_text(
                            "Running with Administrator privileges (can attach to elevated apps).",
                        );
                    } else if cfg!(target_os = "windows")
                        && ui
                            .button("Run as Admin")
                            .on_hover_text(
                                "Restart Interface Binder as Administrator to attach to elevated apps.",
                            )
                            .clicked()
                    {
                        match restart_as_admin() {
                            Ok(()) => {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                            Err(err) => {
                                self.status = format!("Elevation failed: {}", err);
                            }
                        }
                    }

                    if ui.button("+ Add App").clicked() {
                        self.select_app();
                        self.active_tab = ActiveTab::SavedApps;
                    }
                });
            });

            if let Some(new_default) = pending_default {
                self.apply_default_interface(&new_default);
            }

            // --- Row 2: Tabs + Filter ---
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.active_tab,
                    ActiveTab::Processes,
                    format!("Internet Processes ({})", self.internet_processes.len()),
                );
                ui.selectable_value(
                    &mut self.active_tab,
                    ActiveTab::SavedApps,
                    format!("Saved Apps ({})", self.saved_prefs.len()),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.filter_text.is_empty() && ui.small_button("X").clicked() {
                        self.filter_text.clear();
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.filter_text)
                            .desired_width(160.0)
                            .hint_text("Filter..."),
                    );
                });
            });

            ui.separator();

            let mut rows: Vec<InternetProcessInfo> = self.internet_processes.clone();
            let seen_pids: HashSet<u32> = rows.iter().map(|r| r.pid).collect();
            for inst in &self.running {
                if !seen_pids.contains(&inst.pid()) {
                    rows.push(InternetProcessInfo {
                        pid: inst.pid(),
                        name: short_name(&inst.app_path).to_string(),
                        path: inst.app_path.clone(),
                        arch: ExeArch::Unknown,
                        active_connections: inst.active_sockets,
                        observed_interfaces: vec![inst.active_iface_label.clone()],
                    });
                }
            }

            let filter_lower = self.filter_text.trim().to_ascii_lowercase();
            rows.retain(|r| {
                filter_lower.is_empty()
                    || r.name.to_ascii_lowercase().contains(&filter_lower)
                    || r.pid.to_string().contains(&filter_lower)
            });

            let mut saved_launch: Option<(String, BindingSpec)> = None;
            let mut saved_remove: Option<usize> = None;
            let mut saved_switched: Option<(String, BindingSpec)> = None;
            let mut saved_changed = false;

            let mut switch_req: Option<(u32, String, BindingSpec)> = None;
            let mut close_req: Option<(u32, String)> = None;
            let mut close_old_pid: Option<u32> = None;
            let mut relaunch_req: Option<(u32, String)> = None;
            let mut force_kill_pid: Option<u32> = None;
            let mut cancel_relaunch_pid: Option<u32> = None;

            egui::ScrollArea::vertical().show(ui, |ui| {
                if self.active_tab == ActiveTab::SavedApps {
                    if self.saved_prefs.is_empty() {
                        ui.add_space(28.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new(
                                    "No saved apps yet. Click '+ Add App' to add an application.",
                                )
                                .weak(),
                            );
                        });
                    } else {
                        for (idx, app) in self.saved_prefs.iter_mut().enumerate() {
                            let name = short_name(&app.path).to_string();
                            if !filter_lower.is_empty()
                                && !name.to_ascii_lowercase().contains(&filter_lower)
                            {
                                continue;
                            }
                            ui.push_id(("saved", idx), |ui| {
                                egui::Frame::group(ui.style()).show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let label_resp = ui.strong(&name);
                                        if label_resp.hovered() {
                                            label_resp.on_hover_text(&app.path);
                                        }

                                        let mut updated_binding: Option<BindingSpec> = None;
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.button("X").clicked() {
                                                    saved_remove = Some(idx);
                                                }
                                                if ui.button("Launch").clicked() {
                                                    saved_launch = Some((
                                                        app.path.clone(),
                                                        app.binding.clone(),
                                                    ));
                                                }
                                                updated_binding = binding_combo_ui(
                                                    ui,
                                                    ("saved_iface", idx),
                                                    &app.binding,
                                                    &self.interfaces,
                                                );
                                            },
                                        );

                                        if let Some(next_b) = updated_binding {
                                            app.binding = next_b.clone();
                                            saved_changed = true;
                                            saved_switched = Some((app.path.clone(), next_b));
                                        }
                                    });
                                });
                            });
                        }
                    }
                } else if rows.is_empty() {
                    ui.add_space(28.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            egui::RichText::new("No active internet processes detected right now.")
                                .weak(),
                        );
                    });
                } else {
                    for proc_info in &rows {
                        let pid = proc_info.pid;
                        let is_attaching = self.attaching_pids.contains(&pid);
                        ui.push_id(pid, |ui| {
                            egui::Frame::group(ui.style()).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let label_resp = ui.strong(&proc_info.name);
                                    if label_resp.hovered() {
                                        let tip = if proc_info.arch == ExeArch::Unknown {
                                            proc_info.path.clone()
                                        } else {
                                            format!(
                                                "{} [{}]",
                                                proc_info.path,
                                                proc_info.arch.label()
                                            )
                                        };
                                        label_resp.on_hover_text(tip);
                                    }
                                    ui.small(egui::RichText::new(format!("PID {}", pid)).weak());

                                    let current_binding = self
                                        .running
                                        .iter()
                                        .find(|r| r.pid() == pid)
                                        .and_then(|inst| {
                                            self.interfaces
                                                .iter()
                                                .find(|i| i.label == inst.active_iface_label)
                                                .map(|i| BindingSpec::Single {
                                                    interface: i.to_ref(),
                                                })
                                        })
                                        .unwrap_or_else(|| self.binding_for_path(&proc_info.path));

                                    let mut updated_binding: Option<BindingSpec> = None;
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .button("X")
                                                .on_hover_text("Close this application")
                                                .clicked()
                                            {
                                                close_req =
                                                    Some((pid, proc_info.name.clone()));
                                            }
                                            ui.add_enabled_ui(!is_attaching, |ui| {
                                                if ui
                                                    .button("Relaunch")
                                                    .on_hover_text(
                                                        "Gracefully close and relaunch bound from startup so all connections use the selected adapter.",
                                                    )
                                                    .clicked()
                                                {
                                                    relaunch_req =
                                                        Some((pid, proc_info.path.clone()));
                                                }
                                                updated_binding = binding_combo_ui(
                                                    ui,
                                                    ("proc_iface", pid),
                                                    &current_binding,
                                                    &self.interfaces,
                                                );
                                            });
                                        },
                                    );

                                    if let Some(new_binding) = updated_binding {
                                        switch_req =
                                            Some((pid, proc_info.path.clone(), new_binding));
                                    }
                                });

                                if is_attaching {
                                    ui.small(
                                        egui::RichText::new("Attaching hook...")
                                            .color(egui::Color32::LIGHT_BLUE),
                                    );
                                } else if let Some(inst) = self.running.iter().find(|r| r.pid() == pid) {
                                    ui.horizontal_wrapped(|ui| {
                                        if let Some(pending) = &inst.pending_relaunch {
                                            if pending.timed_out || !pending.close_signal_sent {
                                                let msg = if !pending.close_signal_sent {
                                                    "No closeable window".to_string()
                                                } else {
                                                    "Process did not close".to_string()
                                                };
                                                ui.small(
                                                    egui::RichText::new(msg).color(
                                                        egui::Color32::from_rgb(220, 80, 80),
                                                    ),
                                                );
                                            } else {
                                                let rem = pending
                                                    .deadline
                                                    .saturating_duration_since(Instant::now())
                                                    .as_secs();
                                                ui.small(
                                                    egui::RichText::new(format!(
                                                        "Closing for relaunch ({}s)...",
                                                        rem
                                                    ))
                                                    .color(egui::Color32::LIGHT_BLUE),
                                                );
                                            }
                                            if ui.small_button("Force Relaunch").clicked() {
                                                force_kill_pid = Some(pid);
                                            }
                                            if ui.small_button("Cancel").clicked() {
                                                cancel_relaunch_pid = Some(pid);
                                            }
                                        } else if let Some(drain) = &inst.drain {
                                            ui.small(
                                                egui::RichText::new(format!(
                                                    "Switching -> {} · {} draining · {} new",
                                                    drain.to_label,
                                                    inst.draining_sockets,
                                                    inst.active_sockets
                                                ))
                                                .color(egui::Color32::LIGHT_BLUE),
                                            );
                                            if inst.draining_sockets > 0
                                                && ui.small_button("Close Old").clicked()
                                            {
                                                close_old_pid = Some(pid);
                                            }
                                        } else {
                                            ui.small(
                                                egui::RichText::new(format!(
                                                    "Hooked on {} · {} new socket(s)",
                                                    inst.active_iface_label, inst.active_sockets
                                                ))
                                                .color(egui::Color32::from_rgb(90, 200, 120)),
                                            );
                                        }
                                    });
                                } else {
                                    let via = if proc_info.observed_interfaces.is_empty() {
                                        "active".to_string()
                                    } else {
                                        proc_info.observed_interfaces.join(", ")
                                    };
                                    ui.small(
                                        egui::RichText::new(format!(
                                            "{} connection(s) via {}",
                                            proc_info.active_connections, via
                                        ))
                                        .weak(),
                                    );
                                }
                            });
                        });
                    }
                }
            });

            if saved_changed {
                self.save_config();
            }
            if let Some((path, new_binding)) = saved_switched {
                let mut target_pids: Vec<u32> = self
                    .internet_processes
                    .iter()
                    .filter(|p| p.path.eq_ignore_ascii_case(&path))
                    .map(|p| p.pid)
                    .collect();
                for inst in &self.running {
                    if inst.app_path.eq_ignore_ascii_case(&path)
                        && !target_pids.contains(&inst.pid())
                    {
                        target_pids.push(inst.pid());
                    }
                }
                for target_pid in target_pids {
                    self.bind_or_switch_running_pid(target_pid, &path, &new_binding);
                }
            }
            if let Some((path, binding)) = saved_launch {
                self.launch_saved_app(&path, &binding);
            }
            if let Some(idx) = saved_remove {
                self.saved_prefs.remove(idx);
                self.save_config();
            }

            if let Some((pid, path, new_binding)) = switch_req {
                self.set_binding_for_path(&path, new_binding.clone());
                let mut target_pids: Vec<u32> = self
                    .internet_processes
                    .iter()
                    .filter(|p| p.path.eq_ignore_ascii_case(&path))
                    .map(|p| p.pid)
                    .collect();
                if !target_pids.contains(&pid) {
                    target_pids.push(pid);
                }
                for target_pid in target_pids {
                    self.bind_or_switch_running_pid(target_pid, &path, &new_binding);
                }
            }
            if let Some((pid, name)) = close_req {
                if self.confirm_close_app {
                    self.pending_close_confirm = Some((pid, name));
                } else {
                    self.perform_close_app(pid, &name, false);
                }
            }
            if let Some(pid) = close_old_pid {
                if let Some(inst) = self.running.iter_mut().find(|r| r.pid() == pid) {
                    inst.close_old_sockets();
                    self.status = format!(
                        "Requested graceful shutdown on old sockets for PID {}.",
                        pid
                    );
                }
            }
            if let Some((pid, path)) = relaunch_req {
                self.start_relaunch_for_pid(pid, &path);
            }
            if let Some(pid) = force_kill_pid {
                if let Some(inst) = self.running.iter_mut().find(|r| r.pid() == pid) {
                    if let Err(err) = inst.force_kill_and_flag() {
                        self.status = format!("Force kill failed: {}", err);
                    }
                }
            }
            if let Some(pid) = cancel_relaunch_pid {
                if let Some(inst) = self.running.iter_mut().find(|r| r.pid() == pid) {
                    inst.cancel_relaunch();
                    self.status = format!("Cancelled relaunch of PID {}.", pid);
                }
            }

            if let Some((pid, name)) = self.pending_close_confirm.clone() {
                let mut open = true;
                let mut action: Option<bool> = None;
                egui::Window::new("Confirm Close")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                    .open(&mut open)
                    .show(ctx, |ui| {
                        ui.label(format!("Close {} (PID {})?", name, pid));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Close").clicked() {
                                action = Some(false);
                            }
                            if ui.button("Force Kill").clicked() {
                                action = Some(true);
                            }
                            if ui.button("Cancel").clicked() {
                                self.pending_close_confirm = None;
                            }
                        });
                    });
                if !open {
                    self.pending_close_confirm = None;
                }
                if let Some(force) = action {
                    self.pending_close_confirm = None;
                    self.perform_close_app(pid, &name, force);
                }
            }
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([620.0, 460.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Interface Binder",
        options,
        Box::new(|_cc| Ok(Box::new(AppInterfaceBinder::default()))),
    )
}
