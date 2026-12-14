use crate::platform::{RunningProcess, attach_to_pid_with_options, spawn_bound_with_options};
use bind_common::{DrainTimeoutPreset, IsolationOptions, NetInterface};
use std::time::{Duration, Instant};

const RELAUNCH_WAIT_SECS: u64 = 8;

#[derive(Clone, Debug)]
pub struct DrainProgress {
    pub from_label: String,
    pub to_label: String,
    pub started_at: Instant,
    pub cutover_sent: bool,
}

#[derive(Clone, Debug)]
pub struct PendingRelaunch {
    pub target_iface: NetInterface,
    pub deadline: Instant,
    pub close_signal_sent: bool,
    pub timed_out: bool,
}

pub struct ManagedApp {
    pub app_path: String,
    pub active_iface_label: String,
    pub process: RunningProcess,
    pub isolation: IsolationOptions,
    pub active_sockets: u32,
    pub draining_sockets: u32,
    pub drain: Option<DrainProgress>,
    pub pending_relaunch: Option<PendingRelaunch>,
}

pub enum PollOutcome {
    StillRunning,
    Exited { status_msg: String },
    ReadyToRelaunch {
        app_path: String,
        target_iface: NetInterface,
        isolation: IsolationOptions,
    },
}

impl ManagedApp {
    pub fn spawn(
        app_path: &str,
        iface: &NetInterface,
        seq_id: u64,
        isolation: IsolationOptions,
    ) -> Result<Self, String> {
        let group_id = format!("{}_{}", std::process::id(), seq_id);
        let process = spawn_bound_with_options(app_path, iface, &group_id, isolation)?;
        Ok(Self {
            app_path: app_path.to_string(),
            active_iface_label: iface.label.clone(),
            process,
            isolation,
            active_sockets: 0,
            draining_sockets: 0,
            drain: None,
            pending_relaunch: None,
        })
    }

    pub fn attach(
        pid: u32,
        app_path: &str,
        iface: &NetInterface,
        isolation: IsolationOptions,
    ) -> Result<Self, String> {
        let process = attach_to_pid_with_options(pid, app_path, iface, isolation)?;
        Ok(Self {
            app_path: app_path.to_string(),
            active_iface_label: iface.label.clone(),
            process,
            isolation,
            active_sockets: 0,
            draining_sockets: 0,
            drain: None,
            pending_relaunch: None,
        })
    }

    pub fn set_isolation_options(&mut self, isolation: IsolationOptions) {
        self.isolation = isolation;
        self.process.set_isolation_options(isolation);
    }

    pub fn pid(&self) -> u32 {
        self.process.pid()
    }

    pub fn switch_live(&mut self, new_iface: &NetInterface) -> Result<u64, String> {
        if !self.process.supports_live_switch() {
            return Err("Process does not support live switching; use Graceful Relaunch.".to_string());
        }
        if self.active_iface_label == new_iface.label && self.drain.is_none() {
            return Ok(0);
        }
        let from_label = self.active_iface_label.clone();
        let seq = self.process.switch_interface(new_iface)?;
        let (active, draining) = self.process.read_socket_counts();
        self.active_sockets = active;
        self.draining_sockets = draining;
        self.active_iface_label = new_iface.label.clone();
        if draining > 0 {
            self.drain = Some(DrainProgress {
                from_label,
                to_label: new_iface.label.clone(),
                started_at: Instant::now(),
                cutover_sent: false,
            });
        } else {
            self.drain = None;
        }
        Ok(seq)
    }

    pub fn close_old_sockets(&mut self) -> u64 {
        let cutoff = self.process.close_old_sockets();
        if let Some(drain) = &mut self.drain {
            drain.cutover_sent = true;
        }
        cutoff
    }

    pub fn start_graceful_relaunch(&mut self, target_iface: NetInterface) -> bool {
        let sent = self.process.request_graceful_close();
        self.pending_relaunch = Some(PendingRelaunch {
            target_iface,
            deadline: Instant::now() + Duration::from_secs(RELAUNCH_WAIT_SECS),
            close_signal_sent: sent,
            timed_out: false,
        });
        sent
    }

    pub fn force_kill_and_flag(&mut self) -> Result<(), String> {
        self.process.force_kill()
    }

    pub fn cancel_relaunch(&mut self) {
        self.pending_relaunch = None;
    }

    pub fn poll(&mut self, drain_preset: DrainTimeoutPreset) -> PollOutcome {
        let app_name = short_name(&self.app_path);

        if !self.process.is_alive() {
            if let Some(pending) = self.pending_relaunch.take() {
                return PollOutcome::ReadyToRelaunch {
                    app_path: self.app_path.clone(),
                    target_iface: pending.target_iface,
                    isolation: self.isolation,
                };
            }
            return PollOutcome::Exited {
                status_msg: format!("{} (PID {}) exited.", app_name, self.pid()),
            };
        }

        let (active, draining) = self.process.read_socket_counts();
        self.active_sockets = active;
        self.draining_sockets = draining;

        if draining == 0 {
            self.drain = None;
        } else if let Some(drain) = &mut self.drain
            && !drain.cutover_sent
            && let Some(limit) = drain_preset.as_secs()
            && drain.started_at.elapsed() >= Duration::from_secs(limit)
        {
            drain.cutover_sent = true;
            self.process.close_old_sockets();
        }

        if let Some(pending) = &mut self.pending_relaunch
            && !pending.timed_out
            && Instant::now() >= pending.deadline
        {
            pending.timed_out = true;
        }

        PollOutcome::StillRunning
    }
}

pub fn short_name(path: &str) -> &str {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
}
