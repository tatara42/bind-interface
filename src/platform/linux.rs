use bind_common::{IsolationOptions, NetInterface};
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct RunningProcess {
    child: Child,
    policy_file: PathBuf,
    stats_file: PathBuf,
    iface_name: String,
    iface_ip: String,
    has_ipv6: bool,
    isolation: IsolationOptions,
    policy_seq: AtomicU64,
    cutoff_seq: AtomicU64,
    alive: bool,
}

impl RunningProcess {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn supports_live_switch(&self) -> bool {
        true
    }

    pub fn is_alive(&mut self) -> bool {
        if !self.alive {
            return false;
        }
        match self.child.try_wait() {
            Ok(Some(_)) => {
                self.alive = false;
                false
            }
            Ok(None) => true,
            Err(_) => {
                self.alive = false;
                false
            }
        }
    }

    fn write_policy(&self, seq: u64, cutoff: u64, iface_ip: &str, iface_name: &str, has_ipv6: bool, iso: IsolationOptions) -> Result<(), String> {
        let payload = format!(
            "{}|{}|{}|{}|{}|{}|{}\n",
            seq,
            cutoff,
            iface_ip,
            iface_name,
            u8::from(has_ipv6),
            u8::from(iso.strict_ipv6_guard),
            u8::from(iso.bypass_lan),
        );
        let tmp = self.policy_file.with_extension("tmp");
        fs::write(&tmp, payload).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &self.policy_file).map_err(|e| e.to_string())
    }

    pub fn switch_interface(&mut self, iface: &NetInterface) -> Result<u64, String> {
        let next = self.policy_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let cutoff = self.cutoff_seq.load(Ordering::Acquire);
        self.iface_name = iface.name.clone();
        self.iface_ip = iface.ip.clone();
        self.has_ipv6 = iface.ipv6.is_some();
        self.write_policy(
            next,
            cutoff,
            &self.iface_ip,
            &self.iface_name,
            self.has_ipv6,
            self.isolation,
        )?;
        Ok(next)
    }

    pub fn read_socket_counts(&self) -> (u32, u32) {
        let Ok(content) = fs::read_to_string(&self.stats_file) else {
            return (0, 0);
        };
        let current = self.policy_seq.load(Ordering::Acquire);
        let mut active = 0u32;
        let mut draining = 0u32;
        for part in content.split_whitespace() {
            if let Some((seq_s, cnt_s)) = part.split_once(':')
                && let (Ok(seq), Ok(cnt)) = (seq_s.parse::<u64>(), cnt_s.parse::<u32>())
            {
                if seq == current {
                    active = active.saturating_add(cnt);
                } else if seq > 0 && seq < current {
                    draining = draining.saturating_add(cnt);
                }
            }
        }
        (active, draining)
    }

    pub fn close_old_sockets(&self) -> u64 {
        let current = self.policy_seq.load(Ordering::Acquire);
        if current <= 1 {
            return 0;
        }
        let cutoff = current - 1;
        self.cutoff_seq.store(cutoff, Ordering::Release);
        let _ = self.write_policy(
            current,
            cutoff,
            &self.iface_ip,
            &self.iface_name,
            self.has_ipv6,
            self.isolation,
        );
        cutoff
    }

    pub fn set_isolation_options(&mut self, isolation: IsolationOptions) {
        self.isolation = isolation;
        let seq = self.policy_seq.load(Ordering::Acquire);
        let cutoff = self.cutoff_seq.load(Ordering::Acquire);
        let _ = self.write_policy(
            seq,
            cutoff,
            &self.iface_ip,
            &self.iface_name,
            self.has_ipv6,
            isolation,
        );
    }

    pub fn request_graceful_close(&self) -> bool {
        Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .is_ok_and(|s| s.success())
    }

    pub fn force_kill(&mut self) -> Result<(), String> {
        self.child.kill().map_err(|e| e.to_string())
    }
}

impl Drop for RunningProcess {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.policy_file);
        let _ = fs::remove_file(&self.stats_file);
    }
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
    let so_path = ensure_linux_hook()?;
    let policy_file = std::env::temp_dir().join(format!("rust_bind_policy_{}.txt", group_id));
    let stats_file = std::env::temp_dir().join(format!("rust_bind_stats_{}.txt", group_id));
    let has_ipv6 = iface.ipv6.is_some();

    let payload = format!(
        "1|0|{}|{}|{}|{}|{}\n",
        iface.ip,
        iface.name,
        u8::from(has_ipv6),
        u8::from(isolation.strict_ipv6_guard),
        u8::from(isolation.bypass_lan),
    );
    fs::write(&policy_file, payload).map_err(|e| e.to_string())?;
    let _ = fs::write(&stats_file, "");

    let child = Command::new(app_path)
        .env("LD_PRELOAD", so_path)
        .env("BIND_POLICY_FILE", &policy_file)
        .env("BIND_STATS_FILE", &stats_file)
        .spawn()
        .map_err(|e| e.to_string())?;

    Ok(RunningProcess {
        child,
        policy_file,
        stats_file,
        iface_name: iface.name.clone(),
        iface_ip: iface.ip.clone(),
        has_ipv6,
        isolation,
        policy_seq: AtomicU64::new(1),
        cutoff_seq: AtomicU64::new(0),
        alive: true,
    })
}

pub fn attach_to_pid_with_options(
    _pid: u32,
    _app_path: &str,
    _iface: &NetInterface,
    _isolation: IsolationOptions,
) -> Result<RunningProcess, String> {
    Err("Linux LD_PRELOAD requires launching from startup; click Relaunch to restart this process bound to the selected adapter.".to_string())
}

pub fn is_elevated() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .map(|uid| uid == "0")
        })
        .unwrap_or(false)
}

pub fn restart_as_admin() -> Result<(), String> {
    Err("Run with sudo/pkexec on Linux if root privileges are needed.".to_string())
}

pub fn close_pid(pid: u32, force: bool) -> Result<bool, String> {
    let sig = if force { "-KILL" } else { "-TERM" };
    let status = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(true)
    } else {
        Err(format!("kill {} {} failed.", sig, pid))
    }
}

fn ensure_linux_hook() -> Result<PathBuf, String> {
    let so_path = std::env::temp_dir().join("rust_bind_iface_v3.so");
    if so_path.exists() {
        return Ok(so_path);
    }

    let c_source = r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_TRACKED_FDS 4096
#define MAX_GEN_SLOTS 16

typedef struct {
    int in_use;
    int fd;
    uint64_t seq;
} FdTrack;

typedef struct {
    uint64_t seq;
    uint32_t count;
} GenCount;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static FdTrack g_fds[MAX_TRACKED_FDS];
static GenCount g_slots[MAX_GEN_SLOTS];
static pthread_once_t g_watcher_once = PTHREAD_ONCE_INIT;

static int (*real_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static int (*real_bind)(int, const struct sockaddr *, socklen_t) = NULL;
static ssize_t (*real_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t) = NULL;
static int (*real_close)(int) = NULL;

static void resolve_reals(void) {
    if (!real_connect) real_connect = dlsym(RTLD_NEXT, "connect");
    if (!real_bind) real_bind = dlsym(RTLD_NEXT, "bind");
    if (!real_sendto) real_sendto = dlsym(RTLD_NEXT, "sendto");
    if (!real_close) real_close = dlsym(RTLD_NEXT, "close");
}

static void read_policy(uint64_t *seq, uint64_t *cutoff, char *ip_buf, size_t ip_len, char *if_buf, size_t if_len, int *has_v6, int *strict_v6, int *bypass_lan) {
    *seq = 1; *cutoff = 0; *has_v6 = 0; *strict_v6 = 1; *bypass_lan = 0;
    ip_buf[0] = '\0'; if_buf[0] = '\0';
    const char *pf = getenv("BIND_POLICY_FILE");
    if (!pf || !pf[0]) return;
    FILE *f = fopen(pf, "r");
    if (!f) return;
    char line[512] = {0};
    if (fgets(line, sizeof(line), f)) {
        unsigned long long s = 1, c = 0;
        int hv6 = 0, sv6 = 1, bl = 0;
        char ip[64] = {0}, iface[128] = {0};
        if (sscanf(line, "%llu|%llu|%63[^|]|%127[^|]|%d|%d|%d", &s, &c, ip, iface, &hv6, &sv6, &bl) >= 4) {
            *seq = (uint64_t)s;
            *cutoff = (uint64_t)c;
            *has_v6 = hv6;
            *strict_v6 = sv6;
            *bypass_lan = bl;
            strncpy(ip_buf, ip, ip_len - 1);
            strncpy(if_buf, iface, if_len - 1);
        }
    }
    fclose(f);
}

static void flush_stats_locked(void) {
    const char *sf = getenv("BIND_STATS_FILE");
    if (!sf || !sf[0]) return;
    FILE *f = fopen(sf, "w");
    if (!f) return;
    for (int i = 0; i < MAX_GEN_SLOTS; i++) {
        if (g_slots[i].seq > 0 && g_slots[i].count > 0) {
            fprintf(f, "%llu:%u ", (unsigned long long)g_slots[i].seq, g_slots[i].count);
        }
    }
    fclose(f);
}

static void record_fd_locked(int fd, uint64_t seq) {
    for (int i = 0; i < MAX_TRACKED_FDS; i++) {
        if (g_fds[i].in_use && g_fds[i].fd == fd) return;
    }
    for (int i = 0; i < MAX_TRACKED_FDS; i++) {
        if (!g_fds[i].in_use) {
            g_fds[i].in_use = 1;
            g_fds[i].fd = fd;
            g_fds[i].seq = seq;
            int idx = (int)(seq % MAX_GEN_SLOTS);
            if (g_slots[idx].seq != seq) {
                g_slots[idx].seq = seq;
                g_slots[idx].count = 0;
            }
            g_slots[idx].count++;
            flush_stats_locked();
            return;
        }
    }
}

static void remove_fd_locked(int fd) {
    for (int i = 0; i < MAX_TRACKED_FDS; i++) {
        if (g_fds[i].in_use && g_fds[i].fd == fd) {
            uint64_t seq = g_fds[i].seq;
            g_fds[i].in_use = 0;
            int idx = (int)(seq % MAX_GEN_SLOTS);
            if (g_slots[idx].seq == seq && g_slots[idx].count > 0) {
                g_slots[idx].count--;
            }
            flush_stats_locked();
            return;
        }
    }
}

static void *watcher_thread(void *arg) {
    (void)arg;
    uint64_t last_cutoff = 0;
    for (;;) {
        usleep(200000);
        uint64_t seq, cutoff;
        char ip[64], iface[128];
        int hv6, sv6, bl;
        read_policy(&seq, &cutoff, ip, sizeof(ip), iface, sizeof(iface), &hv6, &sv6, &bl);
        if (cutoff > last_cutoff) {
            last_cutoff = cutoff;
            pthread_mutex_lock(&g_lock);
            for (int i = 0; i < MAX_TRACKED_FDS; i++) {
                if (g_fds[i].in_use && g_fds[i].seq <= cutoff) {
                    shutdown(g_fds[i].fd, SHUT_RDWR);
                }
            }
            pthread_mutex_unlock(&g_lock);
        }
    }
    return NULL;
}

static void start_watcher(void) {
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&th, &attr, watcher_thread, NULL);
    pthread_attr_destroy(&attr);
}

static int is_skip_v4(uint32_t addr_be, int bypass_lan) {
    uint32_t ip = ntohl(addr_be);
    if (ip == 0 || ip == 0xFFFFFFFF) return 1;
    uint32_t o1 = ip >> 24;
    uint32_t o2 = (ip >> 16) & 0xFF;
    if (o1 == 127) return 1;
    if ((ip >> 16) == 0xA9FE) return 1;
    if ((ip >> 28) == 0xE) return 1;
    if (bypass_lan && (o1 == 10 || (o1 == 172 && o2 >= 16 && o2 <= 31) || (o1 == 192 && o2 == 168))) return 1;
    return 0;
}

static int bind_for_dest(int fd, const struct sockaddr *addr, socklen_t len) {
    resolve_reals();
    pthread_once(&g_watcher_once, start_watcher);
    if (!addr || len < (socklen_t)sizeof(sa_family_t)) return 0;

    uint64_t seq, cutoff;
    char ip[64], iface[128];
    int hv6, sv6, bl;
    read_policy(&seq, &cutoff, ip, sizeof(ip), iface, sizeof(iface), &hv6, &sv6, &bl);

    if (addr->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *dst = (const struct sockaddr_in *)addr;
        if (is_skip_v4(dst->sin_addr.s_addr, bl)) return 0;
        if (ip[0]) {
            if (iface[0]) {
                setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)(strlen(iface) + 1));
            }
            struct sockaddr_in src;
            memset(&src, 0, sizeof(src));
            src.sin_family = AF_INET;
            src.sin_port = 0;
            if (inet_pton(AF_INET, ip, &src.sin_addr) == 1) {
                if (real_bind(fd, (const struct sockaddr *)&src, sizeof(src)) == 0) {
                    pthread_mutex_lock(&g_lock);
                    record_fd_locked(fd, seq);
                    pthread_mutex_unlock(&g_lock);
                }
            }
        }
    } else if (addr->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *dst6 = (const struct sockaddr_in6 *)addr;
        if (IN6_IS_ADDR_LOOPBACK(&dst6->sin6_addr) || IN6_IS_ADDR_UNSPECIFIED(&dst6->sin6_addr)) return 0;
        if (!hv6 && sv6) {
            errno = EAFNOSUPPORT;
            return -1;
        }
    }
    return 0;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
    resolve_reals();
    if (bind_for_dest(fd, addr, len) < 0) return -1;
    return real_connect(fd, addr, len);
}

ssize_t sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len) {
    resolve_reals();
    if (addr && bind_for_dest(fd, addr, len) < 0) return -1;
    return real_sendto(fd, buf, n, flags, addr, len);
}

int close(int fd) {
    resolve_reals();
    pthread_mutex_lock(&g_lock);
    remove_fd_locked(fd);
    pthread_mutex_unlock(&g_lock);
    return real_close(fd);
}
"#;

    let c_path = std::env::temp_dir().join("rust_bind_iface_v3.c");
    fs::write(&c_path, c_source).map_err(|e| e.to_string())?;

    let mut compiled = false;
    for compiler in ["gcc", "cc", "clang"] {
        let ok = Command::new(compiler)
            .args(["-shared", "-fPIC", "-O2"])
            .arg(&c_path)
            .arg("-o")
            .arg(&so_path)
            .args(["-ldl", "-lpthread"])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            compiled = true;
            break;
        }
    }

    if !compiled {
        return Err("Failed to compile Linux LD_PRELOAD hook (install gcc/clang).".to_string());
    }
    Ok(so_path)
}
