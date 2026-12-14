#[cfg(target_os = "windows")]
mod windows_integration {
    use interface_bind::network::get_active_interfaces;
    use interface_bind::platform::{attach_to_pid_with_options, spawn_bound};
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        keys: Vec<&'static str>,
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for k in &self.keys {
                unsafe { std::env::remove_var(k) };
            }
        }
    }

    fn find_probe_and_hook() -> PathBuf {
        let cur = std::env::current_exe().expect("current_exe");
        // target/debug/deps/hook_switch-xxx.exe -> target/debug
        let target_debug = cur
            .parent()
            .and_then(|p| p.parent())
            .expect("target/debug");
        let dll = target_debug.join("winsock_hook.dll");
        assert!(
            dll.exists(),
            "missing winsock_hook.dll at {} (run `cargo build -p winsock-hook` first)",
            dll.display()
        );
        let probe = target_debug.join("examples").join("hook_probe.exe");
        assert!(
            probe.exists(),
            "missing hook_probe.exe at {} (run `cargo build --example hook_probe` first)",
            probe.display()
        );
        probe
    }

    fn accept_with_timeout(listener: &TcpListener, timeout: Duration) -> (TcpStream, SocketAddr) {
        listener.set_nonblocking(true).expect("set_nonblocking");
        let start = Instant::now();
        loop {
            match listener.accept() {
                Ok((stream, addr)) => {
                    stream.set_nonblocking(false).expect("set blocking");
                    return (stream, addr);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if start.elapsed() >= timeout {
                        panic!("timed out waiting for connection on {:?}", listener.local_addr());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("accept failed: {}", e),
            }
        }
    }

    fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut pred: F) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        false
    }

    #[test]
    fn custom_hook_binds_switches_drains_cuts_over_and_propagates_to_children() {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ifaces = get_active_interfaces();
        if ifaces.is_empty() {
            eprintln!("Skipping Windows hook integration test: no active IPv4 NIC.");
            return;
        }

        let probe_exe = find_probe_and_hook();
        let iface1 = &ifaces[0];
        let iface2 = ifaces.get(1).unwrap_or(iface1);
        let iface1_ip: IpAddr = iface1.ip.parse().expect("valid ipv4");

        // Control listener on loopback verifies 127.0.0.1 bypass works cleanly.
        let ctrl_listener = TcpListener::bind("127.0.0.1:0").expect("bind ctrl");
        let ctrl_addr = ctrl_listener.local_addr().unwrap();

        // Data listener on the actual interface IP.
        let data_listener = TcpListener::bind((iface1_ip, 0)).expect("bind data on iface1");
        let data_addr = data_listener.local_addr().unwrap();

        unsafe {
            std::env::set_var("IBIND_TEST_CTRL_ADDR", ctrl_addr.to_string());
            std::env::set_var("IBIND_TEST_DATA_ADDR", data_addr.to_string());
            std::env::set_var("IBIND_DEBUG", "1");
        }
        let _guard = EnvGuard {
            keys: vec!["IBIND_TEST_CTRL_ADDR", "IBIND_TEST_DATA_ADDR", "IBIND_DEBUG"],
        };

        let mut proc = spawn_bound(&probe_exe.to_string_lossy(), iface1, "it_test_1")
            .expect("spawn_bound should inject winsock_hook.dll");

        let (mut ctrl_stream, ctrl_peer) = accept_with_timeout(&ctrl_listener, Duration::from_secs(5));
        assert!(ctrl_peer.ip().is_loopback(), "ctrl should remain loopback");
        ctrl_stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut ctrl_reader = BufReader::new(ctrl_stream.try_clone().unwrap());

        let (mut srv_s1, peer1) = accept_with_timeout(&data_listener, Duration::from_secs(5));
        assert_eq!(peer1.ip(), iface1_ip, "s1 must bind to iface1 source IP");
        let mut tag = [0u8; 3];
        srv_s1.read_exact(&mut tag).expect("read S1 tag");
        assert_eq!(&tag, b"S1\n");

        let mut line = String::new();
        ctrl_reader.read_line(&mut line).expect("READY");
        assert_eq!(line.trim(), "READY");

        assert_eq!(proc.read_socket_counts(), (1, 0));

        // --- Live Graceful Switch (seq 1 -> 2) ---
        let seq2 = proc
            .switch_interface(iface1)
            .expect("live switch succeeds");
        assert_eq!(seq2, 2);
        assert_eq!(
            proc.read_socket_counts(),
            (0, 1),
            "s1 should appear as draining after switch"
        );

        // Open second socket on seq 2 while s1 stays alive on seq 1.
        ctrl_stream.write_all(b"OPEN2\n").unwrap();
        ctrl_stream.flush().unwrap();
        let (mut srv_s2, peer2) = accept_with_timeout(&data_listener, Duration::from_secs(5));
        assert_eq!(peer2.ip(), iface1_ip);
        srv_s2.read_exact(&mut tag).expect("read S2 tag");
        assert_eq!(&tag, b"S2\n");

        line.clear();
        ctrl_reader.read_line(&mut line).expect("OPENED2");
        assert_eq!(line.trim(), "OPENED2");
        assert_eq!(proc.read_socket_counts(), (1, 1));

        // Close s1 cleanly and confirm draining counter returns to 0.
        ctrl_stream.write_all(b"CLOSE1\n").unwrap();
        ctrl_stream.flush().unwrap();
        line.clear();
        ctrl_reader.read_line(&mut line).expect("CLOSED1");
        assert_eq!(line.trim(), "CLOSED1");
        assert!(
            wait_until(Duration::from_secs(2), || proc.read_socket_counts() == (1, 0)),
            "draining count should drop to 0 after s1 closes: {:?}",
            proc.read_socket_counts()
        );

        // --- Force Cutover (Close Old Sockets via SD_BOTH) ---
        let seq3 = proc.switch_interface(iface1).expect("switch seq 3");
        assert_eq!(seq3, 3);
        assert_eq!(proc.read_socket_counts(), (0, 1));
        assert_eq!(proc.close_old_sockets(), 2);

        let mut eof_buf = [0u8; 8];
        srv_s2
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let read_res = srv_s2.read(&mut eof_buf);
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "s2 should receive shutdown FIN: {:?}",
            read_res
        );

        ctrl_stream.write_all(b"CHECK_S2_SHUTDOWN\n").unwrap();
        ctrl_stream.flush().unwrap();
        line.clear();
        ctrl_reader.read_line(&mut line).expect("CHECK_S2_SHUTDOWN");
        assert_eq!(line.trim(), "S2_SHUTDOWN_OK");
        assert!(
            wait_until(Duration::from_secs(2), || proc.read_socket_counts() == (0, 0)),
            "all old sockets should now be closed: {:?}",
            proc.read_socket_counts()
        );

        // --- Child Process Inheritance (CreateProcessW hook) ---
        ctrl_stream.write_all(b"SPAWN_CHILD\n").unwrap();
        ctrl_stream.flush().unwrap();
        let (mut srv_child, child_peer) = accept_with_timeout(&data_listener, Duration::from_secs(5));
        assert_eq!(child_peer.ip(), iface1_ip);
        let mut child_tag = [0u8; 6];
        srv_child.read_exact(&mut child_tag).expect("read CHILD");
        assert_eq!(&child_tag, b"CHILD\n");

        // Confirm grandchild incremented shared-memory counter for the parent's policy_seq.
        assert!(
            wait_until(Duration::from_secs(2), || proc.read_socket_counts() == (1, 0)),
            "grandchild socket should increment shared memory counter: {:?}",
            proc.read_socket_counts()
        );

        line.clear();
        ctrl_reader.read_line(&mut line).expect("CHILD_DONE");
        assert_eq!(line.trim(), "CHILD_DONE");

        let _ = iface2;

        ctrl_stream.write_all(b"EXIT\n").unwrap();
        ctrl_stream.flush().unwrap();
        assert!(
            wait_until(Duration::from_secs(3), || !proc.is_alive()),
            "probe should exit cleanly"
        );
    }

    #[test]
    fn x86_target_injects_binds_and_switches_live() {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ifaces = get_active_interfaces();
        if ifaces.is_empty() {
            eprintln!("Skipping x86 hook integration test: no active IPv4 NIC.");
            return;
        }

        let cur = std::env::current_exe().expect("current_exe");
        let target_dir = cur
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("target");
        let x86_probe = target_dir
            .join("i686-pc-windows-msvc")
            .join("debug")
            .join("examples")
            .join("hook_probe.exe");
        if !x86_probe.exists() {
            eprintln!(
                "Skipping x86 hook integration test (missing {}; build with `cargo build --example hook_probe --target i686-pc-windows-msvc`).",
                x86_probe.display()
            );
            return;
        }

        let iface1 = &ifaces[0];
        let iface1_ip: IpAddr = iface1.ip.parse().expect("valid ipv4");

        let ctrl_listener = TcpListener::bind("127.0.0.1:0").expect("bind ctrl");
        let ctrl_addr = ctrl_listener.local_addr().unwrap();
        let data_listener = TcpListener::bind((iface1_ip, 0)).expect("bind data");
        let data_addr = data_listener.local_addr().unwrap();

        unsafe {
            std::env::set_var("IBIND_TEST_CTRL_ADDR", ctrl_addr.to_string());
            std::env::set_var("IBIND_TEST_DATA_ADDR", data_addr.to_string());
            std::env::set_var("IBIND_DEBUG", "1");
        }
        let _guard = EnvGuard {
            keys: vec!["IBIND_TEST_CTRL_ADDR", "IBIND_TEST_DATA_ADDR", "IBIND_DEBUG"],
        };

        let mut proc = spawn_bound(&x86_probe.to_string_lossy(), iface1, "it_x86_1")
            .expect("spawn_bound should inject x86 winsock_hook.dll");

        let (mut ctrl_stream, _) = accept_with_timeout(&ctrl_listener, Duration::from_secs(5));
        ctrl_stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut ctrl_reader = BufReader::new(ctrl_stream.try_clone().unwrap());

        let (mut srv_s1, peer1) = accept_with_timeout(&data_listener, Duration::from_secs(5));
        assert_eq!(peer1.ip(), iface1_ip);
        let mut tag = [0u8; 3];
        srv_s1.read_exact(&mut tag).expect("read S1 tag");
        assert_eq!(&tag, b"S1\n");

        let mut line = String::new();
        ctrl_reader.read_line(&mut line).expect("READY");
        assert_eq!(line.trim(), "READY");
        assert_eq!(proc.read_socket_counts(), (1, 0));

        assert_eq!(proc.switch_interface(iface1).expect("x86 live switch"), 2);
        assert_eq!(proc.read_socket_counts(), (0, 1));

        ctrl_stream.write_all(b"CLOSE1\n").unwrap();
        ctrl_stream.flush().unwrap();
        line.clear();
        ctrl_reader.read_line(&mut line).expect("CLOSED1");
        assert!(wait_until(Duration::from_secs(2), || {
            proc.read_socket_counts() == (0, 0)
        }));

        ctrl_stream.write_all(b"EXIT\n").unwrap();
        ctrl_stream.flush().unwrap();
        assert!(wait_until(Duration::from_secs(3), || !proc.is_alive()));
    }

    #[test]
    fn live_attach_binds_and_switches_already_running_process() {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ifaces = get_active_interfaces();
        if ifaces.is_empty() {
            eprintln!("Skipping live-attach test: no active IPv4 NIC.");
            return;
        }

        let probe_exe = find_probe_and_hook();
        let iface1 = &ifaces[0];
        let iface1_ip: IpAddr = iface1.ip.parse().expect("valid ipv4");

        let ctrl_listener = TcpListener::bind("127.0.0.1:0").expect("bind ctrl");
        let ctrl_addr = ctrl_listener.local_addr().unwrap();
        let data_listener = TcpListener::bind((iface1_ip, 0)).expect("bind data");
        let data_addr = data_listener.local_addr().unwrap();

        unsafe {
            std::env::set_var("IBIND_TEST_CTRL_ADDR", ctrl_addr.to_string());
            std::env::set_var("IBIND_TEST_DATA_ADDR", data_addr.to_string());
        }
        let _guard = EnvGuard {
            keys: vec!["IBIND_TEST_CTRL_ADDR", "IBIND_TEST_DATA_ADDR"],
        };

        // Start probe normally (unhooked), simulating a pre-existing internet app.
        let mut child = std::process::Command::new(&probe_exe)
            .spawn()
            .expect("spawn normal probe");
        let child_pid = child.id();

        let (mut ctrl_stream, _) = accept_with_timeout(&ctrl_listener, Duration::from_secs(5));
        ctrl_stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut ctrl_reader = BufReader::new(ctrl_stream.try_clone().unwrap());

        let (_srv_s1, _) = accept_with_timeout(&data_listener, Duration::from_secs(5));
        let mut line = String::new();
        ctrl_reader.read_line(&mut line).expect("READY");
        assert_eq!(line.trim(), "READY");

        // Now attach winsock_hook.dll live to the running PID!
        let mut proc = attach_to_pid_with_options(
            child_pid,
            &probe_exe.to_string_lossy(),
            iface1,
            Default::default(),
        )
        .expect("live attach should succeed");
        assert_eq!(proc.read_socket_counts(), (0, 0));

        // New connections opened after attach must bind & count in shared memory.
        ctrl_stream.write_all(b"OPEN2\n").unwrap();
        ctrl_stream.flush().unwrap();
        let (mut srv_s2, peer2) = accept_with_timeout(&data_listener, Duration::from_secs(5));
        assert_eq!(peer2.ip(), iface1_ip);
        let mut tag = [0u8; 3];
        srv_s2.read_exact(&mut tag).expect("read S2");
        assert_eq!(&tag, b"S2\n");

        line.clear();
        ctrl_reader.read_line(&mut line).expect("OPENED2");
        assert_eq!(proc.read_socket_counts(), (1, 0));

        assert_eq!(proc.switch_interface(iface1).expect("live switch"), 2);
        assert_eq!(proc.read_socket_counts(), (0, 1));

        ctrl_stream.write_all(b"EXIT\n").unwrap();
        ctrl_stream.flush().unwrap();
        assert!(wait_until(Duration::from_secs(3), || !proc.is_alive()));
        let _ = child.wait();
    }
}
